# Espresso Performance Review

**Date:** 2026-07-18  
**Scope:** `lib/` (renderer, browser_manager, signer, certmanager, templatestore, s3, workerpool), `service/` (HTTP API, config, Docker), `espresso-ui/`  
**Claimed targets:** PDF generation &lt; 200ms; digital signing &gt; 1,400 PDFs/sec; peak ~120K RPM  

This review is based on static analysis of the hot paths. Findings are ordered so that **high value + easy fixes appear first**.

---

## Executive summary

Espresso already has several sound foundations: a shared Chromium browser with a tab pool, parallel credential loading alongside render, `sync.Pool` for template buffers, and request filtering for allowlisted HTTPS assets. Those are worth keeping.

The largest gaps between claimed throughput and current code are:

1. **Per-request MySQL adapter creation** on `/generate-pdf-stream` (connection pool leak + schema work every request).
2. **Per-request certificate/key load** (and OpenSSL subprocess for encrypted PKCS#8 keys).
3. **Browser tabs held during image prefetch/template work**, plus a **50-tab / 6-worker** default that cannot approach 120K RPM.
4. **Hot-path console logging at debug level** and **unbounded HTTP / image I/O**.
5. **Full-PDF buffering** on paths marketed as streaming.

Fixing the High + Easy items alone should materially improve latency stability and prevent load-induced collapse before larger architectural work.

---

## Capacity reality check

| Constraint | Default | Rough implication |
|---|---|---|
| Tab pool | `browser.tab_pool: 50` | At 200ms/render, ideal ceiling ≈ 250 RPS from one browser pool (Little’s Law), far below 2,000 RPS (120K RPM). |
| Worker pool | `workerpool.worker_count: 6` | Shared by image prefetch and signing credential load; becomes a global choke point. |
| Signing creds | Reloaded every signed request | Disk + PEM + x509 (+ OpenSSL) before crypto work. |

Horizontal scaling can help, but per-instance leaks and hot-path I/O will still dominate until fixed.

---

## 1. High value + easy fixes (do these first)

### 1.1 Reuse storage adapters in `/generate-pdf-stream` (stop leaking MySQL pools)

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy |
| **Impact** | Latency, FD/MySQL exhaustion, GC |
| **Files** | `service/controller/pdf_generation/pdf_generation.go` (~150–167), `lib/templatestore/mysqlstore.go` (~21–42), `service/controller/pdf_generation/register.go` |

**What’s wrong:** `GeneratePDF` correctly uses `s.TemplateStorageAdapter` / `s.FileStorageAdapter`. `GeneratePDFStream` instead builds new adapters on every request:

```go
fileStorageAdapter, err := templatestore.TemplateStorageAdapterFactory(... StorageType: "stream" ...)
templateStorageAdapter, err := templatestore.TemplateStorageAdapterFactory(... StorageType: "mysql", MysqlDSN: ...)
```

`NewMySQLStorageAdapter` calls `sql.Open`, `Ping`, and `initDatabase` (schema checks). The `*sql.DB` is never closed.

**Why it matters:** Each stream PDF request opens a new DB pool and runs metadata queries. Under load this will exhaust MySQL connections and file descriptors long before Chromium is the bottleneck.

**Fix:**
- Use `s.TemplateStorageAdapter` for templates.
- Keep a singleton/stateless `StreamStorage` on the service for response bytes (or write the PDF directly to `http.ResponseWriter`).
- Never open/ping/schema-check MySQL inside a request handler.

---

### 1.2 Cache signing credentials at startup (avoid OpenSSL on the hot path)

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy |
| **Impact** | Signing throughput, CPU, disk I/O |
| **Files** | `service/internal/service/generateDoc/generatePdf.go` (~47–65, ~214–232), `lib/certmanager/certmanager.go` (~28–174), `service/configs/espressoconfig.yaml` (~34–38) |

**What’s wrong:** Every signed request calls `certmanager.LoadSigningCredentials`, which re-reads cert/key files and parses them. The default key is encrypted PKCS#8; decryption falls back to:

```go
exec.Command("openssl", "pkcs8", "-in", tmpName, "-out", decryptedName, "-passin", "pass:"+...)
```

with temp files per load.

**Why it matters:** At &gt;1,400 signatures/sec, reloading and especially shelling out to OpenSSL per request is incompatible with the claimed rate. Process spawn and temp-file I/O dominate.

**Fix:**
- Load credentials once in `NewEspressoService` (or first use) keyed by `CertConfigKey`.
- Store immutable `*x509.Certificate` + `crypto.Signer` (e.g. `atomic.Pointer` if hot reload is needed).
- Prefer in-process PKCS#8 decryption; keep OpenSSL only as a last-resort startup path, never per request.
- Remove credential loading from the shared worker pool once caching exists.

---

### 1.3 Acquire browser tabs only for render/PDF work

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy |
| **Impact** | Effective concurrency / RPS |
| **Files** | `lib/renderer/pdf.go` (~60–78) |

**What’s wrong:** `GetTab()` runs before image prefetch and template execution:

```go
page := browser_manager.GetTab()
// ...
unmarshaledData = PrefetchImages(ctx, unmarshaledData)
htmlContent, err := ExecuteTemplate(ctx, templateFile, unmarshaledData)
```

Scarce tabs sit idle during network/CPU pre-work.

**Why it matters:** With only 50 tabs, holding one during prefetch multiplies queueing and destroys throughput.

**Fix:** Move `GetTab()` to immediately before viewport/`SetDocumentContent`/`PDF`. Hold the tab only for browser work; keep `defer ReleaseTab`.

---

### 1.4 Bound image fetches: timeout, context, size limit, content-type

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy |
| **Impact** | Tail latency, worker starvation, memory |
| **Files** | `lib/renderer/prefetchImages.go` (~139–178) |

**What’s wrong:** Shared client has no `Timeout`; fetch uses `http.Client.Get` without context; body is fully read with `io.ReadAll`:

```go
var imageFetchClient = &http.Client{ CheckRedirect: ... }
resp, err := imageFetchClient.Get(url)
imageBytes, err := io.ReadAll(resp.Body)
```

**Why it matters:** One slow or huge URL pins a worker, holds a wait group, and can keep a tab checked out (see 1.3). That breaks sub-200ms generation under adversarial or flaky CDNs.

**Fix:**
- `http.NewRequestWithContext(ctx, ...)`.
- Client `Timeout` + tuned `Transport` (`MaxIdleConns`, `MaxIdleConnsPerHost`, TLS handshake timeout).
- `io.LimitReader` / reject oversized `Content-Length`.
- Verify image content-type before base64 expansion.

---

### 1.5 Fix prefetch `WaitGroup` hang on submit failure

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy |
| **Impact** | Request hangs / goroutine leaks |
| **Files** | `lib/renderer/prefetchImages.go` (~47–113) |

**What’s wrong:** `wg.Add(1)` happens before `SubmitTask`. On submit error the code logs but never calls `wg.Done()`, so later `wg.Wait()` blocks forever. `errChan` is also written but never read.

**Fix:** Add to the wait group only after successful submit (or `Done()` on error). Propagate submit/fetch errors to the caller. Wire cancellation into HTTP fetches.

---

### 1.6 Add HTTP server timeouts and request body limits

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy |
| **Impact** | Stability under slow clients / large payloads |
| **Files** | `service/main.go` (~53–55), `service/controller/pdf_generation/pdf_generation.go` (~25–36, ~89–100) |

**What’s wrong:**
- `http.ListenAndServe` uses zero timeouts.
- Handlers `io.ReadAll(r.Body)` with no `http.MaxBytesReader`.

**Why it matters:** Slowloris-style clients and huge JSON/base64 payloads pin goroutines and memory next to expensive PDF work.

**Fix:**
```go
srv := &http.Server{
    Addr:              ":8081",
    Handler:           corsHandler,
    ReadHeaderTimeout: 5 * time.Second,
    ReadTimeout:       30 * time.Second,
    // WriteTimeout: tune carefully for large PDF downloads
    IdleTimeout:       60 * time.Second,
    MaxHeaderBytes:    1 << 20,
}
```
Wrap bodies with `http.MaxBytesReader` per route; prefer `json.NewDecoder` with size limits.

---

### 1.7 Switch production logging off console + debug

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy |
| **Impact** | CPU / stderr I/O at high QPS |
| **Files** | `service/utils/zerolog.go` (~21–27), `lib/renderer/pdf.go`, `lib/renderer/prefetchImages.go`, `lib/browser_manager/tabManager.go` |

**What’s wrong:** Logger is always:

```go
zerolog.ConsoleWriter{Out: os.Stderr, ...}
zerolog.SetGlobalLevel(zerolog.DebugLevel)
```

Render/prefetch/tab paths emit many **Info** logs per request (including full image URLs).

**Why it matters:** Console formatting is allocation-heavy; synchronous stderr becomes a global lock under load and can eclipse render time at high RPM.

**Fix:**
- JSON writer in production; console only for local/dev.
- Configurable level (default `warn`/`info`, not `debug`).
- Demote per-stage/per-image logs to `Debug`; keep one summary log with duration + req id.
- Prefer metrics for phase timings over log spam.

---

### 1.8 Fix S3 downloader part-size unit mismatch

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy |
| **Impact** | Memory blow-up on S3 download paths |
| **Files** | `service/configs/espressoconfig.yaml` (~19–24), `lib/s3/s3.go` (~110–113) |

**What’s wrong:** Config comment says 5MB and value is `5242880` (bytes), but code treats it as MB:

```go
d.PartSize = config.DownloaderPartSize * 1024 * 1024
```

Uploader correctly uses `uploaderPartSize: 5` (MB). Downloader becomes ~5 TiB part size / buffer pool chunk.

**Fix:** Align units (prefer MB integers like the uploader). Validate min/max at startup. Add a unit test that asserts sane part sizes after config load.

---

### 1.9 Tune MySQL pool settings

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy |
| **Impact** | DB overload / connection churn |
| **Files** | `lib/templatestore/mysqlstore.go` (~21–29) |

**What’s wrong:** After `sql.Open`, no `SetMaxOpenConns`, `SetMaxIdleConns`, `SetConnMaxLifetime`, or `SetConnMaxIdleTime`.

**Fix:** Drive pool limits from config; expose wait/open metrics. Combine with 1.1 so only one pool exists process-wide.

---

### 1.10 Close S3 / disk readers (return `io.ReadCloser`)

| | |
|---|---|
| **Severity** | Medium–High |
| **Effort** | Easy |
| **Impact** | Connection and FD leaks |
| **Files** | `lib/s3/s3.go` (~152–161), `lib/templatestore/s3store.go` (~28–36), `lib/templatestore/diskstore.go`, signing `GetDocument` callers |

**What’s wrong:** `GetFileReader` returns `resp.Body` as `io.Reader`. Callers `ReadAll` but cannot close. Disk `GetDocument` can return `*os.File` that signing paths do not close.

**Fix:** Change APIs to `io.ReadCloser` (or document and close when `Closer`). Always `defer closer.Close()`.

---

### 1.11 Prefetch only actual images; dedupe URLs per request

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy–Medium |
| **Impact** | Wasted network, memory, worker slots |
| **Files** | `lib/renderer/prefetchImages.go` (~44–125) |

**What’s wrong:**
- Any allowed `https://` string is fetched, not only image URLs (extension filter applies mainly on disallow).
- Arrays/`[]interface{}` are not traversed, so list-item images skip prefetch and hit the browser later.
- Duplicate URLs are fetched repeatedly; no request-local cache.

**Fix:** Require image extension or image content-type; recurse into arrays; dedupe with `map[url]*result` + `singleflight` within a request.

---

### 1.12 Separate worker pools / rename misleading timeout

| | |
|---|---|
| **Severity** | High |
| **Effort** | Easy |
| **Impact** | Contended concurrency; mis-tuned expiry |
| **Files** | `service/configs/espressoconfig.yaml` (~10–12), `lib/workerpool/pool.go` (~28–31), `service/main.go` (~40–70) |

**What’s wrong:** One pool of 6 workers serves image I/O and credential load. `worker_timeout: 310` is passed to `ants.WithExpiryDuration` (idle worker expiry), not a task deadline—so workers can churn every ~310ms idle while requests still lack real timeouts.

**Fix:**
- Rename to `worker_expiry_ms` and set a sane value (tens of seconds+).
- Add real request/task contexts with deadlines.
- After credential caching (1.2), use a dedicated image-fetch pool sized for I/O concurrency.

---

### 1.13 Frontend: axios timeouts + disable double-submit on generate

| | |
|---|---|
| **Severity** | Medium |
| **Effort** | Easy |
| **Impact** | Accidental duplicate expensive renders |
| **Files** | `espresso-ui/src/components/EspressoConsole/apis/index.js`, `TemplateListView.tsx` generate handlers |

**What’s wrong:** Axios calls lack timeout/AbortController; generate UI can fire multiple concurrent PDF requests.

**Fix:** Shared axios instance with timeout; abort on unmount; disable button / show in-flight state; optional request dedupe.

---

### 1.14 Docker: stop `go run` at container start

| | |
|---|---|
| **Severity** | Medium |
| **Effort** | Easy |
| **Impact** | Startup latency, runtime CPU/RSS, supply-chain surface |
| **Files** | `service/Dockerfile` (~1, 60–71) |

**What’s wrong:** Runtime image is `golang:1.23` and `CMD ["go", "run", "-mod=mod", "..."]`, so the service compiles (and may resolve modules) on every start.

**Fix:** Multi-stage build: compile a static binary in a builder stage; run the binary in a slim Chromium-capable image. Reserve `go run` for local compose override only.

---

## 2. High value, medium effort

### 2.1 Cache compiled templates

| | |
|---|---|
| **Severity** | High |
| **Effort** | Medium |
| **Files** | `lib/renderer/pdf.go` (~29–42), MySQL/S3/disk template stores |

Every request fetches template content and reparses with `template.Parse` / `ParseFiles`. Docs already recommend caching hot templates (`docs/Integration.md`).

**Fix:** Process-level cache of `*template.Template` keyed by UUID + version/`updated_at`, with `singleflight` on miss and invalidation on create/update.

---

### 2.2 Size tab pool for real concurrency; add acquisition timeout + backpressure

| | |
|---|---|
| **Severity** | High |
| **Effort** | Medium |
| **Files** | `service/configs/espressoconfig.yaml`, `lib/browser_manager/tabManager.go` (~53–62), HTTP middleware |

`GetTab` blocks forever on `<-pool`. No HTTP semaphore means bursts pile up waiting goroutines.

**Fix:**
- Benchmark memory-per-tab; set pool from target concurrency.
- `GetTab(ctx)` with select on context.
- Middleware: max in-flight PDF gens → `429`/`503` with retry guidance.
- Consider multiple browser processes / horizontal pods for 120K RPM claims.

---

### 2.3 Cross-request image cache

| | |
|---|---|
| **Severity** | High |
| **Effort** | Medium |
| **Files** | `lib/renderer/prefetchImages.go` |

Logos/icons repeat across invoices. Add a bounded LRU (URL/ETag → data URI) with max bytes and TTL.

---

### 2.4 Recycle browser pages; don’t panic on release

| | |
|---|---|
| **Severity** | Medium |
| **Effort** | Medium |
| **Files** | `lib/browser_manager/tabManager.go` (~65–78) |

Release only `SetDocumentContent("")`. Errors `panic`. Long-lived pages retain JS state/memory.

**Fix:** Health check; recreate page after N uses or on error; never panic the process from release failures.

---

### 2.5 Context-aware Rod operations

| | |
|---|---|
| **Severity** | Medium |
| **Effort** | Medium |
| **Files** | `lib/renderer/pdf.go`, `tabManager.go` |

Browser calls ignore cancellation. Canceled clients still consume tabs.

**Fix:** Rod timeout/context wrappers around `SetDocumentContent`, `WaitLoad`, `PDF`.

---

### 2.6 Paginate template listing (API + UI)

| | |
|---|---|
| **Severity** | Medium |
| **Effort** | Medium |
| **Files** | `lib/templatestore/mysqlstore.go` list query, `pdf_generation.go` ListTemplates, `espresso-ui` `TemplateListView.tsx` |

Unpaginated `SELECT` + full client filter/render. Add `LIMIT`/`OFFSET`/`total` and server-side search.

---

### 2.7 Reduce Monaco/editor bundle cost

| | |
|---|---|
| **Severity** | Medium |
| **Effort** | Easy–Medium |
| **Files** | `espresso-ui` CreatePdfTemplate hooks/components, `package.json` |

Full `lodash`, eager `htmlhint`, Monaco on the editor path. Use `lodash/debounce` or a tiny debounce, dynamic-import HTMLHint/Monaco, route-level code splitting.

---

## 3. High value, harder / architectural

### 3.1 True streaming instead of multi-copy buffering

| | |
|---|---|
| **Severity** | High |
| **Effort** | Hard |
| **Files** | `lib/renderer/pdf.go` (~128–150), `generatePdf.go` (~88–123), `streamstore.go` (~21–30), `lib/signer/signer.go` (~252–294) |

Path today: Chrome stream → `[]byte` → `bytes.Reader` → (sign: more buffers) → `StreamStorage` `ReadAll` again → `w.Write(full bytes)`.

**Fix:** Propagate `io.ReadCloser` where possible; `io.Copy` to the response; for signing, add `SignPdfBytes` or temp-file-backed signing; avoid `StreamStorage` re-reading an already-buffered PDF.

---

### 3.2 Signing CPU / allocation hot spots

| | |
|---|---|
| **Severity** | Medium–High |
| **Effort** | Medium–Hard |
| **Files** | `lib/signer/signature.go` (`updateByteRange`, `replaceSignature`, `createSignature`) |

`updateByteRange` scans the whole PDF with `bytes.Index` and reallocates placeholders; `createSignature` concatenates nearly the entire PDF into `sign_content`.

**Fix:** Record placeholder offsets while writing; patch in place; hash ByteRange segments without full concatenation; cache cert-derived PKCS#7 attributes.

---

### 3.3 TSA / OCSP / CRL networking

| | |
|---|---|
| **Severity** | Medium (High if enabled in prod) |
| **Effort** | Medium |
| **Files** | `lib/signer/timestamp.go`, `revocation.go` |

Unbounded `http.Get` / new clients without timeouts or caches. Shared clients, contexts, size caps, and CRL/OCSP caching until `NextUpdate` are required before enabling LTV/TSA at scale.

---

## 4. Lower priority cleanups

| Item | Effort | Notes |
|---|---|---|
| `strings.NewReplacer` for metadata image URL substitution (`parser.go`) | Easy | Avoid O(images × HTML) copies |
| Normalize allowlist domains once; map/suffix match (`urlallow.go`) | Easy | Less CPU per hijacked request |
| Avoid embedding `output_file_bytes` in JSON when stream storage is used | Easy | Base64 JSON bloat |
| Re-enable bounded Chromium cache for allowlisted static assets if safe | Medium | Trade security review vs repeat fetches |
| Lazy-warm tab pool instead of eager 50 pages | Medium | Lower idle RSS |
| Gated `/debug/pprof` + Prometheus metrics | Easy–Medium | Essential for validating the above |

---

## 5. Observability gap (blocks proving the 200ms / 120K claims)

There are no Prometheus/expvar/pprof hooks on the service (`service/main.go` only registers business routes + CORS). Without them, pool starvation, image-fetch stalls, and GC pressure are guesswork.

**Minimum metrics to add:**
- Request duration histogram by route/status
- Phase timings: template fetch, prefetch, template exec, browser PDF, sign, store
- Tab pool: available / wait time / acquire failures
- Worker pool: running / queued / submit errors
- Image fetch: count, bytes, errors, latency
- MySQL pool stats
- PDF size bytes

Expose pprof behind auth or internal network only.

---

## 6. What’s already good (keep these)

- Single long-lived Chromium + tab pool (`lib/browser_manager`) instead of browser-per-request.
- PDF stream closed before tab release (`lib/renderer/pdf.go`) — avoids Chrome IO handle leaks.
- Template execution buffer `sync.Pool` (`lib/renderer/parser.go`).
- Parallel credential load overlapping render (`generatePdf.go`) — good pattern once replaced by a cache hit / no-op.
- S3 uploader buffer providers (`lib/s3/s3.go`).
- Browser request filter blocking non-HTTPS / non-allowlisted URLs.
- Library default no-op logger (`lib/logger`) so unused logging stays cheap unless wired.

---

## 7. Suggested implementation order

1. **Week-zero safety:** 1.1 (adapter reuse), 1.5 (WaitGroup hang), 1.6 (HTTP timeouts/limits), 1.8 (S3 part size), 1.10 (close readers).
2. **Hot-path latency:** 1.2 (cred cache), 1.3 (late GetTab), 1.4 + 1.11 (image fetch discipline), 1.7 (logging).
3. **Capacity:** 1.9 + 1.12 (pools), 2.2 (tab backpressure), metrics (section 5).
4. **Scale features:** 2.1 (template cache), 2.3 (image cache), 3.1–3.2 (streaming + signing allocs), Docker binary build (1.14).

---

## 8. Quick reference checklist

- [ ] Stop creating MySQL adapters per `/generate-pdf-stream` request  
- [ ] Cache cert/key; no OpenSSL per signature  
- [ ] `GetTab` only around browser work  
- [ ] Image HTTP: timeout, context, size cap, image-only, dedupe  
- [ ] Fix prefetch `wg.Add` / submit-error hang  
- [ ] `http.Server` timeouts + `MaxBytesReader`  
- [ ] JSON logging, non-debug default, less hot-path Info  
- [ ] Fix `downloaderPartSize` units  
- [ ] MySQL `SetMaxOpenConns` / idle / lifetime  
- [ ] Close S3/disk bodies  
- [ ] Template cache + tab acquire timeout + in-flight limit  
- [ ] Stream PDFs without triple buffering  
- [ ] Metrics + pprof  
- [ ] Compile binary in Docker; don’t `go run` in prod  

---

*This document is an analysis-only deliverable; no runtime behavior was changed in the accompanying PR.*
