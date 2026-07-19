# Espresso — Security Review Findings

**Scope:** `matiasinsaurralde/espresso` (Go PDF-generation service in `service/` + `lib/`, and the Next.js UI in `espresso-ui/`).
**Method:** Manual source + data-flow analysis from the HTTP entry points (`service/controller/pdf_generation`) through the rendering, storage, browser, and signing layers. (Static tooling such as `gosec`/`semgrep` could not be installed in this environment due to egress restrictions, so findings below are derived from manual tracing.)
**Date:** 2026-07-19

Findings are ordered by exploitability / severity, most serious first.

---

## 1. Unauthenticated arbitrary file write / path traversal via `output_file_path` (CRITICAL)

**Endpoint:** `POST /generate-pdf`
**Sink:** `lib/templatestore/diskstore.go` → `DiskTemplateStorage.PutDocument`
**Default config:** `file_storage.storage_type: "disk"` (`service/configs/espressoconfig.yaml`)

### Data flow
1. `GeneratePDF` handler reads the JSON body into `GeneratePDFRequest` and copies `OutputFilePath` verbatim into the DTO:
   ```go
   // service/controller/pdf_generation/pdf_generation.go
   generatePdfReq := &generateDoc.PDFDto{
       ...
       OutputTemplatePath: req.OutputFilePath, // attacker-controlled
   }
   ```
2. `generateDoc.GeneratePDF` passes it straight to the file store:
   ```go
   // service/internal/service/generateDoc/generatePdf.go
   docReq := &templatestore.PostDocumentRequest{
       FilePath:   req.OutputTemplatePath, // attacker-controlled
       FileS3Path: req.OutputTemplatePath,
   }
   resp, err := (*fileStoreAdapter).PutDocument(ctx, docReq, &pdfReader)
   ```
3. With the default `disk` file store, the path is used with **no validation, no `filepath.Clean`, no base-directory containment**:
   ```go
   // lib/templatestore/diskstore.go
   dir := filepath.Dir(req.FilePath)
   os.MkdirAll(dir, 0755)          // creates arbitrary directories
   file, err := os.Create(req.FilePath) // creates/overwrites arbitrary file
   io.Copy(file, *reader)          // writes the generated PDF bytes
   ```

### Impact
Any unauthenticated network client can create or **overwrite any file** the service user (`chrome`) can write, at any absolute or relative path (`../`, `/app/espresso/...`, etc.). The written content is a syntactically valid PDF whose body is influenced by the attacker's template + `content`.

Because `service/docker-compose.yml` bind-mounts host directories into the container (`../service:/app/espresso/service`, `./configs:/app/espresso/configs`, `../service/inputfiles`), these writes **persist onto the host filesystem**. Concrete abuse:
- Overwrite the signing private key / cert (`service/inputfiles/certificates/key_pkcs8_encrypted.pem`) or `configs/espressoconfig.yaml` → integrity loss / denial of service.
- Overwrite `service/main.go` (the container runs `go run -mod=mod main.go`) → service fails to restart (DoS).
- Arbitrary directory creation and disk exhaustion.

A valid `input_template_uuid` is required, but that bar is trivial: two templates are seeded (`template-1-uuid`, `template-2-uuid`) and `/create-template` is itself unauthenticated.

### Proof of concept
```bash
curl -s http://TARGET:8081/generate-pdf -H 'Content-Type: application/json' -d '{
  "input_template_uuid": "template-2-uuid",
  "content": {"invoice_id":"x","customer_name":"x","date":"x"},
  "output_file_path": "/app/espresso/configs/espressoconfig.yaml",
  "pdf_params": {}
}'
```

### Remediation
- Reject absolute paths and any path containing `..`; resolve against a fixed base directory and verify with `filepath.Clean` + prefix check (or `os.Root` in Go 1.24+).
- Do not let the client choose the on-disk output path at all — generate a server-side name (e.g. from the request UUID) and only accept a relative filename.

---

## 2. No authentication / authorization on any endpoint + wildcard CORS (HIGH)

**Files:** `service/main.go` (`enableCORS`), `service/controller/pdf_generation/register.go`

Every route (`/generate-pdf`, `/generate-pdf-stream`, `/create-template`, `/list-templates`, `/get-template`) is served with **no authentication, no authorization, and no rate limiting**. The only middleware is a permissive CORS handler that sets:
```go
w.Header().Set("Access-Control-Allow-Origin", "*")
w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
w.Header().Set("Access-Control-Allow-Headers", "..., Authorization")
```

### Impact
- Anyone who can reach the service can list **all** stored templates (`/list-templates`) and read any template's full HTML + JSON schema (`/get-template?template_id=...`) — a cross-tenant data-exposure issue since there is no per-template ownership.
- Anyone can create templates and drive PDF generation (the enabler for finding #1).
- `Access-Control-Allow-Origin: *` means any website a victim visits can script these endpoints from the victim's browser (relevant when the service is reachable on an internal network / localhost). Since there are no cookies/credentials, the main CORS risk is amplifying reachability of the unauthenticated API from arbitrary web origins.

### Remediation
Add an authentication layer (API key / mTLS / signed request) and per-object authorization. Replace the wildcard CORS origin with an explicit allowlist, and don't reflect `Authorization` as an allowed header on a `*` origin.

---

## 3. Arbitrary local file read via `input_file_path` when disk template storage is used (MEDIUM)

**Endpoint:** `POST /generate-pdf`
**Sink:** `lib/templatestore/diskstore.go` → `DiskTemplateStorage.GetTemplate` → `template.ParseFiles(req.TemplatePath)`
**Condition:** `template_storage.storage_type: "disk"` (a documented, supported option; not the shipped default of `mysql`).

### Data flow
`req.InputFilePath` → `PDFDto.InputTemplatePath` → `renderer.GetHtmlPdfInput.TemplateRequest.TemplatePath` → `DiskTemplateStorage.GetTemplate`:
```go
templatePath := req.TemplatePath          // attacker-controlled, unvalidated
templateFile, err := template.ParseFiles(templatePath)
```
The file at any attacker-supplied path is read and parsed as a Go `text/template`, then executed and rendered into the returned document. With a template store that returns bytes to the caller, the file contents are disclosed to the attacker.

### Impact
When the disk template adapter is enabled, an unauthenticated attacker can read arbitrary files readable by the service user (`/etc/passwd`, mounted secrets, certs) and have them embedded into rendered output. Note the same latent sink exists in `SignPDF` → `GetDocument` (disk `os.Open`), but that handler is currently **not registered** in the mux, so it is dormant rather than reachable today.

### Remediation
Constrain template/file paths to a fixed base directory (clean + prefix-check, or `os.Root`). Reject absolute paths and `..`.

---

## 4. Templates parsed with `text/template`, not `html/template` → HTML/JS injection into rendered pages (MEDIUM)

**Files:** `lib/renderer/pdf.go`, `lib/renderer/parser.go`, `lib/templatestore/*` (all use `text/template`).

User-supplied `content` JSON values are interpolated into the template with **no contextual HTML escaping** (`text/template` performs none). The seeded templates inject values directly into markup (`<img src="{{.company_logo}}">`, `{{.customer_name}}`, etc.). An attacker who controls `content` (or the template body via `/create-template`) can inject arbitrary HTML/JS/CSS that the headless Chrome instance then renders.

### Impact
- **Stored/rendered content injection** in the generated PDF (e.g. injected markup, overlaid content, CSS exfil attempts).
- Injected `<script>` executes in the render context. Outbound exfiltration is constrained by the request allowlist (finding #5 / the request hijacker), but combined with `--disable-web-security` and permitted `data:`/`blob:` schemes it broadens the blast radius and should not be relied on as the only control.
- Because templates are shared and world-readable/writable (finding #2), a malicious template authored by one client is executed on behalf of others.

### Remediation
Render with `html/template` so interpolated data is contextually escaped, or strictly separate untrusted data from markup. Treat template bodies as untrusted and sandbox the renderer.

---

## 5. Stored XSS via unsandboxed `srcDoc` iframe in the UI preview (MEDIUM)

**File:** `espresso-ui/src/components/EspressoConsole/CreatePdfTemplate/Components/IframePreview/index.jsx`

```jsx
const iframeSrc = isEmpty(srcDoc) ? { src } : { srcDoc };
return <iframe ref={iframeRef} {...iframeSrc} className={iframeClassname} />;
```
Template HTML is injected into an iframe via `srcDoc` **without a `sandbox` attribute**. The template content comes from `/get-template` / `/list-templates`, which (per finding #2) return any client's templates.

### Impact
A malicious template created by anyone via the unauthenticated `/create-template` API executes JavaScript in the UI's origin (`localhost:3000`) whenever another operator previews or opens it — i.e. stored XSS against the admin console, with no isolation between the preview and the parent app.

### Remediation
Add `sandbox` (e.g. `sandbox=""` or `sandbox="allow-same-origin"`-free minimal set) to the preview iframe, and set a restrictive CSP on the UI. Do not render untrusted template HTML in a same-origin context.

---

## 6. Browser launched with `--disable-web-security` and site isolation disabled (LOW / hardening)

**File:** `lib/browser_manager/initialize.go`

The headless Chrome is launched with `--disable-web-security`, `--disable-site-isolation-trials`, and `--force-fieldtrials=SiteIsolationExtensions/Disable`. This removes same-origin policy and cross-site process isolation for all rendered content. Given that rendered HTML is attacker-influenced (finding #4), this materially weakens the last line of defense between a malicious template and any content/URLs the render context can reach. The request hijacker allowlist is the only remaining control.

**Remediation:** Remove `--disable-web-security` and keep site isolation enabled unless there is a hard functional requirement; if one exists, document and compensate for it.

---

## 7. SSRF hardening gaps in the image allowlist (LOW)

**Files:** `lib/browser_manager/urlallow.go`, `lib/renderer/prefetchImages.go`, `lib/browser_manager/requestFilter.go`

The allowlist model (`IsURLAllowed`) is reasonably tight: `https`-only, exact host match or a single alphanumeric sub-label, and redirects are disabled (`http.ErrUseLastResponse`). Residual weaknesses:
- Validation is **name-based only** — there is no check on the resolved IP, so an allowlisted (or attacker-influenced) hostname that resolves to a private/link-local address (e.g. `169.254.169.254`, RFC1918) would be fetched. This also leaves a DNS-rebinding-style window since the allowlist check and the actual `GET` resolve independently.
- The request hijacker permits `data`, `blob`, and `about` schemes unconditionally (`isLocalScheme`), which combined with `--disable-web-security` widens what injected content can load.

**Impact is limited** in the default config because the allowlisted domains are external CDNs the attacker doesn't control — hence LOW — but the model should not be relied upon for internal-network protection as written.

**Remediation:** After resolving, reject responses whose connection IP is private/loopback/link-local (custom `DialContext`/`Control`), and re-validate the host post-redirect (already effectively blocked). Consider dropping `blob`/`data` if not required.

---

## 8. Nil-pointer dereference DoS when `pdf_params` is omitted (LOW)

**File:** `service/internal/service/generateDoc/generatePdf.go`

`GeneratePDF` (the `/generate-pdf` handler path) does:
```go
pdfParams := req.PdfParams            // nil if "pdf_params" omitted
...
IsSinglePage: pdfParams.IsSinglePage, // nil dereference -> panic
```
A request without `pdf_params` panics the handler goroutine. `net/http` recovers per-request, so impact is a 500 rather than a full crash, but it is an unhandled input-driven panic and should be fixed with a nil guard/default.

---

## 9. Insecure defaults & secret hygiene (LOW / INFO)

- **Hardcoded credentials in VCS:** `service/docker-compose.yml` (`MYSQL_ROOT_PASSWORD: rootpassword`, `pdf_user:pdf_password`) and `configs/espressoconfig.yaml` (`mysql.dsn`, cert `key_password: "test"`). Rotate and move to secrets management; don't commit real secrets.
- **TLS verification bypass available via config:** `lib/s3/s3.go` `WithCustomTransport` sets `InsecureSkipVerify: true`. Ensure this is never enabled in production.
- **Private key decryption shells out to `openssl`** writing the encrypted and decrypted keys to temp files (`lib/certmanager/certmanager.go` `parseEncryptedPKCS8PrivateKey`). The decrypted key transiently lands on disk (mode `0600`, then `os.Remove`), and depends on an external binary + argument-passed password. Prefer an in-process PKCS#8 decryptor (e.g. a maintained Go PKCS#8 library) to avoid writing plaintext keys to disk.

---

## Summary table

| # | Finding | Severity | Auth required | Default config affected |
|---|---------|----------|---------------|-------------------------|
| 1 | Arbitrary file write via `output_file_path` | Critical | No | Yes (disk file store) |
| 2 | No auth/authz + wildcard CORS on all routes | High | No | Yes |
| 3 | Arbitrary file read via `input_file_path` | Medium | No | Only if template store = disk |
| 4 | `text/template` HTML/JS injection | Medium | No | Yes |
| 5 | Unsandboxed `srcDoc` iframe → stored XSS | Medium | No | Yes (UI) |
| 6 | `--disable-web-security` / no site isolation | Low | n/a | Yes |
| 7 | SSRF allowlist is name-based only | Low | No | Yes |
| 8 | Nil-deref DoS on missing `pdf_params` | Low | No | Yes |
| 9 | Insecure defaults / secret hygiene | Low/Info | n/a | Yes |

The two findings that most warrant immediate attention are **#1 (unauthenticated arbitrary file write)** and **#2 (no authentication)** — together they let any unauthenticated client that can reach the service tamper with files on the host.
