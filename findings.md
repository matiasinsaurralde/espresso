# Espresso Security Review — Exploitable Findings

**Scope:** `/workspace` (Go PDF service under `service/` + `lib/`, Next.js UI under `espresso-ui/`)  
**Method:** Manual data-flow analysis of HTTP → storage → renderer → Chromium → response paths, plus `gosec`, `govulncheck`, and `npm audit`.  
**Filter:** Only issues with a concrete, attacker-reachable exploit path are listed. Hardening gaps without a working exploit chain are omitted.

**Default deployment assumptions** (from `service/configs/espressoconfig.yaml` + `service/docker-compose.yml`):

- API listens on `:8081` and is published to the host
- UI listens on `:3000` and is published to the host
- `template_storage.storage_type = mysql`
- `file_storage.storage_type = disk`
- No authentication middleware on any route

---

## Finding 1 — Critical: Pre-auth RCE via Next.js React Flight / RSC (`next@15.2.1`)

### Impact
Remote code execution in the `espresso-ui` container/process if port `3000` is reachable.

### Evidence
- UI pins vulnerable Next.js: `espresso-ui/package.json` → `"next": "15.2.1"`
- App Router layout (`espresso-ui/src/app/`) enables React Server Components by default
- Production image runs `next start` (`espresso-ui/Dockerfile`) and publishes `3000:3000` (`service/docker-compose.yml`)
- `npm audit --omit=dev` reports **critical** advisory [GHSA-9qr9-h5gf-34mp](https://github.com/advisories/GHSA-9qr9-h5gf-34mp) (“Next.js is vulnerable to RCE in React flight protocol”) plus additional high-severity Next DoS/authz advisories on the same version

### Data flow
```
Attacker → HTTP to espresso-ui:3000 (RSC / Flight endpoints)
        → vulnerable Next.js 15.2.1 request deserialization
        → arbitrary code execution in Node process
```

### Exploitability
Unauthenticated, network-only. No application-level auth exists in front of the UI. Fix available upstream (`next@15.5.20` per audit).

### Remediation
Upgrade `next` (and `eslint-config-next`) to a patched release; rebuild the UI image; restrict exposure of `:3000` until patched.

---

## Finding 2 — Critical: Unauthenticated arbitrary filesystem write via `/generate-pdf`

### Impact
Any client that can reach `:8081` can write attacker-controlled PDF bytes to an arbitrary path writable by the service user (`chrome` in Docker), enabling overwrite of application files, shared volumes, or other writable locations for persistence / sabotage.

### Evidence
- Default config: `file_storage.storage_type: "disk"` (`service/configs/espressoconfig.yaml`)
- Route registered with no auth: `service/controller/pdf_generation/register.go` (`/generate-pdf`)
- Request field `output_file_path` is attacker-controlled (`service/controller/pdf_generation/request.go`)
- Path is passed unchanged into storage: `generateDoc.GeneratePDF` → `PostDocumentRequest.FilePath` (`service/internal/service/generateDoc/generatePdf.go`)
- Disk adapter creates parent dirs and opens the path with no jail/allowlist:

```go
// lib/templatestore/diskstore.go
dir := filepath.Dir(req.FilePath)
os.MkdirAll(dir, 0755)
file, err := os.Create(req.FilePath)
```

`gosec` also flags related unsafe file use in `lib/templatestore/diskstore.go` (G301) and other `G304` path sinks.

### Data flow
```
POST /generate-pdf
  JSON.output_file_path  ──► PDFDto.OutputTemplatePath
                         ──► FileStorageAdapter.PutDocument
                         ──► DiskTemplateStorage.PutDocument
                         ──► os.MkdirAll + os.Create(arbitrary path)
  JSON.content + template ──► Chromium PDF bytes written to that path
```

### PoC sketch
```http
POST /generate-pdf HTTP/1.1
Content-Type: application/json

{
  "input_template_uuid": "template-1-uuid",
  "content": {},
  "pdf_params": { "is_single_page": false },
  "output_file_path": "/tmp/espresso-pwned.pdf"
}
```

(Use any existing template id from `/list-templates`, or create one via Finding 5.)

### Remediation
- Require authentication/authorization on all mutating endpoints
- Jail disk output under a fixed base directory; reject absolute paths and `..`
- Prefer stream/S3 adapters for untrusted callers; never take raw host paths from JSON

---

## Finding 3 — High: Stored XSS in template console (sandbox escape)

### Impact
Attacker-stored HTML/JS executes in the browser of any operator who previews a template. With `sandbox="allow-scripts allow-same-origin"` (and the editor iframe with **no** sandbox), script runs in the UI origin and can remove its sandbox / access same-origin state — full compromise of the Espresso console session/context.

### Evidence
**Sink (list preview):**
```tsx
// espresso-ui/src/components/TemplateListView.tsx
<iframe
  srcDoc={iframeSrcDoc}
  sandbox="allow-same-origin allow-scripts"
/>
```

**Sink (editor preview — unsandboxed):**
```jsx
// espresso-ui/.../IframePreview/index.jsx
<iframe ref={iframeRef} {...iframeSrc} />  // srcDoc, no sandbox
```

**Unescaped interpolation:**
```js
// espresso-ui/src/components/EspressoConsole/helper/index.js
htmlTemplate.replace(/{{\.(\w+(?:\.\w+)*)}}/g, (_, key) => {
  // returns raw JSON string values — no HTML escaping
});
```

**Source (unauthenticated store):**
- `POST /create-template` stores arbitrary `template_html` + `json` (`service/controller/pdf_generation/pdf_generation.go`)
- `GET /get-template` returns that HTML to the UI for preview

### Data flow
```
Attacker POST /create-template { template_html: "<script>…</script>", json: "…" }
        ──► MySQL templates.template_content
Victim clicks Preview
        ──► GET /get-template
        ──► getHtmlFromHtmlTemplate (no escaping)
        ──► iframe srcDoc (+ scripts + same-origin)
        ──► JS in espresso-ui origin
```

### PoC sketch
1. `POST /create-template` with `template_html` containing `<img src=x onerror="/* payload */">` (or a full HTML document with `<script>`).
2. Open UI template list → Preview the new template.
3. Payload executes; with `allow-same-origin` + `allow-scripts`, the frame can escalate out of the sandbox.

### Remediation
- Never combine `allow-scripts` with `allow-same-origin` for untrusted HTML
- Render previews in a null-origin sandboxed iframe (`sandbox=""` or `allow-scripts` only) or a separate origin
- Treat templates as untrusted; authenticate template mutation; sanitize or avoid `srcDoc` for stored content

---

## Finding 4 — High: Unauthenticated use of server signing credentials

### Impact
Anyone who can call the API can produce PDFs digitally signed with the service’s configured X.509 certificate/private key, undermining trust in “signed by Espresso/org” documents.

### Evidence
- `/generate-pdf-stream` is registered without auth (`register.go`)
- `sign_pdf: true` loads `digital_certificates.cert1` from config and signs (`pdf_generation.go` → `certmanager.LoadSigningCredentials` → `signer.SignPdfStream`)
- `/generate-pdf` similarly accepts `sign_params` with caller-selected `cert_config_key`
- Private key material and passwords ship in repo/config for local/demo use (`service/configs/espressoconfig.yaml`, `service/inputfiles/certificates/`)

### Data flow
```
POST /generate-pdf-stream { template_uuid, content, sign_pdf: true }
  ──► CertConfigKey = "digital_certificates.cert1"
  ──► LoadSigningCredentials(cert.pem, encrypted key, password)
  ──► SignPdfStream(pdfBytes, cert, privateKey)
  ──► application/pdf response (cryptographically signed)
```

### Remediation
- Gate signing behind strong authZ (and preferably a separate signing service/role)
- Do not allow callers to select arbitrary `cert_config_key`
- Keep production private keys out of the image/repo; use a secrets manager / HSM

---

## Finding 5 — High: Unauthenticated template store takeover (IDOR / missing authZ)

### Impact
Complete read/write control of all HTML templates used for PDF generation and UI preview: list every template, fetch raw HTML/JSON, insert malicious templates that feed Findings 3 and 4 and poison future PDF output.

### Evidence
No auth on:

| Endpoint | Capability |
|---|---|
| `GET /list-templates` | Enumerate all template IDs/names |
| `GET /get-template?template_id=` | Read full HTML + JSON schema |
| `POST /create-template` | Insert arbitrary HTML/JSON |

Handler code returns global MySQL rows with no tenant/owner check (`mysqlstore.go` `ListTemplates` / `GetTemplateContent` / `CreateTemplate`). Seeded IDs such as `template-1-uuid` are public in `mysql-init/01-init-db.sql`.

### Data flow
```
Unauthenticated client
  → /list-templates → all TemplateInfo rows
  → /get-template?template_id=… → template_content (HTML)
  → /create-template → INSERT attacker HTML
  → later /generate-pdf-stream uses that HTML inside Chromium
```

### Remediation
Authenticate every template API; enforce object-level authorization; separate “untrusted draft” from “production” templates; disable public create in shared environments.

---

## Finding 6 — High: Remote DoS — nil dereference crash on `/generate-pdf`

### Impact
A single request can panic the HTTP goroutine / process. There is no `recover` middleware around the mux, so this is an availability kill switch against the PDF service.

### Evidence
`PdfParams` is optional in the request struct (`request.go`), but after a nil check that only protects PDF settings construction, the code still dereferences `pdfParams`:

```go
// service/internal/service/generateDoc/generatePdf.go
if pdfParams != nil {
    pdfSettings = createPdfSettingsFromParams(pdfParams)
} else {
    pdfSettings = &proto.PagePrintToPDF{}
}
// ...
IsSinglePage: pdfParams.IsSinglePage, // panic if pdfParams == nil
```

### Data flow
```
POST /generate-pdf  (omit "pdf_params")
  → GeneratePDF handler
  → generateDoc.GeneratePDF
  → pdfParams.IsSinglePage  → nil pointer panic → service crash/instability
```

### PoC sketch
```http
POST /generate-pdf HTTP/1.1
Content-Type: application/json

{
  "input_template_uuid": "template-1-uuid",
  "content": {},
  "output_file_path": "/tmp/x.pdf"
}
```

### Remediation
Nil-check before `pdfParams.IsSinglePage` (default `false`); add panic recovery middleware; add a regression test.

---

## Finding 7 — High: Unauthenticated resource-exhaustion DoS

### Impact
Attackers can exhaust memory/CPU/Chromium tabs and stall or crash the service without credentials.

### Evidence
- `io.ReadAll(r.Body)` with no `http.MaxBytesReader` on `/generate-pdf`, `/generate-pdf-stream`, `/create-template` (`pdf_generation.go`)
- Image prefetch uses an `http.Client` with **no timeout** and `io.ReadAll` on the full response (`lib/renderer/prefetchImages.go`)
- Server started via `http.ListenAndServe` with **no** `ReadHeaderTimeout` / `ReadTimeout` / `WriteTimeout` / `IdleTimeout` (`service/main.go`)
- Each generate path acquires a headless Chromium tab (`renderer.GetHtmlPdf` → `browser_manager.GetTab`) and renders attacker-influenced HTML
- Worker pool size is finite (`workerpool.worker_count: 6`) — easy to saturate

### Data flow
```
Large/slow requests or many parallel /generate-pdf* calls
  → unbounded body + image buffers in memory
  → Chromium tab pool / worker pool saturation
  → service unavailability
```

### Remediation
Cap body sizes; set server timeouts; bound image download size/time; rate-limit generate endpoints; fail closed when pools are saturated.

---

## Finding 8 — High: Wildcard CORS turns browser into API client against the unauthenticated service

### Impact
Any malicious origin can invoke Espresso APIs from a victim’s browser whenever that browser can reach the API (public IP, VPN, or `localhost:8081`). Combined with Findings 2–7, this enables drive-by template injection, signing abuse, and DoS without the attacker hosting a direct TCP client to the target network.

### Evidence
```go
// service/main.go
w.Header().Set("Access-Control-Allow-Origin", "*")
w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
w.Header().Set("Access-Control-Allow-Headers", "..., Authorization")
```

UI hardcodes `http://localhost:8081` (`espresso-ui/src/components/EspressoConsole/apis/index.js`), so local Quick Start deployments are reachable from other tabs as `localhost`.

### Data flow
```
Victim visits attacker.com
  → JS fetch/XHR to http://localhost:8081/create-template (CORS allows *)
  → Finding 3/5 payload stored
  → or /generate-pdf with hostile output_file_path (Finding 2)
```

### Remediation
Remove `*`; allow only explicit UI origins; add auth so a browser session alone is insufficient; do not expose the API on loopback/host without auth in shared/dev machines.

---

## Finding 9 — Medium: Default Compose exposes MySQL with hardcoded credentials

### Impact
On the documented Quick Start (`docs/QuickStart.md` / `docker-compose`), MySQL is published to the host as `3308:3306` with known credentials (`pdf_user` / `pdf_password`, root `rootpassword`). An attacker on the same network (or any host exposure) can directly read/modify the `templates` table, bypassing the HTTP API and planting XSS/PDF payloads.

### Evidence
```yaml
# service/docker-compose.yml
MYSQL_ROOT_PASSWORD: rootpassword
MYSQL_USER: pdf_user
MYSQL_PASSWORD: pdf_password
ports:
  - "3308:3306"
```

DSN in config matches: `pdf_user:pdf_password@tcp(mysql:3306)/pdf_templates...`

### Data flow
```
Attacker → tcp://host:3308 (mysql)
        → SELECT/UPDATE templates
        → poisoned template_content served by /get-template and PDF pipeline
```

### Remediation
Do not publish DB ports by default; use strong unique secrets; bind to localhost only if local admin access is required.

---

## Conditional / config-dependent (still exploitable when enabled)

### Finding 10 — Medium: Arbitrary template file read when `template_storage.storage_type=disk`

If operators switch template storage to `disk`, `input_file_path` from `/generate-pdf` flows to `DiskTemplateStorage.GetTemplate` → `template.ParseFiles(templatePath)` with no base-directory restriction (`lib/templatestore/diskstore.go`). That yields arbitrary file read of parseable files (and error-message leakage of path contents/presence). Not reachable under the default MySQL template adapter, but the code path has no safety rail.

---

## Tools run (supplemental)

| Tool | Result used |
|---|---|
| Manual data-flow review | Primary source of Findings 2–10 |
| `npm audit --omit=dev` | Finding 1 (`next@15.2.1` critical RCE) |
| `gosec ./...` (lib/service) | Corroborated unsafe file path / permissions in disk store |
| `govulncheck ./...` | Stdlib/module vulns present; only app-reachable logic bugs above were promoted to findings |

## Out of scope / not reported as exploitable here

- SSRF via image prefetch / Chromium: HTTPS + domain allowlist (`lib/browser_manager/urlallow.go`, `requestFilter.go`) blocks default internal-target SSRF; no bypass demonstrated against the default allowlist
- Axios/lodash advisories: no attacker-controlled axios config merge or `_.template` usage found in this UI
- Placeholder AWS keys (`xxxxx-...`) in compose/config: not live credentials
- `SignPDF` handler: exists but is **not** registered on the mux (not currently exposed)

---

## Priority fix order

1. Patch/upgrade Next.js (Finding 1) and isolate `:3000`
2. Add authentication to all API routes; remove disk path control from clients (Findings 2, 4, 5, 8)
3. Fix XSS preview sandboxing + escape template interpolation (Finding 3)
4. Fix nil `pdf_params` panic + add timeouts/body limits (Findings 6, 7)
5. Lock down Compose network exposure / DB credentials (Finding 9)
