# REST API

Interactive documentation: **http://127.0.0.1:8000/docs** (Swagger UI) and `/redoc`.
All endpoints are under `/api`. Only localhost host names are accepted.

| Method | Path | Purpose | Notes |
|---|---|---|---|
| GET | `/api/health` | Service status, supported formats, YARA rule count, model availability | |
| POST | `/api/scans` | Upload a file (multipart field `file`) and start a scan | 202 `{id}` · 400 empty · 413 too large · 415 unsupported · rate-limited |
| GET | `/api/scans/{id}/progress` | Current stage and percent | poll every ~500 ms |
| GET | `/api/scans/{id}` | Full result | |
| GET | `/api/scans` | History: `q`, `file_format`, `classification`, `date_from`, `date_to`, `limit`, `offset` | |
| DELETE | `/api/scans/{id}` | Delete one record (and any sanitized copy) | 204 |
| DELETE | `/api/scans?confirm=true` | Delete all history | 204; 400 without `confirm` |
| GET | `/api/reports/{id}` | PDF report | 409 if the scan has not finished |
| POST | `/api/text/analyze` | `{ "text": "…" }`: scam analysis of pasted text | 400 empty · 413 > 20,000 chars · rate-limited |
| GET | `/api/apk/categories` | App categories for contextual analysis | |
| POST | `/api/apk/{id}/context` | `{ "category": "banking" }`: re-evaluate permissions | malware score unchanged · rate-limited |
| GET | `/api/sanitize/{id}` | Sanitizable elements in a scanned PDF | 400 if not a PDF |
| POST | `/api/sanitize/{id}` | Options (booleans, all optional): create a sanitized copy and rescan | 410 if the original has expired · rate-limited |
| GET | `/api/sanitize/download/{record_id}` | Download the sanitized PDF | 410 when expired |
| GET | `/api/dashboard` | Aggregated statistics | |
| GET | `/api/models` | All model statuses, metrics, evaluation reports | |
| GET | `/api/models/{key}` | Full metadata for one model | |
| POST | `/api/models/reload` | Reload models from `trained_models/` | rate-limited |

Example:

```bash
curl -F "file=@demo_files/javascript_openaction_demo.pdf" http://127.0.0.1:8000/api/scans
curl http://127.0.0.1:8000/api/scans/<id>
curl -X POST -H "Content-Type: application/json" -d '{"text":"Your account is blocked, share OTP"}' http://127.0.0.1:8000/api/text/analyze
```
