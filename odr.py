#!/usr/bin/env python3
"""Open Disclosure Registry (ODR) - Phase 1 prototype.

A standard-library web app that hashes documents in the browser, records
metadata and hashes in a JSONL register, maintains a local hash chain, verifies
files against records, and exports provisional-filing packets.

Run:
    python3 odr.py
    # http://127.0.0.1:8090

Environment:
    ODR_PORT: HTTP port (default 8090)
    ODR_DATA: data directory (default ./data beside this file)
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import pathlib
import re
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


ROOT = pathlib.Path(
    os.environ.get("ODR_DATA", pathlib.Path(__file__).parent / "data")
)
ROOT.mkdir(parents=True, exist_ok=True)
RECORDS = ROOT / "records.jsonl"
ANCHORS = ROOT / "anchors.jsonl"
PUBLISHED = ROOT / "published"
PUBLISHED.mkdir(exist_ok=True)
LOCK = threading.Lock()
GENESIS = "0" * 64
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_PUBLISH_BYTES = 10 * 1024 * 1024
MODES = ("sealed", "published")


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def anchor_hash(prev: str, record_id: str, document_hash: str, anchored_at: str) -> str:
    """Mock anchor: a hash-chain entry. Replace with OpenTimestamps in Phase 2."""
    payload = f"{prev}:{record_id}:{document_hash}:{anchored_at}".encode()
    return sha256_bytes(payload)


def _append(path: pathlib.Path, row: dict) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")


def _read(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def load_records() -> list[dict]:
    return _read(RECORDS)


def load_anchors() -> list[dict]:
    return _read(ANCHORS)


def get_record(record_id: str) -> dict | None:
    for row in load_records():
        if row["record_id"] == record_id:
            return row
    return None


def get_anchor(record_id: str) -> dict | None:
    for row in load_anchors():
        if row["record_id"] == record_id:
            return row
    return None


def verify_chain(anchors: list[dict] | None = None) -> tuple[bool, str]:
    """Check that every anchor links to the one before it."""
    anchors = load_anchors() if anchors is None else anchors
    prev = GENESIS
    for i, row in enumerate(anchors, start=1):
        if row.get("seq") != i:
            return False, f"anchor {i}: bad sequence number"
        if row.get("prev") != prev:
            return False, f"anchor {i}: prev does not match the previous anchor"
        expect = anchor_hash(
            prev,
            row.get("record_id", ""),
            row.get("document_hash", ""),
            row.get("anchored_at", ""),
        )
        if row.get("anchor_hash") != expect:
            return False, f"anchor {i}: hash does not match its content (tampered)"
        prev = row["anchor_hash"]
    return True, f"chain ok: {len(anchors)} anchor(s), head {prev[:16]}..."


def make_record(payload: dict) -> tuple[dict | None, str | None]:
    """Validate input, store the record, anchor it, and return (record, error)."""
    if not isinstance(payload, dict):
        return None, "Request body must be a JSON object."

    title = str(payload.get("title", "")).strip()
    document_hash = str(payload.get("document_hash", "")).lower()
    mode = str(payload.get("mode", "sealed")).lower()
    field = str(payload.get("field", "")).strip()
    inventor = str(payload.get("inventor_name", "")).strip()
    license_ = str(payload.get("license", "")).strip()
    priority = str(payload.get("priority_claim", "")).strip()
    if not title or len(title) > 200:
        return None, "Title is required (max 200 characters)."
    if not HEX64.fullmatch(document_hash):
        return None, "document_hash must be a 64-character lowercase hex SHA-256."
    if mode not in MODES:
        return None, "mode must be 'sealed' or 'published'."
    if priority and get_record(priority) is None:
        return None, "priority_claim must name an existing record_id."

    storage_uri = ""
    if mode == "published":
        raw = payload.get("file_b64")
        if not raw:
            return None, "Published mode needs file_b64."
        try:
            data = base64.b64decode(raw, validate=True)
        except (ValueError, TypeError):
            return None, "file_b64 is not valid base64."
        if len(data) > MAX_PUBLISH_BYTES:
            return None, "Published file is larger than 10 MB."
        if sha256_bytes(data) != document_hash:
            return None, "Uploaded file does not match document_hash."
        path = PUBLISHED / document_hash
        if not path.exists():
            path.write_bytes(data)
        storage_uri = f"local://sha256/{document_hash}"

    record_id = document_hash[:12]
    with LOCK:
        if get_record(record_id):
            return None, f"Record {record_id} already exists (same document)."
        created = now()
        record = {
            "record_id": record_id,
            "version": 1,
            "created_at": created,
            "owner_address": str(payload.get("owner_address", "")).strip(),
            "inventor_name": inventor,
            "title": title,
            "field": field,
            "document_hash": document_hash,
            "storage_uri": storage_uri,
            "mode": mode,
            "priority_claim": priority,
            "license": license_,
            "state": "Sealed" if mode == "sealed" else "Published",
            "events": [{"at": created, "type": "created", "detail": f"{mode} record anchored"}],
        }
        anchors = load_anchors()
        prev = anchors[-1]["anchor_hash"] if anchors else GENESIS
        anchor = {
            "seq": len(anchors) + 1,
            "record_id": record_id,
            "document_hash": document_hash,
            "anchored_at": created,
            "prev": prev,
            "anchor_hash": anchor_hash(prev, record_id, document_hash, created),
        }
        _append(RECORDS, record)
        _append(ANCHORS, anchor)
    return record, None


def proof_for(record_id: str) -> dict | None:
    record = get_record(record_id)
    anchor = get_anchor(record_id)
    if not record or not anchor:
        return None
    return {"version": 1, "record": record, "anchor": anchor}


def verify_proof(proof: dict, file_bytes: bytes | None = None) -> tuple[bool, str]:
    """Verify a proof JSON on its own, without trusting the server."""
    try:
        record = proof["record"]
        anchor = proof["anchor"]
        document_hash = record["document_hash"]
        if anchor["record_id"] != record["record_id"]:
            return False, "anchor record_id does not match the record"
        if anchor["document_hash"] != document_hash:
            return False, "anchor document_hash does not match the record"
        if anchor["anchor_hash"] != anchor_hash(
            anchor["prev"],
            anchor["record_id"],
            anchor["document_hash"],
            anchor["anchored_at"],
        ):
            return False, "anchor hash does not match its content"
    except (KeyError, TypeError):
        return False, "proof JSON is missing required fields"
    if file_bytes is not None and sha256_bytes(file_bytes) != document_hash:
        return False, "file hash does not match the record"
    return True, "proof ok" + ("" if file_bytes is None else " and file matches")


def provisional_packet(record_id: str) -> str | None:
    record = get_record(record_id)
    anchor = get_anchor(record_id)
    if not record or not anchor:
        return None
    return f"""PROVISIONAL FILING PACKET (draft export - not a legal filing)
Generated: {now()}
Title: {record['title']}
Field: {record['field']}
Inventor: {record['inventor_name'] or '(not given)'}
Record ID: {record['record_id']}
Mode: {record['mode']}
Created (UTC): {record['created_at']}
Document SHA-256: {record['document_hash']}
Anchor: {anchor['anchor_hash']}
Anchor sequence: {anchor['seq']}
Priority claim: {record['priority_claim'] or 'none'}
License: {record['license'] or 'none'}
ATTACH: the original document whose SHA-256 is shown above.
VERIFY: run "python3 verify.py proof.json <file>" or check the record on the ODR site.
This packet records that the author had this document at the date above.
It is not a patent application and does not create a legal right.
"""


FORM_HTML = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Open Disclosure Registry - prototype</title>
<style>
body{font-family:system-ui,Arial,sans-serif;max-width:760px;margin:24px auto;padding:0 16px;color:#1a1a1a}
h1{font-size:22px} label{display:block;margin-top:12px;font-weight:600}
input,select,textarea,button{font:inherit;padding:6px 8px;margin-top:4px;width:100%;box-sizing:border-box}
button{margin-top:16px;background:#10233f;color:#fff;border:0;cursor:pointer;padding:10px}
.warn{background:#fff4d6;border:1px solid #e0b040;padding:8px 10px;margin-top:10px;font-size:14px}
.err{color:#a00} code{background:#eef1f6;padding:1px 4px}
</style></head><body>
<h1>Open Disclosure Registry - Phase 1 prototype</h1>
<p>Your file is hashed on this device. In <b>Sealed</b> mode the file itself is never uploaded.</p>
<form id="f">
<label>Title <input name="title" required maxlength="200"></label>
<label>Field <input name="field" placeholder="energy, health, agriculture..."></label>
<label>Inventor name (optional) <input name="inventor_name"></label>
<label>Mode <select name="mode"><option value="sealed">Sealed (default)</option>
<option value="published">Published (full text goes public)</option></select></label>
<label>Document file <input type="file" id="file" required></label>
<label>Priority claim (optional record ID) <input name="priority_claim"></label>
<label>License (optional) <input name="license" placeholder="CC0"></label>
<div class="warn">Warning: Published mode sends the full file to this server.
Public disclosure can affect patent options. Consult a qualified patent professional.</div>
<button type="submit">Hash and record</button>
</form>
<pre id="out" style="white-space:pre-wrap"></pre>
<script>
async function sha256hex(buf){
 const d=await crypto.subtle.digest('SHA-256',buf);
 return [...new Uint8Array(d)].map(b=>b.toString(16).padStart(2,'0')).join('');
}
function b64(buf){
 let s='';const u=new Uint8Array(buf);
 for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));
 return btoa(s);
}
document.getElementById('f').addEventListener('submit',async(e)=>{
 e.preventDefault();const out=document.getElementById('out');out.textContent='Working...';
 try{
  const fd=new FormData(e.target),file=document.getElementById('file').files[0];
  if(!file)throw new Error('Choose a document file.');
  const buf=await file.arrayBuffer(),hash=await sha256hex(buf);
  const payload={title:fd.get('title'),field:fd.get('field'),inventor_name:fd.get('inventor_name'),
   mode:fd.get('mode'),priority_claim:fd.get('priority_claim'),license:fd.get('license'),
   document_hash:hash,filename:file.name};
  if(fd.get('mode')==='published')payload.file_b64=b64(buf);
  const r=await fetch('/api/records',{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify(payload)});
  const j=await r.json();
  if(!r.ok)throw new Error(j.error||('HTTP '+r.status));
  out.textContent='Record '+j.record_id+' created.\\nProof: '+location.origin+
   '/api/records/'+j.record_id+'/proof';
 }catch(err){out.textContent='Error: '+err.message;}
});
</script></body></html>"""


def page(title: str, body: str) -> bytes:
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>body{{font-family:system-ui,Arial,sans-serif;max-width:820px;margin:24px auto;padding:0 16px;color:#1a1a1a}}
code,pre{{background:#eef1f6}} pre{{padding:8px;overflow:auto}} table{{border-collapse:collapse}}
td,th{{border:1px solid #ccc;padding:4px 8px;text-align:left}} a{{color:#14508c}}</style></head>
<body>{body}</body></html>""".encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "ODR/0.1"

    def log_message(self, fmt, *args):
        if os.environ.get("ODR_VERBOSE"):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code: int, body: bytes, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj):
        self._send(code, json.dumps(obj, indent=2).encode(), "application/json; charset=utf-8")

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            return self._send(200, FORM_HTML.encode())
        if path == "/api/records":
            return self._json(200, load_records())
        if path == "/api/chain":
            ok, msg = verify_chain()
            return self._json(200, {"ok": ok, "message": msg})
        match = re.fullmatch(r"/api/records/([0-9a-f]{12})", path)
        if match:
            rec = get_record(match.group(1))
            return self._json(200, rec) if rec else self._json(404, {"error": "not found"})
        match = re.fullmatch(r"/api/records/([0-9a-f]{12})/proof", path)
        if match:
            proof = proof_for(match.group(1))
            if not proof:
                return self._json(404, {"error": "not found"})
            body = json.dumps(proof, indent=2).encode()
            return self._send(
                200,
                body,
                "application/json; charset=utf-8",
                {"Content-Disposition": f'attachment; filename="proof-{match.group(1)}.json"'},
            )
        match = re.fullmatch(r"/record/([0-9a-f]{12})", path)
        if match:
            rec = get_record(match.group(1))
            if not rec:
                return self._send(404, page("not found", "<h1>Record not found</h1>"))
            rows = "".join(
                f"<tr><th>{html.escape(k)}</th><td><code>{html.escape(str(v))}</code></td></tr>"
                for k, v in rec.items()
                if k != "events"
            )
            events = "".join(
                f"<li>{html.escape(e['at'])} - {html.escape(e['type'])}: "
                f"{html.escape(e.get('detail', ''))}</li>"
                for e in rec.get("events", [])
            )
            body = (
                f"<h1>{html.escape(rec['title'])}</h1><table>{rows}</table>"
                f"<h2>Events</h2><ul>{events}</ul>"
                f"<p><a href='/api/records/{rec['record_id']}/proof'>Download proof JSON</a> | "
                f"<a href='/export/{rec['record_id']}'>Provisional filing packet</a> | "
                f"<a href='/'>New record</a></p>"
            )
            return self._send(200, page(rec["title"], body))
        match = re.fullmatch(r"/export/([0-9a-f]{12})", path)
        if match:
            text = provisional_packet(match.group(1))
            if not text:
                return self._send(404, page("not found", "<h1>Record not found</h1>"))
            return self._send(200, text.encode(), "text/plain; charset=utf-8")
        return self._send(404, page("not found", "<h1>Not found</h1><p><a href='/'>Home</a></p>"))

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._json(400, {"error": "invalid Content-Length"})
        if length < 0:
            return self._json(400, {"error": "invalid Content-Length"})
        if length > MAX_PUBLISH_BYTES * 2:
            return self._json(413, {"error": "request too large"})
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._json(400, {"error": "body must be JSON"})
        if not isinstance(payload, dict):
            return self._json(400, {"error": "body must be a JSON object"})
        if path == "/api/records":
            record, err = make_record(payload)
            return self._json(400, {"error": err}) if err else self._json(201, record)
        if path == "/api/verify":
            rec = get_record(str(payload.get("record_id", "")))
            if not rec:
                return self._json(404, {"error": "record not found"})
            document_hash = str(payload.get("document_hash", "")).lower()
            ok = document_hash == rec["document_hash"]
            return self._json(
                200,
                {
                    "ok": ok,
                    "match": ok,
                    "message": "hash matches the record" if ok else "hash does NOT match the record",
                },
            )
        return self._json(404, {"error": "not found"})


def serve(port: int | None = None):
    port = int(port if port is not None else os.environ.get("ODR_PORT", "8090"))
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"ODR prototype on http://127.0.0.1:{port}\n(data: {ROOT})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    serve()
