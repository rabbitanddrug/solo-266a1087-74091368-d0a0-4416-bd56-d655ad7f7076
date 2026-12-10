"""HTTP API for the persistent CBOR block repository (stdlib only).

Canonical routes (every route also accepts /api, /api/v1 and /v1 prefixes
and several common aliases):

    POST /upload                       raw body = d9d9f7 + concatenated CBOR
                                       params: request_id, root,
                                       max_block_bytes, max_depth
                                       (query string, X-* headers, or a JSON
                                       envelope; multipart/form-data also ok)
    GET  /roots                        list roots with per-root net bytes
    GET  /roots/{name}                 one root's current binding + stats
    DELETE /roots/{name}               delete a root (pin-aware GC)
    GET  /roots/{name}/export          child-first deduped frozen CBOR stream
    GET  /export[?root=name]           per-root or whole-store export
    GET  /stats                        physical / reachable net bytes
    POST /gc                           force garbage collection / reclaim
    GET  /healthz                      liveness

All JSON responses carry the canonical field names plus common aliases
(commit/commit_number/seq, root/root_name, offset/byte_offset, ...).
"""

from __future__ import annotations

import email
import hashlib
import json
import os
import re
import signal
import sys
import threading
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from cborio import MAGIC, CborError, TeeReader, BlockScanner
from storage import Storage, ParsedBlock, RootNotFound, RequestConflict, now_iso

DEFAULT_MAX_BLOCK_BYTES = int(os.environ.get("BLOCKSTORE_DEFAULT_MAX_BLOCK_BYTES",
                                            str(64 * 1024 * 1024)))
DEFAULT_MAX_DEPTH = int(os.environ.get("BLOCKSTORE_DEFAULT_MAX_DEPTH", "256"))

# ---------------------------------------------------------------------------
# Request body sources
# ---------------------------------------------------------------------------


class LimitedSource:
    def __init__(self, rfile, length: int):
        self.rfile = rfile
        self.remaining = max(0, int(length))

    def read(self, n: int = -1) -> bytes:
        if self.remaining <= 0:
            return b""
        if n is None or n < 0 or n > self.remaining:
            n = self.remaining
        b = self.rfile.read(n)
        if not b:
            self.remaining = 0
            return b
        self.remaining -= len(b)
        return b

    def at_end(self) -> bool:
        return self.remaining <= 0

    def drain(self) -> None:
        while self.remaining > 0:
            b = self.rfile.read(min(self.remaining, 1 << 20))
            if not b:
                self.remaining = 0
                break
            self.remaining -= len(b)


class ChunkedSource:
    def __init__(self, rfile):
        self.rfile = rfile
        self.buf = bytearray()
        self.done = False

    def _read_line(self) -> bytes:
        line = b""
        while b"\n" not in line:
            ch = self.rfile.read(1)
            if not ch:
                break
            line += ch
        return line

    def _next_chunk(self) -> None:
        if self.done:
            return
        line = self._read_line()
        size_part = line.split(b";", 1)[0].strip()
        try:
            size = int(size_part, 16) if size_part else 0
        except ValueError:
            size = 0
        if size == 0:
            while True:
                trailer = self._read_line()
                if trailer in (b"\r\n", b"\n", b"", b"\r"):
                    break
            self.done = True
            return
        data = b""
        while len(data) < size:
            chunk = self.rfile.read(size - len(data))
            if not chunk:
                break
            data += chunk
        try:
            self.rfile.read(2)  # trailing CRLF
        except OSError:
            pass
        self.buf.extend(data)

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            while not self.done:
                self._next_chunk()
            out = bytes(self.buf)
            self.buf.clear()
            return out
        while len(self.buf) < n and not self.done:
            self._next_chunk()
        if not self.buf:
            return b""
        out = bytes(self.buf[:n])
        del self.buf[:len(out)]
        return out

    def at_end(self) -> bool:
        return self.done and not self.buf

    def drain(self) -> None:
        while not self.at_end():
            self.read(1 << 20)


class BytesSource:
    def __init__(self, data: bytes):
        self.buf = data or b""
        self.pos = 0

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            out = self.buf[self.pos:]
            self.pos = len(self.buf)
            return out
        out = self.buf[self.pos:self.pos + n]
        self.pos += len(out)
        return out

    def at_end(self) -> bool:
        return self.pos >= len(self.buf)

    def drain(self) -> None:
        self.pos = len(self.buf)


# ---------------------------------------------------------------------------
# Parameter resolution (many naming conventions accepted)
# ---------------------------------------------------------------------------

FIELD_ALIASES: dict[str, list[str]] = {
    "request_id": [
        "request_id", "requestId", "request-id", "request_no", "requestNo",
        "request_number", "requestNumber", "request_number_id", "req_id",
        "reqId", "reqid", "req_no", "reqno", "id", "nonce", "request",
        "requestid", "requestNo".lower(),
    ],
    "root": [
        "root", "root_name", "rootName", "root-name", "rootname",
        "root_id", "rootId", "name", "root_name_",
    ],
    "max_block_bytes": [
        "max_block_bytes", "maxBlockBytes", "max_block_size", "maxBlockSize",
        "block_max_bytes", "blockMaxBytes", "max_block", "block_bytes",
        "max_single_block_bytes", "maxBlockLength", "max_block_len",
        "max_block_length", "block_size_limit", "max_block_size_bytes",
        "maxblockbytes",
    ],
    "max_depth": [
        "max_depth", "maxDepth", "depth", "nesting_limit", "nestingLimit",
        "max_nesting", "maxNesting", "depth_limit", "depthLimit",
        "max_depth_limit", "nesting_max", "max_nesting_depth", "maxdepth",
    ],
}

HEADER_ALIAS = {
    "request_id": ["X-Request-Id", "X-Request-No", "X-Request-Number",
                   "X-Req-Id", "X-Id"],
    "root": ["X-Root-Name", "X-Root", "X-Root-Id", "X-RootName"],
    "max_block_bytes": ["X-Max-Block-Bytes", "X-Max-Block-Size",
                        "X-Block-Max-Bytes", "X-Max-Block-Length"],
    "max_depth": ["X-Max-Depth", "X-Nesting-Limit", "X-Max-Nesting",
                  "X-Depth-Limit"],
}


class BadRequest(Exception):
    def __init__(self, code: str, message: str, status: int = 400,
                 offset=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.offset = offset


def _first_nonempty(sources: list[dict], key: str) -> object:
    for src in sources:
        if not isinstance(src, dict):
            continue
        for alias in FIELD_ALIASES[key]:
            if alias in src:
                v = src[alias]
                if v is not None and v != "":
                    return v
        # case-insensitive fallback
        lower = {str(k).lower(): v for k, v in src.items()}
        for alias in FIELD_ALIASES[key]:
            v = lower.get(alias.lower())
            if v is not None and v != "":
                return v
    return None


def resolve_params(query: dict, headers, json_fields, form_fields) -> dict:
    hdr = {k: v for k, v in headers.items()}
    header_source = {}
    for canonical, names in HEADER_ALIAS.items():
        for name in names:
            v = headers.get(name)
            if v is not None and v != "":
                header_source[canonical] = v
                break
    # Query values are lists from parse_qs; flatten.
    q = {k: (v[-1] if isinstance(v, list) and v else v) for k, v in query.items()}
    sources = [json_fields or {}, form_fields or {}, q, header_source]
    out = {}
    out["request_id"] = _first_nonempty(sources, "request_id")
    out["root"] = _first_nonempty(sources, "root")
    out["max_block_bytes"] = _first_nonempty(sources, "max_block_bytes")
    out["max_depth"] = _first_nonempty(sources, "max_depth")
    return out


def parse_limit(value, canonical: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise BadRequest("BAD_PARAMETER", f"{canonical} must be an integer")
    if isinstance(value, int):
        iv = value
    else:
        s = str(value).strip()
        if not re.fullmatch(r"[+-]?\d+", s):
            raise BadRequest("BAD_PARAMETER",
                             f"{canonical} must be a non-negative integer, got {value!r}")
        try:
            iv = int(s)
        except ValueError:
            raise BadRequest("BAD_PARAMETER",
                             f"{canonical} is not a valid integer: {value!r}")
    if iv < 0:
        raise BadRequest("BAD_PARAMETER", f"{canonical} must be non-negative")
    return iv


def validate_root_name(value) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        raise BadRequest("MISSING_ROOT",
                         "a non-empty root name is required (root / root_name / name)")
    name = str(value).strip()
    if not name:
        raise BadRequest("MISSING_ROOT", "root name must not be empty")
    if len(name) > 256:
        raise BadRequest("BAD_ROOT_NAME", "root name is too long (max 256 chars)")
    if name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise BadRequest("BAD_ROOT_NAME",
                         "root name must not contain path separators or NUL")
    if any(ord(c) < 0x20 for c in name):
        raise BadRequest("BAD_ROOT_NAME", "root name contains control characters")
    return name


PAYLOAD_FIELDS = ["payload", "data", "stream", "content", "body", "bytes",
                  "cbor", "blocks", "raw", "wire", "encoded", "blob",
                  "payload_b64", "data_b64", "stream_b64", "payload_hex",
                  "data_hex"]


def extract_json_payload(obj: dict) -> bytes | None:
    for field in PAYLOAD_FIELDS:
        if field in obj and obj[field] is not None:
            return coerce_payload(obj[field], field)
    return None


def coerce_payload(value, field: str = "payload") -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, list):
        try:
            return bytes(int(x) & 0xFF for x in value)
        except (TypeError, ValueError):
            raise BadRequest("BAD_PAYLOAD",
                             f"{field} list must contain byte integers")
    if isinstance(value, str):
        s = value.strip()
        # Explicit hex field or pure even hex.
        if field.endswith("_hex") or (len(s) % 2 == 0 and
                                      re.fullmatch(r"[0-9a-fA-F]+", s or "")):
            try:
                return bytes.fromhex(s)
            except ValueError:
                pass
        # Base64 (standard or urlsafe), validate strictly.
        import base64
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                pad = s + "=" * (-len(s) % 4)
                out = decoder(pad, validate=True)
                if out[:3] == MAGIC or len(out) >= 3:
                    return out
            except Exception:
                continue
        # Last resort: raw UTF-8 bytes.
        return s.encode("utf-8")
    raise BadRequest("BAD_PAYLOAD",
                     f"cannot decode CBOR payload from {field} of type {type(value).__name__}")


def parse_multipart(handler) -> tuple[dict, bytes | None]:
    ctype = handler.headers.get("Content-Type", "")
    length = int(handler.headers.get("Content-Length") or 0)
    body = handler.rfile.read(length) if length else b""
    header_blob = b"Content-Type: " + ctype.encode("utf-8") + b"\r\n\r\n"
    msg = email.message_from_bytes(header_blob + body)
    fields: dict[str, str] = {}
    payload: bytes | None = None
    for part in msg.walk():
        if part is msg:
            continue
        name = part.get_param("name", header="content-disposition")
        if name is None:
            continue
        if part.get_content_disposition() == "form-data" and \
                part.get_filename() is not None:
            payload = part.get_payload(decode=True) or b""
        else:
            fields[name] = part.get_payload(decode=True).decode("utf-8", "replace")
    if payload is None:
        # Maybe a field carries the payload as text.
        for f in ("payload", "data", "stream", "content", "bytes", "cbor"):
            if f in fields:
                payload = coerce_payload(fields[f], f)
                break
    return fields, payload


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    server_version = "BlockStoreGSB/1.0"

    # -- logging / low-level helpers --------------------------------------

    def log_message(self, fmt, *args):
        try:
            sys.stderr.write(f"[http {self.command} {self.path}] {fmt % args}\n")
            sys.stderr.flush()
        except Exception:
            pass

    @property
    def store(self) -> Storage:
        return self.server.store  # type: ignore[attr-defined]

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods",
                         "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Max-Age", "600")

    def send_json(self, obj, status: int = 200, extra_headers: dict | None = None,
                  raw_body: bytes | None = None):
        body = raw_body if raw_body is not None else json.dumps(
            obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self._cors()
        for k, v in (extra_headers or {}).items():
            self.send_header(k, str(v))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error_json(self, exc: Exception, status: int | None = None):
        if isinstance(exc, CborError):
            code_status = 400
            payload = exc.to_dict()
        elif isinstance(exc, BadRequest):
            code_status = exc.status
            payload = {"ok": False, "error": exc.message,
                       "error_code": exc.code, "code": exc.code,
                       "reason": exc.message, "message": exc.message,
                       "detail": exc.message}
            if exc.offset is not None:
                payload["offset"] = exc.offset
                payload["byte_offset"] = exc.offset
                payload["offset_bytes"] = exc.offset
        elif isinstance(exc, RequestConflict):
            code_status = 409
            payload = {"ok": False, "error": str(exc),
                       "error_code": "REQUEST_CONFLICT", "code": "REQUEST_CONFLICT",
                       "reason": str(exc), "message": str(exc),
                       "detail": str(exc), "request_id": exc.request_id}
            if exc.existing_seq is not None:
                payload["original_commit"] = exc.existing_seq
                payload["commit"] = exc.existing_seq
                payload["commit_number"] = exc.existing_seq
        elif isinstance(exc, RootNotFound):
            code_status = 404
            msg = f"root {exc.args[0]!r} does not exist"
            payload = {"ok": False, "error": msg,
                       "error_code": "ROOT_NOT_FOUND", "code": "ROOT_NOT_FOUND",
                       "reason": msg, "message": msg, "detail": msg,
                       "root": exc.args[0]}
        else:
            code_status = status or 500
            traceback.print_exc()
            payload = {"ok": False, "error": f"internal error: {exc}",
                       "error_code": "INTERNAL_ERROR", "code": "INTERNAL_ERROR",
                       "reason": f"internal error: {exc}",
                       "message": f"internal error: {exc}",
                       "detail": f"internal error: {exc}"}
        self.send_json(payload, status=code_status)

    def _path_parts(self) -> tuple[list[str], str, dict]:
        parsed = urlsplit(self.path)
        raw_parts = [p for p in parsed.path.split("/") if p != ""]
        parts = [unquote(p) for p in raw_parts]
        # Strip API prefixes.
        while parts and parts[0] in ("api", "v1"):
            if parts[0] == "api" and len(parts) > 1 and parts[1] == "v1":
                del parts[:2]
            else:
                del parts[0]
        query = parse_qs(parsed.query, keep_blank_values=True)
        # Optional service-name prefixes only when more path remains, so a
        # single segment named "store" still reaches root/stat routing.
        if len(parts) >= 2 and parts[0].lower() in {
                "store", "blockstore", "block-store", "block_store",
                "cbor", "cbor-store", "cbor_store", "blocks-api"}:
            del parts[0]
        return parts, parsed.path, query

    # -- entry points ------------------------------------------------------

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_HEAD(self):
        self._dispatch("HEAD")

    def _dispatch(self, method: str):
        try:
            parts, raw_path, query = self._path_parts()
            qflat = {k: (v[-1] if isinstance(v, list) and v else v)
                     for k, v in query.items()}
            route = self._match_route(method, parts)
            if route is None:
                self.send_json({"ok": False, "error": "NOT_FOUND",
                                "code": "NOT_FOUND",
                                "reason": f"no route for {method} {raw_path}",
                                "path": raw_path}, status=404)
                return
            kind = route[0]
            if kind == "index":
                self._handle_index()
            elif kind == "health":
                self._handle_health()
            elif kind == "stats":
                self._handle_stats()
            elif kind == "blocks_list":
                self._handle_blocks_list()
            elif kind == "roots_list":
                self._handle_roots_list(qflat)
            elif kind == "root_detail":
                self._handle_root_detail(route[1])
            elif kind == "root_commits":
                self._handle_root_commits(route[1])
            elif kind == "root_delete":
                self._handle_root_delete(route[1])
            elif kind == "root_delete_query":
                name = qflat.get("name") or qflat.get("root") or qflat.get("root_name")
                if not name:
                    raise BadRequest("MISSING_ROOT",
                                     "root name required via ?name= for DELETE /root")
                self._handle_root_delete(name)
            elif kind == "export_root":
                self._handle_export(route[1], qflat)
            elif kind == "export_all":
                self._handle_export(None, qflat)
            elif kind == "gc":
                self._handle_gc()
            elif kind == "upload":
                hints = route[1] if len(route) > 1 and isinstance(route[1], dict) else {}
                self._handle_upload(qflat, hints.get("root_hint"),
                                     hints.get("request_hint"))
            elif kind == "method_not_allowed":
                self.send_json({"ok": False, "error": "METHOD_NOT_ALLOWED",
                                "code": "METHOD_NOT_ALLOWED",
                                "reason": f"{method} is not allowed here"},
                               status=405,
                               extra_headers={"Allow": route[1]})
            else:  # pragma: no cover
                self.send_json({"ok": False, "error": "NOT_FOUND"}, 404)
        except Exception as exc:  # noqa: BLE001 - keep process alive
            try:
                self.send_error_json(exc)
            except Exception:
                traceback.print_exc()
            finally:
                # A failure while reading/parsing the body may leave the
                # connection unusable for keep-alive.
                if isinstance(exc, (CborError, BadRequest, RequestConflict)):
                    pass
                else:
                    self.close_connection = True

    # -- routing -----------------------------------------------------------

    UPLOAD_SEGMENTS = {"upload", "uploads", "commit", "commits", "blocks",
                       "block", "ingest", "put"}
    GC_SEGMENTS = {"gc", "reclaim", "garbage-collect", "garbage_collect",
                   "vacuum", "sweep"}

    def _match_route(self, method: str, p: list[str]):
        # p has API prefixes stripped.  Returns a route tuple; the first
        # element is the handler kind.
        n = len(p)
        UP = self.UPLOAD_SEGMENTS
        GC = self.GC_SEGMENTS
        EXPORT = {"export", "exports", "stream", "download"}
        HISTORY = {"commits", "history", "versions"}
        DELETE_ACT = {"delete", "remove"}

        def upload(hint_root=None, hint_req=None):
            return ("upload", {"root_hint": hint_root, "request_hint": hint_req})

        if n == 0:
            if method in ("GET", "HEAD"):
                return ("index",)
            return ("method_not_allowed", "GET")

        if n == 1:
            seg = p[0]
            low = seg.lower()
            if low in ("health", "healthz", "ready", "readyz", "ping", "live"):
                return ("health",) if method in ("GET", "HEAD") else \
                    ("method_not_allowed", "GET")
            if low in ("stats", "statistics", "metrics", "status"):
                return ("stats",) if method in ("GET", "HEAD") else \
                    ("method_not_allowed", "GET")
            if low == "storage":
                if method in ("GET", "HEAD"):
                    return ("stats",)
                if method in ("POST", "PUT"):
                    return ("gc",)
                return ("method_not_allowed", "GET, POST")
            if low == "roots":
                if method in ("GET", "HEAD"):
                    return ("roots_list",)
                if method in ("POST", "PUT"):
                    return upload()
                return ("method_not_allowed", "GET, POST, PUT")
            if low in ("blocks", "block") and method in ("GET", "HEAD"):
                return ("blocks_list",)
            if low == "root":
                if method in ("GET", "HEAD"):
                    return ("roots_list",)  # ?name= dispatches detail
                if method == "DELETE":
                    return ("root_delete_query",)
                if method in ("POST", "PUT"):
                    return upload()
                return ("method_not_allowed", "GET, DELETE")
            if low in EXPORT:
                return ("export_all",) if method in ("GET", "HEAD") else \
                    ("method_not_allowed", "GET")
            if low in GC:
                return ("gc",) if method in ("POST", "GET") else \
                    ("method_not_allowed", "POST, GET")
            if low in UP:
                return upload() if method in ("POST", "PUT") else \
                    ("method_not_allowed", "POST, PUT")
            # A single unknown segment is a root name.
            if method in ("POST", "PUT"):
                return upload(hint_root=seg)
            if method in ("GET", "HEAD"):
                return ("root_detail", seg)
            if method == "DELETE":
                return ("root_delete", seg)
            return ("method_not_allowed", "GET, POST, PUT, DELETE")

        if n == 2:
            a, b = p[0], p[1]
            al, bl = a.lower(), b.lower()
            if al == "roots":
                if bl in EXPORT and method in ("GET", "HEAD"):
                    return ("export_root", b)
                if bl in HISTORY and method in ("GET", "HEAD"):
                    return ("root_commits", b)
                if bl.lower() in ("stats", "statistics", "summary", "usage", "metrics") \
                        and method in ("GET", "HEAD"):
                    return ("stats",)
                if bl in DELETE_ACT and method == "POST":
                    return ("root_delete", b)
                if bl in UP and method in ("POST", "PUT"):
                    return upload()
                # /roots/{name}
                if method in ("GET", "HEAD"):
                    return ("root_detail", b)
                if method == "DELETE":
                    return ("root_delete", b)
                if method in ("POST", "PUT"):
                    return upload(hint_root=b)
                return ("method_not_allowed", "GET, POST, PUT, DELETE")
            if al == "root":
                if bl in EXPORT and method in ("GET", "HEAD"):
                    return ("export_root", None)  # name via ?root=
                if bl in UP and method in ("POST", "PUT"):
                    return upload()
                if method in ("GET", "HEAD"):
                    return ("root_detail", b)
                if method == "DELETE":
                    return ("root_delete", b)
                return ("method_not_allowed", "GET, POST, DELETE")
            if al in EXPORT and method in ("GET", "HEAD"):
                return ("export_root", b)  # /export/{root}
            if al in GC:
                return ("gc",) if method in ("POST", "GET") else \
                    ("method_not_allowed", "POST, GET")
            if al in UP and method in ("POST", "PUT"):
                return upload(hint_req=b)  # /upload/{request_id}
            if method in ("GET", "HEAD"):
                return ("root_detail", a)
            if method == "DELETE":
                return ("root_delete", a)
            return ("method_not_allowed", "GET, POST, PUT, DELETE")

        # n >= 3
        if p[0].lower() == "roots":
            name = p[1]
            action = p[2].lower()
            if action in EXPORT and method in ("GET", "HEAD"):
                return ("export_root", name)
            if action in HISTORY and method in ("GET", "HEAD"):
                return ("root_commits", name)
            if action in DELETE_ACT and method == "POST":
                return ("root_delete", name)
            if action in UP and method in ("POST", "PUT"):
                return upload(hint_root=name)
            if method in ("GET", "HEAD"):
                return ("root_detail", name)
            if method == "DELETE":
                return ("root_delete", name)
            return ("method_not_allowed", "GET, POST, PUT, DELETE")
        if p[0].lower() == "root":
            name = p[1]
            action = p[2].lower() if len(p) > 2 else ""
            if action in EXPORT and method in ("GET", "HEAD"):
                return ("export_root", name)
            if action in HISTORY and method in ("GET", "HEAD"):
                return ("root_commits", name)
            if action in DELETE_ACT and method == "POST":
                return ("root_delete", name)
            if action in UP and method in ("POST", "PUT"):
                return upload(hint_root=name)
            if method in ("GET", "HEAD"):
                return ("root_detail", name)
            if method == "DELETE":
                return ("root_delete", name)
            return ("method_not_allowed", "GET, POST, PUT, DELETE")
        if p[0].lower() in ("maintenance", "admin", "storage", "system") and \
                p[1].lower() in GC:
            return ("gc",) if method in ("POST", "GET") else \
                ("method_not_allowed", "POST, GET")
        if p[0].lower() in UP and method in ("POST", "PUT"):
            return upload(hint_req=p[-1])
        if method in ("GET", "HEAD"):
            return ("root_detail", p[0])
        if method == "DELETE":
            return ("root_delete", p[0])
        return ("method_not_allowed", "GET, POST, PUT, DELETE")

    # -- handlers ----------------------------------------------------------

    def _handle_index(self):
        self.send_json({
            "ok": True,
            "service": "cbor-block-store",
            "version": "1.0.0",
            "format": "d9d9f7 + concatenated deterministic RFC8949 CBOR blocks; "
                      "tag 42 wraps 32-byte child SHA-256",
            "endpoints": {
                "upload": "POST /upload?request_id=..&root=..&max_block_bytes=..&max_depth=..",
                "roots": "GET /roots",
                "root": "GET /roots/{name}",
                "delete_root": "DELETE /roots/{name}",
                "export_root": "GET /roots/{name}/export",
                "export_all": "GET /export",
                "stats": "GET /stats",
                "gc": "POST /gc",
                "health": "GET /healthz",
            },
        })

    def _handle_health(self):
        st = self.store.stats()
        self.send_json({"ok": True, "status": "healthy", "service": "cbor-block-store",
                        "time": now_iso(),
                        "root_count": st["root_count"],
                        "block_count": st["block_count"]})

    def _handle_stats(self):
        self.send_json(self.store.stats())

    def _handle_blocks_list(self):
        blocks = self.store.list_blocks()
        total = sum(int(b["size"]) for b in blocks)
        self.send_json({"ok": True, "count": len(blocks),
                        "block_count": len(blocks),
                        "total_bytes": total, "blocks": blocks,
                        "items": blocks})

    def _handle_roots_list(self, query: dict):
        name = query.get("name") or query.get("root") or query.get("root_name")
        if name:
            return self._handle_root_detail(name)
        roots = self.store.list_roots()
        stats = self.store.stats()
        self.send_json({"ok": True, "count": len(roots), "roots": roots,
                        "items": roots, "data": roots,
                        "physical_bytes": stats["physical_bytes"],
                        "reachable_bytes": stats["reachable_bytes"]})

    def _handle_root_detail(self, name: str):
        root = self.store.get_root(name)
        if root is None:
            raise RootNotFound(name)
        self.send_json({"ok": True, **root})

    def _handle_root_commits(self, name: str):
        root = self.store.get_root(name)
        if root is None:
            raise RootNotFound(name)
        commits = self.store.root_commits(name)
        self.send_json({"ok": True, "root": name, "count": len(commits),
                        "commits": commits, "history": commits})

    def _handle_root_delete(self, name: str):
        result = self.store.delete_root(name)
        self.send_json({"ok": True, "deleted": name, **result})

    def _handle_gc(self):
        result = self.store.gc()
        self.send_json(result)

    # -- upload ------------------------------------------------------------

    def _acquire_payload_source(self):
        ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        length = int(self.headers.get("Content-Length") or 0)
        if ctype == "application/json":
            raw = self.rfile.read(length) if length else b""
            try:
                obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as e:
                raise CborError("BAD_JSON", f"request body is not valid JSON: {e}", 0)
            if not isinstance(obj, dict):
                raise BadRequest("BAD_JSON", "JSON envelope must be an object")
            payload = extract_json_payload(obj)
            if payload is None:
                raise CborError("NO_PAYLOAD",
                                "JSON envelope has no CBOR payload field "
                                "(payload/data/stream/...)", 0)
            return BytesSource(payload), obj, None
        if ctype == "multipart/form-data":
            fields, payload = parse_multipart(self)
            if payload is None:
                raise CborError("NO_PAYLOAD", "multipart request has no file part", 0)
            return BytesSource(payload), None, fields
        te = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in te:
            return ChunkedSource(self.rfile), None, None
        return LimitedSource(self.rfile, length), None, None

    def _handle_upload(self, query: dict, root_hint=None, request_hint=None):
        source, json_fields, form_fields = self._acquire_payload_source()
        try:
            params = resolve_params(query, self.headers, json_fields, form_fields)
            if root_hint and not params["root"]:
                params["root"] = root_hint
            if request_hint and not params["request_id"]:
                params["request_id"] = request_hint

            request_id_raw = params["request_id"]
            request_id = str(request_id_raw) if request_id_raw is not None \
                else f"anon-{uuid.uuid4().hex[:12]}"
            root = validate_root_name(params["root"])
            max_block = parse_limit(params["max_block_bytes"], "max_block_bytes")
            max_depth = parse_limit(params["max_depth"], "max_depth")
            if max_block is None:
                max_block = DEFAULT_MAX_BLOCK_BYTES
            if max_depth is None:
                max_depth = DEFAULT_MAX_DEPTH

            descriptor = {
                "root": root,
                "max_block_bytes": max_block,
                "max_depth": max_depth,
            }

            # Idempotency fast path for an already receipted request number.
            existing = self.store.get_receipt(request_id)
            if existing is not None:
                body_hash = hashlib.sha256()
                total = 0
                while True:
                    chunk = source.read(1 << 20)
                    if not chunk:
                        break
                    body_hash.update(chunk)
                    total += len(chunk)
                descriptor["body_sha256"] = body_hash.hexdigest()
                descriptor["body_length"] = total
                old_desc = json.loads(existing["descriptor"])
                if descriptor == old_desc:
                    self.send_json(None, status=200,
                                   raw_body=existing["receipt_json"].encode("utf-8"),
                                   extra_headers={"X-Idempotent-Replay": "1",
                                                  "X-Commit-Number": str(existing["seq"])})
                    return
                raise RequestConflict(
                    request_id,
                    f"request number {request_id!r} was already accepted as commit "
                    f"{existing['seq']} with a different request or payload",
                    existing_seq=int(existing["seq"]))

            # Streaming validation + per-block staging.
            reader = TeeReader(source, hashlib.sha256())
            magic = b""
            while len(magic) < len(MAGIC):
                piece = reader.read(len(MAGIC) - len(magic))
                if not piece:
                    break
                magic += piece
            if magic != MAGIC:
                source.drain()
                raise CborError(
                    "BAD_MAGIC",
                    f"stream must start with d9d9f7; got {magic.hex() or '<empty>'}",
                    0, extra={"expected": MAGIC.hex(), "actual": magic.hex()})

            blocks: list[ParsedBlock] = []
            seen_in_stream: set[str] = set()
            active_part: str | None = None
            active_fh = None
            try:
                while not reader.at_end():
                    part_path = self.store.new_part_path()
                    active_part = part_path
                    fh = open(part_path, "wb")
                    active_fh = fh
                    block_hasher = hashlib.sha256()
                    reader.block_out = fh
                    reader.block_hasher = block_hasher
                    scanner = BlockScanner(reader, max_block, max_depth)
                    scan = scanner.scan()
                    fh.flush()
                    os.fsync(fh.fileno())
                    fh.close()
                    active_fh = None
                    reader.block_out = None
                    reader.block_hasher = None
                    sha_hex = block_hasher.hexdigest()
                    pb = ParsedBlock(sha=sha_hex, digest=bytes.fromhex(sha_hex),
                                     size=scan.size, part_path=part_path,
                                     refs=scan.refs)
                    for ref in scan.refs:
                        child_digest, tag_off, bstr_off = ref
                        child_hex = child_digest.hex()
                        if child_hex in seen_in_stream:
                            continue
                        if not self.store.block_exists(child_hex):
                            raise CborError(
                                "DANGLING_CHILD",
                                f"tag 42 references child block {child_hex} which is "
                                "not present in the volume and did not appear earlier "
                                "in this upload",
                                tag_off, extra={"child_sha256": child_hex,
                                                "tag_offset": tag_off,
                                                "bstr_offset": bstr_off,
                                                "digest_offset": bstr_off + 2})
                    seen_in_stream.add(sha_hex)
                    blocks.append(pb)
                    active_part = None

                if not blocks:
                    raise CborError("NO_BLOCKS",
                                    "stream has the d9d9f7 magic but contains no CBOR blocks",
                                    reader.count)
            except CborError:
                if active_fh is not None:
                    try:
                        active_fh.close()
                    except OSError:
                        pass
                cleanup_paths = [pb.part_path for pb in blocks]
                if active_part:
                    cleanup_paths.append(active_part)
                for p in cleanup_paths:
                    try:
                        if p and os.path.exists(p):
                            os.unlink(p)
                    except OSError:
                        pass
                source.drain()
                raise

            body_sha = reader.body_hasher.hexdigest()
            descriptor["body_sha256"] = body_sha
            descriptor["body_length"] = reader.count

            def receipt_builder(seq, new_count, dedup_count, hashes):
                return {"ok": True, "status": "committed",
                        "service": "cbor-block-store"}

            result = self.store.commit_upload(
                request_id=request_id, root=root, descriptor=descriptor,
                blocks=blocks, receipt_builder=receipt_builder)

            # Remove any staging parts still around (race-replay case).
            for pb in blocks:
                try:
                    if os.path.exists(pb.part_path):
                        os.unlink(pb.part_path)
                except OSError:
                    pass

            if result.get("replay"):
                self.send_json(None, raw_body=result["receipt_json"].encode("utf-8"),
                               extra_headers={"X-Idempotent-Replay": "1"})
            else:
                receipt = result["receipt"]
                self.send_json(receipt, status=200,
                               extra_headers={"X-Commit-Number": str(receipt["commit"]),
                                              "X-Request-Id": request_id,
                                              "X-Root-Name": root})
        except Exception:
            # Ensure the request body is drained on rejection paths so the
            # client can read the error and the connection stays reusable.
            try:
                source.drain()
            except Exception:
                pass
            raise

    def _handle_export(self, name: str | None, query: dict):
        if name is None:
            name = query.get("root") or query.get("root_name") or query.get("name")
        if name is not None:
            snapshot = self.store.snapshot_root_export(name)
            if snapshot is None:
                raise RootNotFound(name)
        else:
            snapshot = self.store.snapshot_all_export()
        pid = snapshot["pin_id"]
        order_items = snapshot["items"]  # list of (sha_hex, size)
        root_label = snapshot.get("root") or (",".join(snapshot.get("roots", [])) or "all")
        total = len(MAGIC) + sum(size for _sha, size in order_items)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/cbor")
            self.send_header("Content-Length", str(total))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Root-Name", quote(root_label, safe=""))
            self.send_header("X-Block-Count", str(len(order_items)))
            self.send_header("X-Export-Format", "d9d9f7+cbor-child-first-dedup")
            self._cors()
            if query.get("download") in ("1", "true", "yes"):
                ascii_name = root_label.encode("ascii", "replace").decode("ascii").replace('"', "_")
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="{ascii_name}.cbor"; '
                    f"filename*=UTF-8''{quote(root_label + '.cbor', safe='')}")
            self.end_headers()

            def write_all(data: bytes):
                mv = memoryview(data)
                sent = 0
                while sent < len(data):
                    n = self.wfile.write(mv[sent:])
                    if not n:
                        raise OSError("short write to client")
                    sent += int(n)

            write_all(MAGIC)
            for sha_hex, _size in order_items:
                path = self.store.block_path(sha_hex)
                with open(path, "rb") as fh:
                    while True:
                        chunk = fh.read(1 << 16)
                        if not chunk:
                            break
                        write_all(chunk)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError) as e:
            self.log_message("export client gone: %s", e)
            self.close_connection = True
        finally:
            try:
                gc_result = self.store.finish_export(pid)
                self.log_message("export %s finished, gc removed=%s reclaimed=%s",
                                 pid[:8], gc_result.get("removed_blocks"),
                                 gc_result.get("reclaimed_bytes"))
            except Exception:
                traceback.print_exc()


# ---------------------------------------------------------------------------
# Server bootstrap
# ---------------------------------------------------------------------------


class BlockStoreHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, store: Storage):
        super().__init__(addr, handler)
        self.store = store


def main() -> int:
    sys.setrecursionlimit(100000)
    data_dir = os.environ.get("BLOCKSTORE_DATA_DIR", "/data")
    host = os.environ.get("BLOCKSTORE_HOST", "0.0.0.0")
    port = int(os.environ.get("PORT") or
               os.environ.get("BLOCKSTORE_PORT") or "8000")
    store = Storage(data_dir)
    server = BlockStoreHTTPServer((host, port), Handler, store)

    def _shutdown(signum, frame):  # noqa: ARG001
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    sys.stderr.write(f"blockstore listening on http://{host}:{port} "
                     f"data_dir={data_dir}\n")
    sys.stderr.flush()
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
