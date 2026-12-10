"""Test harness helpers: launch the real server subprocess and talk HTTP.
Stdlib only."""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlencode

SERVER_SCRIPT = "/workspace/blockstore/server.py"
BLOCKSTORE_DIR = "/workspace/blockstore"


class Server:
    def __init__(self, port=8141, data_dir=None, extra_env=None,
                 script=SERVER_SCRIPT):
        self.port = port
        self.data_dir = data_dir or tempfile.mkdtemp(prefix="bs-verify-")
        self.script = script
        self.extra_env = extra_env or {}
        self.proc = None
        self.stderr_tail = b""

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"

    def start(self, wait=20.0):
        env = dict(os.environ)
        env.update({
            "BLOCKSTORE_DATA_DIR": self.data_dir,
            "BLOCKSTORE_PORT": str(self.port),
            "BLOCKSTORE_HOST": "127.0.0.1",
            "PYTHONUNBUFFERED": "1",
        })
        env.update(self.extra_env)
        self.proc = subprocess.Popen(
            [sys.executable, "-u", self.script],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        deadline = time.time() + wait
        last_err = b""
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out = self.proc.stdout.read() if self.proc.stdout else b""
                raise RuntimeError(f"server exited early rc={self.proc.returncode}\n{out[-4000:].decode(errors='replace')}")
            try:
                st, _h, body = http_request(self.base, "GET", "/healthz", timeout=2)
                if st == 200:
                    return self
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError("server did not become healthy")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def kill9(self):
        if self.proc:
            self.proc.kill()
            self.proc.wait(timeout=10)
            try:
                self.proc.stdout.close()
            except Exception:
                pass

    def restart(self, wait=20.0):
        self.kill9()
        time.sleep(0.3)
        return self.start(wait=wait)

    def rss_kb(self):
        try:
            with open(f"/proc/{self.proc.pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1])
        except Exception:
            return None
        return None

    def log_tail(self, n=4000):
        try:
            import fcntl
            fd = self.proc.stdout.fileno()
            # non-blocking drain of whatever is available
            os.set_blocking(fd, False)
            chunks = []
            while True:
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)[-n:].decode(errors="replace")
        except Exception:
            return ""


def http_request(base, method, path, body=None, params=None, headers=None,
                 timeout=30, raw_body=False):
    url = base + path
    if params:
        url += "?" + urlencode(params, doseq=True)
    hdr = dict(headers or {})
    if body is not None and not raw_body and not isinstance(body, (bytes, bytearray)):
        data = json.dumps(body).encode("utf-8")
        hdr.setdefault("Content-Type", "application/json")
    else:
        data = body
        if data is not None and "Content-Type" not in hdr:
            hdr["Content-Type"] = "application/octet-stream"
    req = urllib.request.Request(url, data=data, method=method, headers=hdr)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


class Client:
    def __init__(self, server: Server):
        self.s = server
        self.base = server.base

    def req(self, method, path, **kw):
        return http_request(self.base, method, path, **kw)

    def upload(self, stream: bytes, request_id, root, max_block_bytes=None,
                max_depth=None, path="/upload", via="query", headers=None,
                extra_params=None, timeout=120):
        params = {}
        h = dict(headers or {})
        if via in ("query", "both"):
            params.update({"request_id": request_id, "root": root})
            if max_block_bytes is not None:
                params["max_block_bytes"] = str(max_block_bytes)
            if max_depth is not None:
                params["max_depth"] = str(max_depth)
        if via in ("header", "both"):
            h.update({"X-Request-Id": request_id, "X-Root-Name": root})
            if max_block_bytes is not None:
                h["X-Max-Block-Bytes"] = str(max_block_bytes)
            if max_depth is not None:
                h["X-Max-Depth"] = str(max_depth)
        if via == "json":
            import base64
            envelope = {"request_id": request_id, "root": root,
                        "payload": base64.b64encode(stream).decode()}
            if max_block_bytes is not None:
                envelope["max_block_bytes"] = max_block_bytes
            if max_depth is not None:
                envelope["max_depth"] = max_depth
            return self.req("POST", path, body=envelope, headers=h, timeout=60)
        if extra_params:
            params.update(extra_params)
        return self.req("POST", path, body=stream, params=params, headers=h,
                        raw_body=True, timeout=timeout)

    def json_upload(self, envelope, path="/upload"):
        return self.req("POST", path, body=envelope, timeout=120)

    def roots(self):
        return self.req("GET", "/roots")

    def root(self, name):
        return self.req("GET", f"/roots/{urllib.parse.quote(name)}")

    def stats(self):
        return self.req("GET", "/stats")

    def delete(self, name):
        return self.req("DELETE", f"/roots/{urllib.parse.quote(name)}")

    def export(self, name=None, path=None, timeout=120):
        if path is None:
            path = f"/roots/{urllib.parse.quote(name)}/export" if name else "/export"
        return self.req("GET", path, timeout=timeout)

    def gc(self):
        return self.req("POST", "/gc")


import urllib.parse  # noqa: E402
