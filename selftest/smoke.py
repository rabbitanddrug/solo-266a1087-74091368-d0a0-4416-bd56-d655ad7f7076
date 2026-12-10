"""Quick smoke test against a locally launched server (stdlib only)."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

sys.path.insert(0, "/workspace/blockstore")
import cborio as cb

PORT = 8137
DATA = tempfile.mkdtemp(prefix="bs-smoke-")
ENV = dict(os.environ, BLOCKSTORE_DATA_DIR=DATA, BLOCKSTORE_PORT=str(PORT),
           BLOCKSTORE_HOST="127.0.0.1")
proc = subprocess.Popen([sys.executable, "-u", "/workspace/blockstore/server.py"],
                       env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True)

BASE = f"http://127.0.0.1:{PORT}"


def req(method, path, body=None, params=None, headers=None, raw=False):
    url = BASE + path
    if params:
        from urllib.parse import urlencode
        url += "?" + urlencode(params)
    data = body if raw else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


try:
    for _ in range(100):
        try:
            st, _, b = req("GET", "/healthz")
            if st == 200:
                print("health:", b.decode())
                break
        except Exception:
            time.sleep(0.1)
    else:
        print("SERVER FAILED TO START")
        print(proc.stderr.read())
        sys.exit(1)

    # Build shared subtree: child C = {"name":"c","v":1}
    c_bytes = cb.encode_block({"name": "child", "v": 1, "tags": [1, 2]})
    c_hash = hashlib.sha256(c_bytes).digest()
    # middle M references C
    m_bytes = cb.encode_block({"name": "mid", "child": cb.child_ref(c_hash), "n": 3})
    m_hash = hashlib.sha256(m_bytes).digest()
    # root R references M and C (shared)
    r_bytes = cb.encode_block({"name": "root", "a": cb.child_ref(m_hash),
                               "b": cb.child_ref(c_hash)})
    stream = cb.build_stream([c_bytes, m_bytes, r_bytes])
    print("stream len", len(stream), "blocks", len(c_bytes), len(m_bytes), len(r_bytes))

    st, hdr, b = req("POST", "/upload", body=stream, raw=True,
                     params={"request_id": "req-1", "root": "tree-a",
                             "max_block_bytes": "1048576", "max_depth": "16"},
                     headers={"Content-Type": "application/octet-stream"})
    print("upload1", st, b.decode()[:600])
    r1 = json.loads(b)
    assert st == 200, st
    assert r1["commit_number"] == 1, r1
    assert r1["root_hash"] == hashlib.sha256(r_bytes).hexdigest()
    assert r1["block_count"] == 3

    # replay identical
    st, hdr, b = req("POST", "/upload", body=stream, raw=True,
                     params={"request_id": "req-1", "root": "tree-a",
                             "max_block_bytes": "1048576", "max_depth": "16"},
                     headers={"Content-Type": "application/octet-stream"})
    print("replay", st, hdr.get("X-Idempotent-Replay"), b.decode()[:200])
    assert st == 200 and hdr.get("X-Idempotent-Replay") == "1"
    assert json.loads(b)["commit_number"] == 1

    # changed same id -> conflict
    st, hdr, b = req("POST", "/upload", body=stream + b"\x00", raw=True,
                     params={"request_id": "req-1", "root": "tree-a",
                             "max_block_bytes": "1048576", "max_depth": "16"},
                     headers={"Content-Type": "application/octet-stream"})
    print("conflict", st, b.decode()[:300])
    assert st == 409, st

    # bad magic
    st, _, b = req("POST", "/upload", body=b"\x00\x00\x00" + c_bytes, raw=True,
                   params={"request_id": "bad-magic", "root": "x",
                           "max_block_bytes": "1048576", "max_depth": "16"},
                   headers={"Content-Type": "application/octet-stream"})
    print("badmagic", st, b.decode())
    assert st == 400 and json.loads(b)["code"] == "BAD_MAGIC"
    assert json.loads(b)["offset"] == 0

    # dangling child
    dang = cb.encode_block({"ref": cb.child_ref(b"\x11" * 32)})
    st, _, b = req("POST", "/upload", body=cb.build_stream([dang]), raw=True,
                    params={"request_id": "dang", "root": "y",
                            "max_block_bytes": "1048576", "max_depth": "16"},
                    headers={"Content-Type": "application/octet-stream"})
    print("dangling", st, b.decode())
    assert st == 400 and json.loads(b)["code"] == "DANGLING_CHILD"

    # float forbidden
    float_block = bytes.fromhex("01 f9 3e00")  # map? no: uint key 1 -> float 1.5 as top item? just a float item
    st, _, b = req("POST", "/upload", body=cb.MAGIC + float_block, raw=True,
                    params={"request_id": "float", "root": "z",
                            "max_block_bytes": "1048576", "max_depth": "16"},
                    headers={"Content-Type": "application/octet-stream"})
    print("float", st, b.decode())
    assert st == 400 and json.loads(b)["code"] == "FLOAT_FORBIDDEN"

    # key order violation: canonical map {"a":1,"b":2} reordered manually
    good = cb.encode_block({"a": 1, "b": 2})
    # build reordered: a2 61 62 02 61 61 01
    bad_order = bytes.fromhex("a2 61 62 02 61 61 01".replace(" ", ""))
    st, _, b = req("POST", "/upload", body=cb.build_stream([bad_order]), raw=True,
                    params={"request_id": "keyord", "root": "k",
                            "max_block_bytes": "1048576", "max_depth": "16"},
                    headers={"Content-Type": "application/octet-stream"})
    print("keyorder", st, b.decode())
    assert st == 400 and json.loads(b)["code"] == "KEY_ORDER", b.decode()

    # duplicate key
    dup = bytes.fromhex("a2 61 61 01 61 61 02".replace(" ", ""))
    st, _, b = req("POST", "/upload", body=cb.build_stream([dup]), raw=True,
                    params={"request_id": "dup", "root": "d",
                            "max_block_bytes": "1048576", "max_depth": "16"},
                    headers={"Content-Type": "application/octet-stream"})
    print("dupkey", st, b.decode())
    assert st == 400 and json.loads(b)["code"] == "DUPLICATE_KEY"

    # non-shortest: uint 100 as 18 64? that's shortest for 100 (24..255). Use 1 as 18 01
    nonshort = bytes.fromhex("18 01")
    st, _, b = req("POST", "/upload", body=cb.build_stream([nonshort]), raw=True,
                    params={"request_id": "ns", "root": "n",
                            "max_block_bytes": "1048576", "max_depth": "16"},
                    headers={"Content-Type": "application/octet-stream"})
    print("nonshort", st, b.decode())
    assert st == 400 and json.loads(b)["code"] == "NON_CANONICAL"

    # bad utf8
    badutf = bytes.fromhex("61 ff")  # tstr len1 with 0xff
    st, _, b = req("POST", "/upload", body=cb.build_stream([badutf]), raw=True,
                    params={"request_id": "utf", "root": "u",
                            "max_block_bytes": "1048576", "max_depth": "16"},
                    headers={"Content-Type": "application/octet-stream"})
    print("badutf", st, b.decode())
    assert st == 400 and json.loads(b)["code"] == "BAD_UTF8"

    # truncation: valid head 1a needing 4 bytes but only 2
    trunc = bytes.fromhex("1a 00 01")
    st, _, b = req("POST", "/upload", body=cb.build_stream([trunc]), raw=True,
                    params={"request_id": "tr", "root": "t",
                            "max_block_bytes": "1048576", "max_depth": "16"},
                    headers={"Content-Type": "application/octet-stream"})
    print("trunc", st, b.decode())
    assert st == 400 and json.loads(b)["code"] == "TRUNCATED"

    # no blocks
    st, _, b = req("POST", "/upload", body=cb.MAGIC, raw=True,
                    params={"request_id": "empty", "root": "e",
                            "max_block_bytes": "1048576", "max_depth": "16"},
                    headers={"Content-Type": "application/octet-stream"})
    print("noblocks", st, b.decode())
    assert st == 400 and json.loads(b)["code"] == "NO_BLOCKS"

    # depth limit
    deep = cb.encode_block([[[1]]])  # depth 3 arrays
    st, _, b = req("POST", "/upload", body=cb.build_stream([deep]), raw=True,
                    params={"request_id": "deep", "root": "dp",
                            "max_block_bytes": "1048576", "max_depth": "2"},
                    headers={"Content-Type": "application/octet-stream"})
    print("depth", st, b.decode())
    assert st == 400 and json.loads(b)["code"] == "NESTING_TOO_DEEP"

    # block size limit
    big = cb.encode_block({"x": b"y" * 1000})
    st, _, b = req("POST", "/upload", body=cb.build_stream([big]), raw=True,
                    params={"request_id": "big", "root": "bg",
                            "max_block_bytes": "64", "max_depth": "16"},
                    headers={"Content-Type": "application/octet-stream"})
    print("toobig", st, b.decode()[:300])
    assert st == 400 and json.loads(b)["code"] == "BLOCK_TOO_LARGE"

    # roots list + stats
    st, _, b = req("GET", "/roots")
    print("roots", st, b.decode()[:800])
    roots = json.loads(b)["roots"]
    names = {r["name"] for r in roots}
    assert "tree-a" in names and all(n not in names for n in
                                     ["x", "y", "z", "k", "d", "n", "u", "t", "e", "dp", "bg"])
    st, _, b = req("GET", "/stats")
    stats = json.loads(b)
    print("stats", stats)
    assert stats["block_count"] == 3, stats
    assert stats["physical_bytes"] == len(c_bytes) + len(m_bytes) + len(r_bytes)

    # export root
    st, hdr, b = req("GET", "/roots/tree-a/export")
    print("export", st, hdr.get("Content-Type"), len(b), b[:3].hex())
    assert st == 200 and b[:3] == cb.MAGIC
    # parse exported stream with our scanner to verify boundaries/order
    import io
    from cborio import TeeReader, BlockScanner
    from server import BytesSource
    tr = TeeReader(BytesSource(b))
    assert tr.read_exact(3) == cb.MAGIC
    order = []
    while not tr.at_end():
        sc = BlockScanner(tr, None, None).scan()
        order.append((sc.size, tr.count - sc.size))
    print("export block sizes/offsets", order)
    # expected child-first order: C, M, R
    assert [o[0] for o in order] == [len(c_bytes), len(m_bytes), len(r_bytes)], order
    assert b[3:3 + len(c_bytes)] == c_bytes
    assert b[3 + len(c_bytes):3 + len(c_bytes) + len(m_bytes)] == m_bytes
    assert b[3 + len(c_bytes) + len(m_bytes):] == r_bytes

    # whole-store export equals root export (only root)
    st, _, b2 = req("GET", "/export")
    assert b2 == b, (len(b2), len(b))
    # empty-ish: delete root then export all == magic
    st, _, b = req("DELETE", "/roots/tree-a")
    print("delete", st, b.decode()[:300])
    assert st == 200
    st, _, b = req("GET", "/export")
    print("empty export", st, b.hex(), len(b))
    assert b == cb.MAGIC
    st, _, b2 = req("GET", "/export")
    assert b2 == cb.MAGIC

    # delete missing -> 404
    st, _, b = req("DELETE", "/roots/tree-a")
    print("delete-again", st, b.decode())
    assert st == 404

    print("SMOKE OK")
finally:
    proc.terminate()
    try:
        out, err = proc.communicate(timeout=5)
        if proc.returncode not in (0, -15):
            print("server stderr:\n", err[-3000:])
    except Exception:
        proc.kill()
