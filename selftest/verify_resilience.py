"""Resilience verification:

A. Slow streaming export interleaved with root deletion + GC; pins must keep
   the stream intact and shared blocks alive; after drain + reclaim the disk
   footprint is within reachable_bytes * 1.2 + 1 MiB.  Also tests aborting a
   slow client releases its pin and reclaims.
B. SIGKILL multiple restarts: only receipted state survives, idempotent
   receipts replay, commit numbers keep increasing; an upload killed mid-flight
   leaves no receipt and the same request number can be reused.
C. Large declared limits / large total stream: streaming keeps RSS bounded.
"""
import hashlib
import http.client
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, "/workspace/blockstore")
sys.path.insert(0, "/workspace/selftest")

import cborio as cb
from bsclient import Server, Client

PASS = 0
FAIL = 0
FAILURES = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        FAILURES.append((name, detail))
        print(f"  FAIL  {name} :: {detail}")


def section(t):
    print(f"\n=== {t} ===")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def split_block_hashes(data):
    """Return list of (raw, sha, refs) from a wire stream."""
    from verify_functional import split_stream
    return split_stream(data)


def dir_usage(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def slow_get(port, path, chunk=8192, delay=0.003, progress=None,
             abort_after=None, host="127.0.0.1"):
    """Stream a GET slowly.  Returns (kind, got, headers, body); kind is
    'ok' or 'aborted' (body is None when aborted)."""
    conn = http.client.HTTPConnection(host, port, timeout=180)
    try:
        conn.request("GET", path, headers={"Accept": "application/cbor"})
        resp = conn.getresponse()
        headers = {k: v for k, v in resp.getheaders()}
        chunks = []
        got = 0
        while True:
            piece = resp.read(chunk)
            if not piece:
                break
            chunks.append(piece)
            got += len(piece)
            if progress:
                progress(got)
            if abort_after is not None and got >= abort_after:
                try:
                    conn.sock and conn.sock.close()
                except OSError:
                    pass
                return "aborted", got, headers, None
            time.sleep(delay)
        return "ok", got, headers, b"".join(chunks)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def build_big_tree(n_leaves=600, pad=32768):
    c = cb.encode_block({"kind": "shared-C", "pad": b"C" * 256})
    ch = sha(c)
    leaves = []
    for i in range(n_leaves):
        payload = bytes((i * 7 + j) & 0xFF for j in range(pad))
        lb = cb.encode_block({"i": i, "pad": payload})
        leaves.append(lb)
    refs = [cb.child_ref(bytes.fromhex(sha(lb))) for lb in leaves]
    r = cb.encode_block({"leaves": refs,
                          "shared": cb.child_ref(bytes.fromhex(ch)),
                          "n": n_leaves})
    stream = cb.build_stream([c] + leaves + [r])
    rb = cb.encode_block({"kind": "sharedKeep", "c": cb.child_ref(bytes.fromhex(ch))})
    return {"C": c, "leaves": leaves, "R": r, "stream": stream, "RB": rb,
            "tree_blocks": [c] + leaves + [r]}


# ---------------------------------------------------------------------------
# A. slow export vs delete / GC / disk bound
# ---------------------------------------------------------------------------

def test_slow_export():
    section("A. slow export interleaved with delete + reclaim")
    port = 8145
    data_dir = tempfile.mkdtemp(prefix="bs-slow-")
    srv = Server(port=port, data_dir=data_dir)
    srv.start()
    cli = Client(srv)
    try:
        fx = build_big_tree()
        total = len(fx["stream"])
        print(f"  built big tree: stream={total/1e6:.2f} MB blocks={len(fx['tree_blocks'])}")
        st, _h, b = cli.upload(fx["stream"], "slow-big-req", "bigSlow",
                                max_block_bytes=1 << 30, max_depth=64, timeout=300)
        check("big tree upload 200", st == 200, f"{st} {b[:300]}")
        rec = json.loads(b)
        check("big tree commit 1", rec.get("commit_number") == 1, str(rec.get("commit_number")))
        # Second root sharing C.
        st, _h, b = cli.upload(cb.build_stream([fx["RB"]]), "slow-keep-req",
                                "sharedKeep", max_block_bytes=1 << 20, max_depth=32)
        check("sharedKeep upload 200", st == 200, f"{st} {b[:200]}")
        st, _h, b = cli.stats()
        st0 = json.loads(b)
        reachable_before = st0["reachable_bytes"]
        check("all big blocks reachable", st0["block_count"] == len(fx["tree_blocks"]) + 1,
              str(st0["block_count"]))

        # Start the slow export in a worker; signal progress.
        prog = {"got": 0}
        prog_lock = threading.Lock()

        def on_progress(n):
            with prog_lock:
                prog["got"] = n

        result = {}

        def worker():
            result["r"] = slow_get(port, "/roots/bigSlow/export",
                                    chunk=8192, delay=0.003, progress=on_progress)

        th = threading.Thread(target=worker, daemon=True)
        th.start()
        deadline = time.time() + 30
        while time.time() < deadline:
            with prog_lock:
                got = prog["got"]
            if got >= 512 * 1024:
                break
            time.sleep(0.05)
        with prog_lock:
            got_mid = prog["got"]
        check("slow export was still streaming (>=512KB sent)", got_mid >= 512 * 1024,
              f"got={got_mid}")
        # Concurrently delete the root being exported and force reclaim.
        t_del = time.time()
        st, _h, bdel = cli.delete("bigSlow")
        check("delete bigSlow during slow export 200", st == 200, f"{st} {bdel[:200]}")
        st, _h, bgc = cli.gc()
        check("gc during pinned export 200", st == 200, f"{st} {bgc[:200]}")
        gc_mid = json.loads(bgc)
        # The pin protects the whole big closure; only nothing-or-other dead.
        check("pinned blocks protected during export",
              gc_mid.get("pinned_blocks", 0) >= len(fx["tree_blocks"]),
              f"pinned={gc_mid.get('pinned_blocks')}")
        # Wait for the slow export to drain.
        th.join(timeout=180)
        check("slow export thread finished", not th.is_alive(), "timeout")
        r = result.get("r")
        check("slow export returned ok", r is not None and r[0] == "ok",
              str(r[:2] if r else None))
        if r and r[0] == "ok":
            _kind, got_len, headers, body = r
            check("export Content-Length matches", int(headers.get("Content-Length", -1)) == total,
                  headers.get("Content-Length"))
            check("full body length", len(body) == total, f"{len(body)} vs {total}")
            check("export body byte-identical to uploaded stream", body == fx["stream"],
                  f"{len(body)} vs {len(fx['stream'])}")
            blocks = split_block_hashes(body)
            check("export block count", len(blocks) == len(fx["tree_blocks"]),
                  str(len(blocks)))
            # verify every block hash and child-first property
            sha_ok = all(blk["sha"] == sha(blk["raw"]) for blk in blocks)
            check("every exported block sha256 verifies", sha_ok)
            earlier = set()
            order_ok = True
            for blk in blocks:
                for ref in blk["refs"]:
                    if ref not in earlier:
                        order_ok = False
                earlier.add(blk["sha"])
            check("export is child-first (refs precede parents)", order_ok)
            check("export tip is the bound root block",
                  blocks[-1]["sha"] == sha(fx["R"]))

        # After drain, the server released the pin and ran GC; force another.
        st, _h, b = cli.gc()
        gc_after = json.loads(b)
        st, _h, b = cli.stats()
        stats = json.loads(b)
        reachable_keep = len(fx["C"]) + len(fx["RB"])
        check("post-drain physical == sharedKeep closure",
              stats["physical_bytes"] == reachable_keep,
              f"physical={stats['physical_bytes']} expected={reachable_keep} gc={gc_after}")
        check("post-drain block count 2 (C + RB)", stats["block_count"] == 2,
              str(stats["block_count"]))
        disk = dir_usage(data_dir)
        bound = reachable_keep * 1.2 + 1024 * 1024
        check("disk usage <= reachable*1.2 + 1MiB", disk <= bound,
              f"disk={disk} reachable={reachable_keep} bound={bound}")
        check("reported physical within bound too",
              stats["physical_bytes"] <= bound, str(stats["physical_bytes"]))
        # Shared root still exports correctly.
        st, _h, bb = cli.export("sharedKeep")
        check("sharedKeep export intact after all reclaim",
              st == 200 and bb == cb.build_stream([fx["C"], fx["RB"]]),
              f"st={st} len={len(bb) if bb else 0}")
        # Health still good.
        st, _h, _ = cli.req("GET", "/healthz")
        check("server alive after concurrency", st == 200, st)

        # Remove the shared root so A2 starts from an empty store.
        st, _h, b = cli.delete("sharedKeep")
        check("delete sharedKeep after A1", st == 200, f"{st} {b[:200]}")
        cli.gc()
        st, _h, b = cli.stats()
        check("store empty before A2", json.loads(b)["block_count"] == 0, b[:200])

        # -----------------------------------------------------------
        section("A2. aborted slow client releases pin and reclaim happens")
        fx2 = build_big_tree(n_leaves=120, pad=16384)
        st, _h, b = cli.upload(fx2["stream"], "abort-req", "abortRoot",
                                max_block_bytes=1 << 30, max_depth=64)
        check("abort-tree upload 200", st == 200, f"{st} {b[:200]}")
        abort_result = {}

        def abort_worker():
            abort_result["r"] = slow_get(port, "/roots/abortRoot/export",
                                          chunk=65536, delay=0.0,
                                          abort_after=300 * 1024)

        ta = threading.Thread(target=abort_worker, daemon=True)
        ta.start()
        ta.join(timeout=60)
        check("abort client stopped", abort_result.get("r", (None,))[0] == "aborted",
              str(abort_result.get("r"))[:200])
        st, _h, b = cli.delete("abortRoot")
        check("delete abortRoot after client abort", st == 200, f"{st} {b[:200]}")
        # Poll GC until the pin is released and blocks reclaimed.
        ok_reclaim = False
        last = None
        for _ in range(50):
            st, _h, b = cli.gc()
            last = json.loads(b)
            if last["physical_bytes"] == 0 and last["block_count"] == 0:
                ok_reclaim = True
                break
            time.sleep(0.2)
        check("aborted export pin released and space reclaimed", ok_reclaim,
              f"last gc={last}")
        st, _h, b = cli.req("GET", "/healthz")
        check("server alive after abort", st == 200, st)
        st, _h, b = cli.upload(cb.build_stream([cb.encode_block({"ok": True})]),
                                "after-abort-req", "afterAbort",
                                max_block_bytes=1 << 20, max_depth=16)
        check("uploads still work after abort storm", st == 200, f"{st} {b[:200]}")
        cli.delete("afterAbort")
        cli.gc()
    finally:
        srv.stop()


# ---------------------------------------------------------------------------
# B. SIGKILL restarts / durability / seq continuation
# ---------------------------------------------------------------------------

def test_restart_durability():
    section("B. SIGKILL multiple restarts and commit sequence continuation")
    port = 8146
    data_dir = tempfile.mkdtemp(prefix="bs-restart-")
    srv = Server(port=port, data_dir=data_dir)
    srv.start()
    cli = Client(srv)
    receipts = {}
    try:
        fx1 = build_big_tree(n_leaves=4, pad=64)
        fx2 = build_big_tree(n_leaves=3, pad=64)
        fx3 = build_big_tree(n_leaves=5, pad=64)
        for rid, root, fx in [("life-1", "lifeA", fx1),
                               ("life-2", "lifeB", fx2),
                               ("life-3", "lifeA", fx3)]:
            st, _h, b = cli.upload(fx["stream"], rid, root,
                                    max_block_bytes=1 << 20, max_depth=32)
            check(f"upload {rid} 200", st == 200, f"{st} {b[:200]}")
            receipts[rid] = b
            check(f"{rid} commit expected", json.loads(b)["commit_number"] ==
                  {"life-1": 1, "life-2": 2, "life-3": 3}[rid], b[:120])

        # Hard kill #1.
        srv.kill9()
        check("process killed (rc known)", srv.proc.returncode is not None)
        srv.start()
        cli = Client(srv)
        st, _h, b = cli.req("GET", "/roots")
        roots = {r["name"]: r for r in json.loads(b)["roots"]}
        check("roots survived restart", set(roots) == {"lifeA", "lifeB"}, str(set(roots)))
        check("lifeA bound to commit 3 (latest rebind)",
              roots["lifeA"]["commit_number"] == 3, str(roots.get("lifeA")))
        # Receipt replay across restart returns the original receipt.
        st, h, b = cli.upload(fx1["stream"], "life-1", "lifeA",
                               max_block_bytes=1 << 20, max_depth=32)
        check("cross-restart replay 200", st == 200, f"{st}")
        check("cross-restart replay header", h.get("X-Idempotent-Replay") == "1")
        check("cross-restart receipt commit 1", json.loads(b)["commit_number"] == 1, b[:120])
        check("cross-restart receipt body equals stored", b == receipts["life-1"])
        # Sequence continues at 4.
        st, _h, b = cli.upload(build_big_tree(n_leaves=2, pad=32)["stream"],
                                "life-4", "lifeC", max_block_bytes=1 << 20, max_depth=32)
        check("commit continues at 4 after restart",
              json.loads(b).get("commit_number") == 4, b[:160])

        # Hard kill #2.
        srv.kill9()
        srv.start()
        cli = Client(srv)
        st, _h, b = cli.req("GET", "/roots")
        names = {r["name"] for r in json.loads(b)["roots"]}
        check("roots survived second kill", names == {"lifeA", "lifeB", "lifeC"}, str(names))
        st, h, b = cli.upload(fx3["stream"], "life-3", "lifeA",
                               max_block_bytes=1 << 20, max_depth=32)
        check("second-cycle replay life-3 -> commit 3",
              st == 200 and h.get("X-Idempotent-Replay") == "1" and
              json.loads(b)["commit_number"] == 3, f"{st} {b[:120]}")
        st, _h, b = cli.upload(build_big_tree(n_leaves=2, pad=32)["stream"],
                                "life-5", "lifeE", max_block_bytes=1 << 20, max_depth=32)
        check("commit continues at 5 after second restart",
              json.loads(b).get("commit_number") == 5, b[:160])

        # Mid-flight upload killed before commit: no receipt, id reusable,
        # sequence still at 6 for the next committed request.
        big_mid = build_big_tree(n_leaves=400, pad=32768)["stream"]  # ~13MB
        sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        req_lines = (
            f"POST /upload?request_id=kill-mid&root=killMid&max_block_bytes=1073741824"
            f"&max_depth=64 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"Content-Length: {len(big_mid)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        sock.sendall(req_lines)
        sock.sendall(big_mid[:512 * 1024])
        time.sleep(0.3)
        srv.kill9()
        try:
            sock.close()
        except OSError:
            pass
        time.sleep(0.3)
        srv.start()
        cli = Client(srv)
        st, _h, b = cli.req("GET", "/roots")
        check("killed mid-upload left no killMid root",
              "killMid" not in {r["name"] for r in json.loads(b)["roots"]}, b[:300])
        tmp_left = os.listdir(os.path.join(data_dir, "tmp"))
        check("staging tmp cleaned on restart", tmp_left == [], str(tmp_left[:5]))
        # Reuse the same request number with a small valid payload.
        small = cb.build_stream([cb.encode_block({"after": "kill"})])
        st, _h, b = cli.upload(small, "kill-mid", "killMid",
                                 max_block_bytes=1 << 20, max_depth=16)
        check("request number reusable after killed attempt", st == 200, f"{st} {b[:200]}")
        check("commit sequence reaches 6 (no gap from killed upload)",
              json.loads(b).get("commit_number") == 6, b[:160])
        # Final state consistent and every root exportable.
        st, _h, b = cli.stats()
        stats = json.loads(b)
        check("final stats healthy", stats["ok"] and stats["root_count"] == 5, str(stats))
        for name in ("lifeA", "lifeB", "lifeC", "lifeE", "killMid"):
            st, _h, bb = cli.export(name)
            check(f"export {name} after all restarts", st == 200 and bb[:3] == cb.MAGIC,
                  f"st={st}")
    finally:
        srv.stop()


# ---------------------------------------------------------------------------
# C. Memory / declared limits / total length
# ---------------------------------------------------------------------------

def test_memory_scale():
    section("C. streaming memory under huge declarations and long streams")
    port = 8147
    data_dir = tempfile.mkdtemp(prefix="bs-mem-")
    srv = Server(port=port, data_dir=data_dir)
    srv.start()
    cli = Client(srv)
    try:
        time.sleep(0.5)
        rss0 = srv.rss_kb()
        n = 800
        pad = 8192
        fx = build_big_tree(n_leaves=n, pad=pad)
        stream_mb = len(fx["stream"]) / 1e6
        print(f"  memory fixture: {stream_mb:.1f} MB, {len(fx['tree_blocks'])} blocks")
        t0 = time.time()
        st, _h, b = cli.upload(fx["stream"], "mem-big-1", "memRoot",
                                max_block_bytes=10 ** 15, max_depth=10 ** 9,
                                timeout=300)
        dt = time.time() - t0
        check("huge-declaration upload 200", st == 200, f"{st} {b[:200]}")
        check("commit 1", json.loads(b).get("commit_number") == 1, b[:120])
        rss_after_upload = srv.rss_kb()
        print(f"  RSS baseline={rss0} KB after upload={rss_after_upload} KB "
              f"({dt:.1f}s)")
        st, _h, body = cli.export("memRoot", timeout=300)
        check("big export 200 and complete", st == 200 and len(body) == len(fx["stream"]),
              f"st={st} len={len(body)}")
        rss_after_export = srv.rss_kb()
        print(f"  RSS after export={rss_after_export} KB")
        # Generous bounded-memory threshold: stdlib server + SQLite + Python
        # runtime stays well under 256 MiB for a ~7 MB streaming workload.
        check("RSS bounded after upload (<256MiB)",
              rss_after_upload is None or rss_after_upload < 256 * 1024,
              f"rss={rss_after_upload}")
        check("RSS bounded after export (<256MiB)",
              rss_after_export is None or rss_after_export < 256 * 1024,
              f"rss={rss_after_export}")
        # Many sequential smaller uploads accumulate total length but not RSS.
        for i in range(6):
            fxi = build_big_tree(n_leaves=120, pad=4096)
            st, _h, b = cli.upload(fxi["stream"], f"mem-seq-{i}", f"memSeq{i}",
                                    max_block_bytes=10 ** 15, max_depth=10 ** 9,
                                    timeout=120)
            assert st == 200, (i, st, b[:200])
        rss_final = srv.rss_kb()
        print(f"  RSS after 6 more trees (~30MB total)={rss_final} KB")
        check("RSS still bounded after cumulative length (<300MiB)",
              rss_final is None or rss_final < 300 * 1024, f"rss={rss_final}")
        st, _h, b = cli.stats()
        stats = json.loads(b)
        check("stats count all roots", stats["root_count"] == 7, str(stats["root_count"]))
    finally:
        srv.stop()
        shutil.rmtree(data_dir, ignore_errors=True)


def main():
    global FAIL
    try:
        test_slow_export()
    except Exception:
        import traceback
        FAIL += 1
        FAILURES.append(("A exception", traceback.format_exc()))
        traceback.print_exc()
    try:
        test_restart_durability()
    except Exception:
        import traceback
        FAIL += 1
        FAILURES.append(("B exception", traceback.format_exc()))
        traceback.print_exc()
    try:
        test_memory_scale()
    except Exception:
        import traceback
        FAIL += 1
        FAILURES.append(("C exception", traceback.format_exc()))
        traceback.print_exc()
    print(f"\n==== RESILIENCE SUMMARY: {PASS} passed, {FAIL} failed ====")
    for name, detail in FAILURES:
        print("FAILED:", name, "::", str(detail)[:800])
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
