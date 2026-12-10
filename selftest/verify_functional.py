"""Comprehensive functional verification for the CBOR block store.

Run: python3 selftest/verify_functional.py
Spawns the real server on a temp data dir and exercises the full contract.
"""
import hashlib
import json
import os
import sys
import tempfile
import threading
import time
import traceback

sys.path.insert(0, "/workspace/blockstore")
sys.path.insert(0, "/workspace/selftest")

import cborio as cb
from bsclient import Server, Client, http_request

PORT = int(os.environ.get("VERIFY_PORT", "8141"))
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


def section(title):
    print(f"\n=== {title} ===")


def sha(b):
    return hashlib.sha256(b).hexdigest()


class MemSource:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def read(self, n=-1):
        if n is None or n < 0:
            out = self.data[self.pos:]
            self.pos = len(self.data)
            return out
        out = self.data[self.pos:self.pos + n]
        self.pos += len(out)
        return out

    def at_end(self):
        return self.pos >= len(self.data)


def split_stream(data):
    """Split a wire stream into raw block byte strings with ref digests."""
    assert data[:3] == cb.MAGIC, data[:6].hex()
    tr = cb.TeeReader(MemSource(data))
    tr.read_exact(3)
    blocks = []
    while not tr.at_end():
        start = tr.count
        sc = cb.BlockScanner(tr, None, None).scan()
        end = tr.count
        raw = data[start:end]
        blocks.append({"raw": raw, "sha": sha(raw), "size": len(raw),
                       "refs": [r[0].hex() for r in sc.refs]})
    return blocks


def tree_fixture(prefix="t", pad=4):
    """Diamond shared-subtree fixture: C shared by M1/M2 and root R."""
    c = cb.encode_block({"kind": "chunk", "name": f"{prefix}-C",
                          "pad": bytes([0x41 + (i % 26) for i in range(pad)])})
    ch = sha(c)
    m1 = cb.encode_block({"kind": "mid", "name": f"{prefix}-M1",
                          "child": cb.child_ref(bytes.fromhex(ch)), "v": 1})
    m2 = cb.encode_block({"kind": "mid", "name": f"{prefix}-M2",
                          "child": cb.child_ref(bytes.fromhex(ch)), "v": 2})
    r = cb.encode_block({"kind": "root", "name": f"{prefix}-R",
                          "m1": cb.child_ref(bytes.fromhex(sha(m1))),
                          "m2": cb.child_ref(bytes.fromhex(sha(m2))),
                          "c": cb.child_ref(bytes.fromhex(ch))})
    return {"C": c, "M1": m1, "M2": m2, "R": r,
            "stream": cb.build_stream([c, m1, m2, r])}


def main():
    srv = Server(port=PORT, data_dir=tempfile.mkdtemp(prefix="bs-func-"))
    try:
        srv.start()
    except Exception as e:
        print("server start failed:", e)
        print(srv.log_tail())
        return 2
    cli = Client(srv)
    try:
        # ---------------------------------------------------------------
        section("0. health / index / empty export consistency")
        st, _h, b = cli.req("GET", "/healthz")
        check("health 200", st == 200, b[:200])
        st, _h, b = cli.req("GET", "/")
        check("index lists endpoints", st == 200 and b"endpoints" in b, b[:200])
        st, _h, e1 = cli.export()
        st2, _h, e2 = cli.export()
        check("empty export is magic only", e1 == cb.MAGIC and st == 200,
              f"status={st} len={len(e1)}")
        check("empty export repeated identical", e1 == e2)

        # ---------------------------------------------------------------
        section("1. shared subtree upload + commit numbering + receipt")
        fx = tree_fixture("alpha")
        st, h, b = cli.upload(fx["stream"], "req-alpha-1", "sharedA",
                               max_block_bytes=1 << 20, max_depth=32)
        rec = json.loads(b)
        check("upload 200", st == 200, f"{st} {b[:300]}")
        check("commit_number == 1", rec.get("commit_number") == 1, str(rec.get("commit_number")))
        check("receipt root hash = last block", rec.get("root_hash") == sha(fx["R"]),
              f"{rec.get('root_hash')} vs {sha(fx['R'])}")
        check("receipt block_count 4", rec.get("block_count") == 4, str(rec.get("block_count")))
        check("X-Commit-Number header", h.get("X-Commit-Number") == "1", str(h))

        # Replay identical via query channel -> original receipt.
        st, h, b = cli.upload(fx["stream"], "req-alpha-1", "sharedA",
                               max_block_bytes=1 << 20, max_depth=32)
        check("replay 200", st == 200, st)
        check("replay header", h.get("X-Idempotent-Replay") == "1", str(h))
        check("replay returns commit 1", json.loads(b)["commit_number"] == 1, b[:200])

        # Same number, changed body -> conflict.
        st, _h, b = cli.upload(fx["stream"] + b"\x00", "req-alpha-1", "sharedA",
                                 max_block_bytes=1 << 20, max_depth=32)
        check("changed same request -> 409", st == 409, f"{st} {b[:200]}")
        check("conflict code", json.loads(b).get("code") == "REQUEST_CONFLICT", b[:200])

        # Same request id but different root -> conflict.
        st, _h, b = cli.upload(fx["stream"], "req-alpha-1", "otherRoot",
                                 max_block_bytes=1 << 20, max_depth=32)
        check("same id different root -> 409", st == 409, f"{st}")

        # ---------------------------------------------------------------
        section("2. second root sharing C from the volume")
        ch = sha(fx["C"])
        rb = cb.encode_block({"kind": "rootB", "name": "beta-RB",
                              "c": cb.child_ref(bytes.fromhex(ch)),
                              "note": "shares C"})
        stream_b = cb.build_stream([rb])  # C already in volume
        st, _h, b = cli.upload(stream_b, "req-beta-1", "sharedB",
                                max_block_bytes=1 << 20, max_depth=32)
        recb = json.loads(b)
        check("cross-volume child accepted", st == 200, f"{st} {b[:300]}")
        check("commit number continues to 2", recb.get("commit_number") == 2,
              str(recb.get("commit_number")))
        st, _h, b = cli.stats()
        stats = json.loads(b)
        check("physical block count 5", stats["block_count"] == 5, str(stats))
        expected_physical = sum(len(x) for x in (fx["C"], fx["M1"], fx["M2"], fx["R"], rb))
        check("physical bytes exact", stats["physical_bytes"] == expected_physical,
              f"{stats['physical_bytes']} vs {expected_physical}")
        reachable_both = expected_physical  # all 5 reachable via the two roots
        check("reachable bytes == physical now",
              stats["reachable_bytes"] == reachable_both, str(stats))

        # ---------------------------------------------------------------
        section("3. export is child-first, deduped, byte-faithful")
        st, h, b = cli.export("sharedA")
        check("export status/type", st == 200 and "cbor" in h.get("Content-Type", ""),
              f"{st} {h.get('Content-Type')}")
        check("export magic", b[:3] == cb.MAGIC)
        blocks = split_stream(b)
        check("export has 4 blocks", len(blocks) == 4, str(len(blocks)))
        order_shas = [x["sha"] for x in blocks]
        expected_order = [sha(fx["C"]), sha(fx["M1"]), sha(fx["M2"]), sha(fx["R"])]
        check("export preserves upload child-first order", order_shas == expected_order,
              f"\n got {order_shas}\n exp {expected_order}")
        check("export bytes equal original stream", b == fx["stream"],
              f"{len(b)} vs {len(fx['stream'])}")
        # Every tag42 ref points to an earlier emitted block.
        earlier = set()
        ok_refs = True
        for blk in blocks:
            for ref in blk["refs"]:
                if ref not in earlier:
                    ok_refs = False
            earlier.add(blk["sha"])
        check("all refs resolve to earlier exported blocks", ok_refs)

        # Export sharedB: only C and RB.
        st, _h, bb = cli.export("sharedB")
        bb_blocks = split_stream(bb)
        check("sharedB export order [C,RB]",
              [x["sha"] for x in bb_blocks] == [sha(fx["C"]), sha(rb)],
              str([x["sha"] for x in bb_blocks]))

        # Whole-store export contains all five in first-seen order.
        st, _h, allb = cli.export()
        all_blocks = split_stream(allb)
        check("whole export 5 blocks dedup", len(all_blocks) == 5, str(len(all_blocks)))
        check("whole export first-seen order",
              [x["sha"] for x in all_blocks] == expected_order + [sha(rb)],
              str([x["sha"] for x in all_blocks]))

        # ---------------------------------------------------------------
        section("4. delete root reclaims only its own blocks; sharing protected")
        st, _h, b = cli.delete("sharedA")
        dres = json.loads(b)
        check("delete sharedA 200", st == 200, f"{st} {b[:200]}")
        check("GC removed 3 A-only blocks", dres.get("removed_blocks") == 3, str(dres))
        st, _h, b = cli.stats()
        stats = json.loads(b)
        check("after delete physical = C+RB",
              stats["physical_bytes"] == len(fx["C"]) + len(rb), str(stats))
        check("C and RB still present (block_count 2)", stats["block_count"] == 2,
              str(stats))
        # sharedB export still works and is intact.
        st, _h, bb = cli.export("sharedB")
        check("sharedB export after sibling delete", st == 200 and bb == cb.build_stream([fx["C"], rb]),
              f"{st} len={len(bb)}")
        # Deleted root -> 404.
        st, _h, _ = cli.export("sharedA")
        check("export deleted root -> 404", st == 404, st)
        st, _h, _ = cli.delete("sharedA")
        check("delete missing -> 404", st == 404, st)
        # Delete sharedB too -> empty store.
        st, _h, b = cli.delete("sharedB")
        check("delete sharedB 200", st == 200, f"{st} {b[:200]}")
        st, _h, b = cli.stats()
        stats = json.loads(b)
        check("store empty after all deletes", stats["block_count"] == 0 and
              stats["physical_bytes"] == 0, str(stats))
        st, _h, e = cli.export()
        check("export empty -> magic", e == cb.MAGIC, e.hex())

        # ---------------------------------------------------------------
        section("5. API convention / channel / path aliases")
        fx2 = tree_fixture("alias")
        # JSON envelope + camelCase params + /api/v1/upload
        import base64
        env = {"requestId": "json-req-1", "rootName": "jsonRoot",
               "maxBlockBytes": 1 << 20, "maxDepth": 32,
               "payload": base64.b64encode(fx2["stream"]).decode()}
        st, _h, b = cli.json_upload(env, path="/api/v1/upload")
        check("JSON envelope /api/v1/upload 200", st == 200, f"{st} {b[:300]}")
        # Commits 1..2 were consumed by sections 1-2 (deletes do not reset
        # the monotonic sequence), so this is commit 3.
        check("json commit number continues globally",
              json.loads(b).get("commit_number") == 3, b[:200])
        # Same request id via header channel with identical bytes -> replay.
        st, h, b = cli.upload(fx2["stream"], "json-req-1", "jsonRoot",
                               max_block_bytes=1 << 20, max_depth=32, via="header")
        check("header-channel replay of json request", st == 200 and
              h.get("X-Idempotent-Replay") == "1", f"{st} {b[:200]}")
        # camelCase query aliases on /v1/upload
        fx3 = tree_fixture("qalias")
        st, _h, b = cli.req("POST", "/v1/upload", body=fx3["stream"], raw_body=True,
                             params={"requestId": "q-req-1", "rootName": "qRoot",
                                     "maxBlockBytes": "1048576", "maxDepth": "16"},
                             headers={"Content-Type": "application/octet-stream"})
        check("camel query aliases /v1/upload", st == 200, f"{st} {b[:200]}")
        # PUT /roots/{name} with query request id
        fx4 = tree_fixture("put")
        st, _h, b = cli.req("PUT", "/roots/putRoot", body=fx4["stream"], raw_body=True,
                             params={"request_id": "put-req-1",
                                     "max_block_bytes": "1048576", "max_depth": "16"},
                             headers={"Content-Type": "application/octet-stream"})
        check("PUT /roots/{name} upload", st == 200, f"{st} {b[:200]}")
        # POST /roots/{name}/upload with request in query
        fx5 = tree_fixture("nested")
        st, _h, b = cli.req("POST", "/roots/nestedRoot/upload", body=fx5["stream"],
                             raw_body=True,
                             params={"request_id": "nested-req-1",
                                     "max_block_bytes": "1048576", "max_depth": "16"},
                             headers={"Content-Type": "application/octet-stream"})
        check("POST /roots/{name}/upload", st == 200, f"{st} {b[:200]}")
        # GET aliases
        st, _h, b = cli.req("GET", "/api/v1/roots")
        check("GET /api/v1/roots", st == 200 and b"jsonRoot" in b, f"{st}")
        st, _h, b = cli.req("GET", "/api/v1/stats")
        check("GET /api/v1/stats", st == 200 and json.loads(b)["ok"], f"{st}")
        st, _h, b = cli.req("GET", "/v1/roots/qRoot/export")
        check("GET /v1/roots/qRoot/export", st == 200 and b[:3] == cb.MAGIC, f"{st}")
        st, _h, b = cli.req("POST", "/reclaim")
        check("POST /reclaim gc", st == 200 and "physical_bytes" in json.loads(b), f"{st} {b[:200]}")
        # DELETE /root?name= alias
        st, _h, b = cli.req("DELETE", "/root", params={"name": "putRoot"})
        check("DELETE /root?name=", st == 200, f"{st} {b[:200]}")

        # multipart/form-data upload
        fx6 = tree_fixture("multi")
        boundary = "----gsbverifyboundary01"
        mp = b""
        mp += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"request_id\"\r\n\r\n"
               f"multi-req-1\r\n").encode()
        mp += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"root\"\r\n\r\n"
               f"multiRoot\r\n").encode()
        mp += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"max_depth\"\r\n\r\n"
               f"32\r\n").encode()
        mp += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
               f"filename=\"stream.cbor\"\r\nContent-Type: application/cbor\r\n\r\n").encode()
        mp += fx6["stream"] + b"\r\n"
        mp += f"--{boundary}--\r\n".encode()
        st, _h, b = cli.req("POST", "/upload", body=mp, raw_body=True,
                             headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
        check("multipart upload", st == 200, f"{st} {b[:300]}")
        st, _h, b = cli.export("multiRoot")
        check("multipart root export faithful", st == 200 and b == fx6["stream"],
              f"{st} len {len(b)} vs {len(fx6['stream'])}")

        # unknown route / method
        st, _h, _ = cli.req("GET", "/nope/not-a-route")
        check("unknown route 404", st == 404, st)

        # ---------------------------------------------------------------
        section("6. cbor2 interoperability (RFC canonical fixtures)")
        try:
            sys.path.insert(0, "/tmp/refcbor/wheel")
            import cbor2  # type: ignore
            # Canonical cbor2 string-key map with no refs -> single block
            # must be accepted and exported verbatim.
            obj_simple = {"name": "cbor2-tree", "count": 42, "ok": True,
                          "tags": [1, 2, 3]}
            enc_simple = cbor2.dumps(obj_simple, canonical=True)
            st, _h, b = cli.upload(cb.MAGIC + enc_simple, "cbor2-simple-req",
                                     "cbor2Simple", max_block_bytes=1 << 20,
                                     max_depth=32)
            check("accept cbor2 canonical (length-first)", st == 200,
                  f"{st} {b[:300]}")
            st, _h, exp = cli.export("cbor2Simple")
            check("cbor2 single block exported verbatim",
                  exp == cb.MAGIC + enc_simple,
                  f"{len(exp)} vs {len(cb.MAGIC + enc_simple)}")
            # Tag 42 interop: store target, then a cbor2 CBORTag reference.
            target = cb.encode_block({"payload": b"target-block-for-cbor2" * 2})
            cli.upload(cb.build_stream([target]), "cbor2-target", "cbor2Target",
                        max_block_bytes=1 << 20, max_depth=32)
            obj2 = {"name": "cbor2-tree", "count": 42, "ok": True,
                    "child": cbor2.CBORTag(42, bytes.fromhex(sha(target)))}
            enc2 = cbor2.dumps(obj2, canonical=True)
            st, _h, b = cli.upload(cb.MAGIC + enc2, "cbor2-req", "cbor2Root",
                                     max_block_bytes=1 << 20, max_depth=32)
            check("accept cbor2 CBORTag(42, sha256)", st == 200,
                  f"{st} {b[:300]}")
            st, _h, exp2 = cli.export("cbor2Root")
            ex_blocks = split_stream(exp2)
            check("cbor2 tag root export includes target then root",
                  [x["sha"] for x in ex_blocks] == [sha(target), sha(enc2)],
                  str([x["sha"] for x in ex_blocks]))
            check("cbor2 root block bytes verbatim in export",
                  ex_blocks[-1]["raw"] == enc2)
            # Mixed-key RFC 8949 example order (length-first under cbor2).
            keys = [10, 100, -1, "z", "aa", (100,), (-1,), False]
            mixed = {k: i for i, k in enumerate(keys)}
            enc_mixed = cbor2.dumps(mixed, canonical=True)
            st, _h, b = cli.upload(cb.MAGIC + enc_mixed, "cbor2-mixed", "mixedRoot",
                                    max_block_bytes=1 << 20, max_depth=32)
            check("accept mixed-type canonical map ordering", st == 200,
                  f"{st} {b[:300]}")
            # Our own core-bytewise encoder output is accepted too.
            core = cb.canon_encode({10: "a", 100: "b", -1: "c", "z": "d",
                                     "aa": "e", (100,): "f", (-1,): "g", False: "h"})
            st, _h, b = cli.upload(cb.MAGIC + core, "core-order", "coreRoot",
                                    max_block_bytes=1 << 20, max_depth=32)
            check("accept RFC core bytewise order", st == 200, f"{st} {b[:300]}")
        except ImportError as e:
            print("  SKIP cbor2 interop (wheel not available):", e)

        # ---------------------------------------------------------------
        section("7. export/import round-trip into a fresh empty store")
        rt = tree_fixture("roundtrip")
        cli.upload(rt["stream"], "rt-src", "rtRoot", max_block_bytes=1 << 20, max_depth=32)
        _st, _h, e1 = cli.export("rtRoot")
        check("roundtrip source export parsed", e1[:3] == cb.MAGIC and
              len(split_stream(e1)) == 4)
        srv2 = Server(port=PORT + 1, data_dir=tempfile.mkdtemp(prefix="bs-rt-"))
        srv2.start()
        try:
            cli2 = Client(srv2)
            st, _h, empty_before = cli2.export()
            check("fresh empty store export is magic", empty_before == cb.MAGIC,
                  empty_before.hex())
            st, _h, b = cli2.upload(e1, "rt-import-1", "rtRoot2",
                                     max_block_bytes=1 << 20, max_depth=32)
            check("import exported stream into empty store", st == 200, f"{st} {b[:300]}")
            st, _h, e2 = cli2.export("rtRoot2")
            check("re-export byte-identical", e2 == e1,
                  f"len {len(e2)} vs {len(e1)}")
            st, _h, empty_a = cli2.export()
            check("whole-store export matches root export after import", empty_a == e1,
                  f"{len(empty_a)} vs {len(e1)}")
        finally:
            srv2.stop()

        # ---------------------------------------------------------------
        section("8. concurrent uploads: unique contiguous commit numbers")
        st, _h, b = cli.stats()
        base_seq = json.loads(b)["block_count"]  # not seq; fetch root list max
        st, _h, b = cli.req("GET", "/roots")
        # Use commits via a known root? Instead upload concurrency and check
        # receipts' commit numbers are exactly base+1..base+N by reading
        # /stats? We track via the upload responses.
        N = 12
        results = []
        lock = threading.Lock()

        def worker(i):
            fx = tree_fixture(f"conc{i}", pad=2)
            st, _h, bb = cli.upload(fx["stream"], f"conc-req-{i}", f"concRoot{i}",
                                     max_block_bytes=1 << 20, max_depth=32)
            try:
                rec = json.loads(bb)
                with lock:
                    results.append((i, st, rec.get("commit_number"), rec.get("root_hash")))
            except Exception:
                with lock:
                    results.append((i, st, None, bb[:200]))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(N)]
        t0 = time.time()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        check("all concurrent uploads 200", all(r[1] == 200 for r in results),
              str([(r[0], r[1]) for r in results]))
        seqs = sorted(r[2] for r in results if isinstance(r[2], int))
        check("12 distinct commit numbers", len(set(seqs)) == N, str(seqs))
        check("commit numbers contiguous", seqs == list(range(seqs[0], seqs[0] + N)),
              str(seqs))
        # Every concurrent root queryable and exportable.
        ok_exp = True
        for i in range(N):
            st, _h, bb = cli.export(f"concRoot{i}")
            if st != 200 or bb[:3] != cb.MAGIC:
                ok_exp = False
        check("all concurrent roots exportable", ok_exp)

        # ---------------------------------------------------------------
        section("9. malformed samples: offset/Code matrix + state unchanged")
        before = cli.stats()[2]
        before_stats = json.loads(before)
        malformed = [
            ("bad-magic", b"\xde\xad\xbe\xef", "BAD_MAGIC", 0, "mm1"),
            ("magic-only-no-blocks", cb.MAGIC, "NO_BLOCKS", 3, "mm2"),
            ("indefinite-array", cb.MAGIC + b"\x9f\x01\xff", "INDEFINITE_LENGTH", 3, "mm3"),
            ("indefinite-map", cb.MAGIC + b"\xbf\x61\x61\x01\xff", "INDEFINITE_LENGTH", 3, "mm4"),
            ("float32", cb.MAGIC + b"\xfa\x3f\x80\x00\x00", "FLOAT_FORBIDDEN", 3, "mm5"),
            ("float64", cb.MAGIC + bytes.fromhex("fb3ff0000000000000"),
             "FLOAT_FORBIDDEN", 3, "mm6"),
            ("bad-tag", cb.MAGIC + b"\xc6\x01", "FORBIDDEN_TAG", 3, "mm7"),
            ("tag42-wrong-len", cb.MAGIC + b"\xd8\x2a\x41\x00", "TAG42_BAD_CONTENT", 5, "mm8"),
            ("bad-utf8", cb.MAGIC + bytes.fromhex("62 61 ff"), "BAD_UTF8", 5, "mm9"),
            ("dup-key", cb.MAGIC + bytes.fromhex("a2 61 61 01 61 61 02"),
             "DUPLICATE_KEY", 7, "mm10"),
            ("key-order", cb.MAGIC + bytes.fromhex("a2 61 62 02 61 61 01"),
             "KEY_ORDER", 7, "mm11"),
            ("non-minimal-uint", cb.MAGIC + bytes.fromhex("18 01"),
             "NON_CANONICAL", 3, "mm12"),
            ("truncated-head", cb.MAGIC + bytes.fromhex("1a 00 01"),
             "TRUNCATED", 6, "mm13"),
            ("reserved-ai", cb.MAGIC + bytes.fromhex("f8 18"), "FORBIDDEN_SIMPLE", 3, "mm14"),
            ("undefined", cb.MAGIC + b"\xf7", "FORBIDDEN_SIMPLE", 3, "mm15"),
        ]
        for name, payload, code, off, rid in malformed:
            st, _h, b = cli.upload(payload, rid, f"mal-{rid}",
                                    max_block_bytes=1 << 20, max_depth=32)
            try:
                j = json.loads(b)
            except Exception:
                j = {}
            ok = st == 400 and j.get("code") == code and isinstance(j.get("offset"), int)
            off_ok = j.get("offset") == off
            check(f"malformed {name}: {code}@{off}", ok and off_ok,
                  f"status={st} code={j.get('code')} offset={j.get('offset')} "
                  f"expected={off} body={b[:160]!r}")
        after = json.loads(cli.stats()[2])
        check("state unchanged after malformed batch (block count)",
              after["block_count"] == before_stats["block_count"],
              f"{before_stats['block_count']} -> {after['block_count']}")
        check("state unchanged (physical bytes)",
              after["physical_bytes"] == before_stats["physical_bytes"],
              f"{before_stats['physical_bytes']} -> {after['physical_bytes']}")
        st, _h, b = cli.req("GET", "/roots/mal-mm1")
        check("no root created for rejected uploads", st == 404, st)

        # Process still alive: health + a valid upload after the storm.
        st, _h, b = cli.req("GET", "/healthz")
        check("server alive after malformed storm", st == 200, st)
        fxok = tree_fixture("afterstorm")
        st, _h, b = cli.upload(fxok["stream"], "after-storm-req", "afterStorm",
                                max_block_bytes=1 << 20, max_depth=32)
        check("valid upload after errors works", st == 200, f"{st} {b[:200]}")

    except Exception:
        global FAIL
        FAIL += 1
        FAILURES.append(("section exception", traceback.format_exc()))
        traceback.print_exc()
    finally:
        srv.stop()

    print(f"\n==== FUNCTIONAL SUMMARY: {PASS} passed, {FAIL} failed ====")
    for name, detail in FAILURES:
        print("FAILED:", name, "::", str(detail)[:500])
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
