"""Validate the shipped sample pack (samples/manifest.json) against a live
server started from blockstore/server.py."""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, "/workspace/selftest")
sys.path.insert(0, "/workspace/blockstore")

from bsclient import Server, Client  # noqa: E402

SAMPLES = "/workspace/samples"


def main():
    subprocess.run([sys.executable, os.path.join(SAMPLES, "make_samples.py")],
                   check=True)
    manifest = json.load(open(os.path.join(SAMPLES, "manifest.json"), encoding="utf-8"))
    srv = Server(port=8148, data_dir=tempfile.mkdtemp(prefix="bs-samples-"))
    srv.start()
    cli = Client(srv)
    fails = 0
    try:
        for case in manifest["malformed"]:
            path = os.path.join(SAMPLES, case["file"])
            data = open(path, "rb").read()
            p = case["upload_params"]
            st, _h, b = cli.req("POST", "/upload", body=data, raw_body=True,
                                 params=p,
                                 headers={"Content-Type": "application/octet-stream"},
                                 timeout=60)
            try:
                j = json.loads(b)
            except Exception:
                j = {}
            ok = (st == 400 and j.get("code") == case["expected_code"]
                  and j.get("offset") == case["expected_offset"])
            print(f"{'PASS' if ok else 'FAIL'} {case['file']:28s} "
                  f"status={st} code={j.get('code')} off={j.get('offset')} "
                  f"expect={case['expected_code']}@{case['expected_offset']}")
            if not ok:
                fails += 1
                print("   body:", b[:300])
        # Valid samples upload + export round-trip.
        for vs in manifest["valid_samples"]:
            if vs["file"] == "empty.stream":
                continue
            data = open(os.path.join(SAMPLES, vs["file"]), "rb").read()
            rid = "valid-" + vs["file"].replace(".", "-").replace("/", "-")
            st, _h, b = cli.upload(data, rid, "sampleRoot-" + rid[:20],
                                    max_block_bytes=1 << 20, max_depth=64)
            ok_up = st == 200
            root = json.loads(b).get("root") if ok_up else None
            st2, _h, ex = cli.export(root) if root else (0, {}, b"")
            ok_ex = st2 == 200 and ex == data
            print(f"{'PASS' if ok_up and ok_ex else 'FAIL'} valid {vs['file']} "
                  f"upload={st} export={st2} faithful={ok_ex}")
            if not (ok_up and ok_ex):
                fails += 1
                print("   upload body:", b[:300])
    finally:
        srv.stop()
    print(f"\nSAMPLE CHECK: {len(manifest['malformed'])} malformed + valid streams, "
          f"fails={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
