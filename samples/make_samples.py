#!/usr/bin/env python3
"""Generate the shared-subtree and malformed CBOR sample fixtures.

Run:  python3 samples/make_samples.py
Outputs (next to this script):
  shared_subtree.stream     d9d9f7 + [C, M1, M2, R] diamond, C shared
  chain.stream              d9d9f7 + [leaf, mid, root] simple chain
  empty.stream              d9d9f7 only (zero blocks)
  malformed/*.bin           one violating stream each
  manifest.json             expected rejection code / absolute byte offset

Offsets are 0-based positions inside the whole uploaded file (the d9d9f7
magic occupies bytes 0..2).  The server also returns cbor_offset = offset-3.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "blockstore"))

import cborio as cb  # noqa: E402

MAGIC = cb.MAGIC


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def w(name: str, data: bytes, subdir: str = "") -> str:
    d = os.path.join(HERE, subdir) if subdir else HERE
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, name)
    with open(p, "wb") as f:
        f.write(data)
    return os.path.relpath(p, HERE)


def build_shared():
    c = cb.encode_block({"kind": "chunk", "name": "shared-C",
                          "data": b"the-shared-subtree-block" * 4})
    ch = bytes.fromhex(sha(c))
    m1 = cb.encode_block({"kind": "mid", "name": "M1", "child": cb.child_ref(ch),
                          "branch": "left"})
    m2 = cb.encode_block({"kind": "mid", "name": "M2", "child": cb.child_ref(ch),
                          "branch": "right"})
    r = cb.encode_block({"kind": "root", "name": "root-R",
                          "m1": cb.child_ref(bytes.fromhex(sha(m1))),
                          "m2": cb.child_ref(bytes.fromhex(sha(m2))),
                          "c": cb.child_ref(ch)})
    stream = cb.build_stream([c, m1, m2, r])
    w("shared_subtree.stream", stream)
    # Independent simple chain L -> M -> R.
    cl = cb.encode_block({"kind": "leaf", "name": "chain-L", "v": 1})
    cm = cb.encode_block({"kind": "mid", "name": "chain-M",
                           "child": cb.child_ref(bytes.fromhex(sha(cl)))})
    cr = cb.encode_block({"kind": "root", "name": "chain-R",
                           "child": cb.child_ref(bytes.fromhex(sha(cm)))})
    w("chain.stream", cb.build_stream([cl, cm, cr]))
    w("empty.stream", MAGIC)
    return stream


def malformed_samples():
    samples = []

    def add(fname, payload, code, offset, desc, params=None):
        rel = w(fname, payload, "malformed")
        samples.append({"file": rel, "bytes": len(payload), "expected_code": code,
                        "expected_offset": offset, "description": desc,
                        "upload_params": params or {
                            "request_id": f"sample-{fname}", "root": "sample-root",
                            "max_block_bytes": "1048576", "max_depth": "32"}})

    add("bad_magic.bin", b"\xde\xad\xbe\xef", "BAD_MAGIC", 0,
        "stream does not start with d9d9f7")
    add("empty_body.bin", b"", "BAD_MAGIC", 0,
        "completely empty request body")
    add("magic_only.bin", MAGIC, "NO_BLOCKS", 3,
        "valid magic but no CBOR blocks follow")
    add("indefinite_array.bin", MAGIC + b"\x9f\x01\xff", "INDEFINITE_LENGTH", 3,
        "indefinite-length array (0x9f ... 0xff)")
    add("indefinite_map.bin", MAGIC + b"\xbf\x61\x61\x01\xff",
        "INDEFINITE_LENGTH", 3, "indefinite-length map")
    add("float_half.bin", MAGIC + bytes.fromhex("f93e00"),
        "FLOAT_FORBIDDEN", 3, "half-precision float 1.5")
    add("float_single.bin", MAGIC + bytes.fromhex("fa3f800000"),
        "FLOAT_FORBIDDEN", 3, "single-precision float 1.0")
    add("float_double.bin", MAGIC + bytes.fromhex("fb3ff0000000000000"),
        "FLOAT_FORBIDDEN", 3, "double-precision float 1.0")
    add("other_tag.bin", MAGIC + b"\xc6\x01", "FORBIDDEN_TAG", 3,
        "CBOR tag 6 is not allowed (only tag 42)")
    add("tag42_wrong_length.bin", MAGIC + b"\xd8\x2a\x41\x00",
        "TAG42_BAD_CONTENT", 5, "tag 42 wraps a 1-byte string, not 32 bytes")
    add("bad_utf8.bin", MAGIC + bytes.fromhex("62 61 ff"), "BAD_UTF8", 5,
        "text string contains invalid UTF-8 byte 0xff")
    add("duplicate_key.bin",
        MAGIC + bytes.fromhex("a2 61 61 01 61 61 02"),
        "DUPLICATE_KEY", 7, "map has the same key 'a' twice")
    add("key_out_of_order.bin",
        MAGIC + bytes.fromhex("a2 61 62 02 61 61 01"),
        "KEY_ORDER", 7, "map keys 'b' then 'a' violate deterministic order")
    add("non_minimal_uint.bin", MAGIC + bytes.fromhex("18 01"),
        "NON_CANONICAL", 3, "uint 1 encoded as 18 01 instead of inline 01")
    add("truncated_uint32.bin", MAGIC + bytes.fromhex("1a 00 01"),
        "TRUNCATED", 6, "uint32 head declares 4 argument bytes, only 2 present")
    add("undefined_simple.bin", MAGIC + b"\xf7", "FORBIDDEN_SIMPLE", 3,
        "CBOR undefined simple value")
    add("reserved_ai.bin", MAGIC + bytes.fromhex("f8 18"),
        "FORBIDDEN_SIMPLE", 3, "unassigned simple value 24")

    # Dangling child: a well-formed tag 42 referencing an unknown digest.
    # Offset 8 = start of the d8 2a tag head (body offsets 0..2 are magic;
    # the block's map/key prefix occupies body offsets 3..7).
    dang = cb.encode_block({"ref": cb.child_ref(b"\x22" * 32)})
    add("dangling_child.bin", cb.build_stream([dang]), "DANGLING_CHILD", 8,
        "tag 42 references a SHA-256 absent from the volume and earlier stream",
        {"request_id": "sample-dangling", "root": "sample-dangling-root",
         "max_block_bytes": "1048576", "max_depth": "32"})

    # Deep nesting: six arrays; upload with max_depth=3 -> the 4th array
    # head sits at body offset 6 (magic 0..2 + three 0x81 heads at 3..5).
    deep = cb.encode_block([[[[[[1]]]]]])
    add("deep_nesting.bin", cb.build_stream([deep]), "NESTING_TOO_DEEP", 6,
        "six nested arrays exceed max_depth=3 (rejected at depth 4)",
        {"request_id": "sample-deep", "root": "sample-deep-root",
         "max_block_bytes": "1048576", "max_depth": "3"})

    # Oversized block: ~1KB block; upload with max_block_bytes=64.
    big = cb.encode_block({"pad": b"x" * 1000})
    add("oversized_block.bin", cb.build_stream([big]), "BLOCK_TOO_LARGE", 67,
        "single block (~1006 bytes) exceeds max_block_bytes=64",
        {"request_id": "sample-oversize", "root": "sample-oversize-root",
         "max_block_bytes": "64", "max_depth": "32"})

    manifest = {
        "magic": MAGIC.hex(),
        "format": "d9d9f7 prefix + concatenated deterministic RFC 8949 CBOR "
                  "blocks; no floats, no indefinite lengths; only tag 42 with "
                  "a 32-byte SHA-256 child digest",
        "upload": "POST /upload with query params request_id, root, "
                  "max_block_bytes, max_depth and raw body = file bytes",
        "valid_samples": [
            {"file": "shared_subtree.stream",
             "description": "diamond shared subtree: C shared by M1/M2 and root R"},
            {"file": "chain.stream", "description": "simple C->M->R chain"},
            {"file": "empty.stream", "description": "magic only (rejected as NO_BLOCKS on upload, "
                                                    "returned by empty-store export)"},
        ],
        "malformed": samples,
    }
    with open(os.path.join(HERE, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    return manifest


if __name__ == "__main__":
    build_shared()
    m = malformed_samples()
    print(f"wrote samples under {HERE}: {len(m['malformed'])} malformed cases + 3 streams")
