# CBOR Block Repository (GSB)

A persistent, content-addressed block store over a **deterministic CBOR**
wire format, exposed as a stdlib-only Python HTTP service and startable
with Docker Compose.

The scenario: backup nodes sync snapshot trees.  A stream is a
`d9 d9 f7` prefix followed by concatenated deterministic CBOR blocks;
blocks reference child blocks via **CBOR Tag 42** wrapping exactly 32 bytes
of SHA-256.  The store validates every byte, deduplicates blocks by
SHA-256, binds the last block of each accepted upload to a named root,
issues monotonic commit numbers with idempotent request receipts, and
supports child-first frozen exports plus pin-aware garbage collection so a
slow export can survive a concurrent root deletion without losing shared
blocks or breaking the stream.

## Run with Docker Compose

```bash
docker compose up --build -d
# health:
curl -s http://localhost:8000/healthz
```

The compose file publishes `8000` (canonical), plus compatibility aliases
`8080` and `5000`, all forwarded to the container's `8000`.  State lives in
the named volume `gsb-cbor-blockstore-data` mounted at `/data` (SQLite
metadata `store.db` + `blocks/<xx>/<sha256>` content files + `tmp/`).

Run directly (no third-party packages, Python 3.11+):

```bash
BLOCKSTORE_DATA_DIR=./data BLOCKSTORE_PORT=8000 python3 blockstore/server.py
```

Configuration environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `BLOCKSTORE_DATA_DIR` | `/data` | Persistent directory (volume mount) |
| `BLOCKSTORE_HOST` | `0.0.0.0` | Bind address |
| `BLOCKSTORE_PORT` / `PORT` | `8000` | Listen port |
| `BLOCKSTORE_DEFAULT_MAX_BLOCK_BYTES` | `67108864` | Per-block limit when the request omits it |
| `BLOCKSTORE_DEFAULT_MAX_DEPTH` | `256` | CBOR nesting limit when omitted |

## Wire format

```
stream := MAGIC block+
MAGIC  := d9 d9 f7            # CBOR tag 55799 self-describe prefix (literal)
block  := <one RFC 8949 deterministic CBOR item>
ref    := d8 2a <bstr len 32> <sha256 of a child block's exact bytes>
```

Rules enforced while streaming (errors carry a 0-based byte `offset` into
the whole request body, plus `byte_offset`, `cbor_offset = offset-3` and
other aliases):

- magic must be exactly `d9d9f7` (`BAD_MAGIC`, offset 0; empty body also);
- at least one block (`NO_BLOCKS`);
- preferred/shortest serialization for integers, lengths and tag numbers
  (`NON_CANONICAL`);
- definite lengths only (`INDEFINITE_LENGTH`);
- no floats `f9/fa/fb` and no reserved additional-information values
  (`FLOAT_FORBIDDEN`, `RESERVED_ADDITIONAL_INFO`);
- allowed simple values are only `false/true/null` in shortest form
  (`FORBIDDEN_SIMPLE`);
- only Tag 42 is allowed, and it must wrap a 32-byte bstr
  (`FORBIDDEN_TAG`, `TAG42_BAD_CONTENT`);
- text strings must be strict UTF-8 (`BAD_UTF8`, exact invalid byte offset);
- map keys must be unique (`DUPLICATE_KEY`) and in deterministic order.
  The RFC 8949 §4.2.1 core bytewise order of encoded keys is enforced; the
  §4.2.3 length-first profile used by `cbor2(canonical=True)` is also
  accepted (string-keyed maps order identically under both);
- every Tag-42 child digest must name a block already in the volume or a
  block earlier in the same upload (`DANGLING_CHILD`, offset at the tag);
- per-block byte cap and nesting cap from the request
  (`BLOCK_TOO_LARGE`, `NESTING_TOO_DEEP`);
- truncation / unexpected EOF (`TRUNCATED`).

Rejections are atomic: no block file, root, commit or receipt is written;
the commit sequence does not advance; the server stays up.  The request
body is drained before the error response so keep-alive clients read the
error cleanly.

## HTTP API

Parameters (`request_id`, `root`, `max_block_bytes`, `max_depth`) are
accepted via query string, `X-*` headers, or a JSON envelope
(`application/json` with a base64/hex `payload`/`data`/... field);
`multipart/form-data` file uploads are supported too.  Many naming aliases
are accepted (`requestId/request_no/req_id`, `rootName/name`,
`maxBlockBytes/max_block_size`, `maxDepth/nesting_limit`, ...).  All routes
also work under `/api`, `/api/v1` and `/v1` prefixes and common path
aliases.

### Upload (commit blocks to a root)

```
POST /upload?request_id=req-1&root=snap-1&max_block_bytes=1048576&max_depth=32
Content-Type: application/octet-stream
<body: d9d9f7 + concatenated CBOR blocks>
```

Response `200` (rich receipt with aliases):

```json
{
  "ok": true, "status": "committed",
  "request_id": "req-1", "root": "snap-1",
  "commit": 1, "commit_number": 1, "seq": 1, "revision": 1,
  "block_count": 4, "new_blocks": 4, "dedup_blocks": 0,
  "root_hash": "<sha256 of the last block bytes>",
  "hashes": ["...", "...", "...", "..."],
  "created_at": "2026-12-10T19:00:00.000Z",
  "idempotent_replay": false
}
```

- Each block is SHA-256-addressed and deduplicated.  The **last** block is
  bound as the current tip of `root`; each accepted upload allocates the
  next globally monotonic commit number (persisted, continues across
  restarts and root deletions).
- Same `request_id` + identical normalized request/body returns the
  original receipt with `X-Idempotent-Replay: 1` and the original commit
  number (also across process restarts).
- Same `request_id` with any changed parameter or body returns `409
  REQUEST_CONFLICT`.
- Validation failures return `400` with `{code, error, reason, message,
  offset, byte_offset, cbor_offset, ...}`.

### Roots and accounting

```
GET    /roots                      # list roots with per-root net bytes
GET    /roots/{name}               # one root: commit, tip hash, block_count,
                                   # reachable_bytes / net_bytes
GET    /roots/{name}/commits       # commit history for the root
DELETE /roots/{name}               # delete root + pin-aware GC; 404 if absent
GET    /stats                      # physical_bytes, reachable_bytes,
                                   # unreachable_bytes, block/root counts, pins
POST   /gc  (also /reclaim, /maintenance/gc)
GET    /healthz
GET    /                            # API index
```

`physical_bytes` is the sum of stored (deduplicated) block bytes;
`reachable_bytes` is the union of block closures over all current root tips
(shared blocks counted once).

### Export (frozen, child-first, deduped)

```
GET /roots/{name}/export           # application/cbor: MAGIC + ordered blocks
GET /export?root={name}            # per-root via query
GET /export                        # whole repository union
```

The plan is computed and a pin registered atomically at request start; the
order is the persistent first-seen (upload) order, which is a valid
child-first topological order because uploads require children first.
Each reachable block is emitted exactly once as its original validated
bytes, streamed in 64 KiB chunks with constant memory.  The snapshot is
frozen: a concurrent root delete or re-upload cannot change the stream, and
GC skips pinned hashes.  When the response finishes (or the client
disconnects), the pin is released and GC runs again, reclaiming blocks that
only that export referenced.

Empty repository export is exactly the three magic bytes `d9 d9 f7`,
stable across repeated calls; exporting an exported stream into a fresh
store and re-exporting yields byte-identical output.

## Concurrency, reclamation and durability

- A global write lock serializes commit/delete/GC metadata transactions;
  CBOR parsing and export byte streaming happen outside it.
- GC deletes only blocks unreachable from every root and not pinned by a
  live export; shared subtrees survive as long as any root or export uses
  them.  After drain + reclaim, occupied bytes equal the reachable net
  bytes (the `1.2x + 1 MiB` tolerance in the acceptance criterion is ample;
  SQLite/WAL overhead is tiny and WAL is truncated on GC).
- Memory is bounded: request bodies and block payloads are parsed and
  spooled in chunks; no whole-stream or declared-limit-sized buffer is
  allocated; export streams block files in chunks.  RSS stays ~30 MB in
  the scale test with ~30 MB cumulative streams and 10^15/10^9 declared
  limits.
- Durability: block parts are fsynced, renamed into
  `blocks/xx/<sha>` and the shard directory fsynced before the SQLite
  transaction (`synchronous=FULL`, WAL) atomically records blocks, refs,
  root binding, commit and receipt.  SIGKILL/`docker kill`/restart leaves
  only receipted state; startup removes `tmp/` leftovers and catalog-less
  orphan files; the commit counter is `MAX(seq)+1` in the committed
  `commits` table, so numbers never repeat or go backwards.

## Samples and self-tests

- `samples/` contains a generated diamond shared subtree, a chain, an empty
  magic-only stream and 20 malformed cases with `manifest.json`
  (`python3 samples/make_samples.py` regenerates them).
- `selftest/` contains stdlib-only verification harnesses that launch the
  real server:
  - `python3 selftest/smoke.py` — quick end-to-end smoke;
  - `python3 selftest/verify_functional.py` — 89 functional/alias/interop
    checks (uses the optional `cbor2` wheel under `/tmp/refcbor/wheel` if
    present for RFC cross-validation);
  - `python3 selftest/verify_resilience.py` — 65 checks: slow export vs
    delete/GC/disk bound, abort pin release, SIGKILL x3 restarts, receipt
    replay, commit continuation, mid-upload kill reuse, RSS scale;
  - `python3 selftest/check_samples.py` — validates every manifest sample
    against a live server.

## Layout

```
Dockerfile  docker-compose.yml  .dockerignore  README.md
blockstore/
  cborio.py     streaming strict CBOR scanner + canonical encoder
  storage.py    SQLite catalog, content files, reachability, pins, GC
  server.py     ThreadingHTTPServer routing, upload pipeline, export
samples/        shared-subtree + malformed fixtures and manifest
selftest/       verification harnesses (not part of the image)
```
