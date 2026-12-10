"""Persistent content-addressed block store.

Layout under ``data_dir``:

    blocks/ab/<64-hex-sha256>   raw exact CBOR block bytes, one file per hash
    tmp/                        per-upload staging parts
    store.db                    SQLite metadata (WAL, synchronous=FULL)

Durability model: a block file is written and fsynced in tmp, renamed into
its content-addressed path and the parent directory fsynced; only then is
the metadata transaction (blocks / refs / root binding / commit / receipt)
committed with synchronous=FULL.  A hard kill can therefore leave orphan
files or temp parts, which startup reconciliation removes; it can never
leave a receipt without its commit sequence or vice versa.  Commit numbers
are a monotonically increasing counter persisted in the commits table.

Export snapshots pin the exact set of block hashes they stream.  Garbage
collection deletes only blocks unreachable from every current root AND not
pinned by a live export, so a slow export can survive a concurrent root
deletion and shared blocks are never removed while referenced.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from cborio import HASH_LEN

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=8000;

CREATE TABLE IF NOT EXISTS meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blocks (
    sha TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    first_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS block_refs (
    block_sha TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    child_sha TEXT NOT NULL,
    PRIMARY KEY (block_sha, ordinal)
);
CREATE INDEX IF NOT EXISTS idx_refs_child ON block_refs(child_sha);
CREATE TABLE IF NOT EXISTS roots (
    name TEXT PRIMARY KEY,
    tip_sha TEXT NOT NULL,
    current_seq INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS commits (
    seq INTEGER PRIMARY KEY,
    request_id TEXT NOT NULL,
    root TEXT NOT NULL,
    tip_sha TEXT NOT NULL,
    block_count INTEGER NOT NULL,
    new_blocks INTEGER NOT NULL,
    dedup_blocks INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
    request_id TEXT PRIMARY KEY,
    descriptor TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    seq INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass
class ParsedBlock:
    sha: str                 # hex
    digest: bytes            # 32 raw bytes
    size: int
    part_path: str
    refs: list[tuple]  # (child digest, tag offset, bstr offset)


class RootNotFound(Exception):
    pass


class RequestConflict(Exception):
    def __init__(self, request_id: str, reason: str, existing_seq: Optional[int] = None):
        super().__init__(reason)
        self.request_id = request_id
        self.reason = reason
        self.existing_seq = existing_seq


class Storage:
    def __init__(self, data_dir: str):
        self.data_dir = os.path.abspath(data_dir)
        self.blocks_dir = os.path.join(self.data_dir, "blocks")
        self.tmp_dir = os.path.join(self.data_dir, "tmp")
        os.makedirs(self.blocks_dir, exist_ok=True)
        os.makedirs(self.tmp_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "store.db")
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False,
                                    isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=FULL;")
        # Migration for databases created before first_order existed.
        try:
            self.conn.execute(
                "ALTER TABLE blocks ADD COLUMN first_order INTEGER NOT NULL DEFAULT 0")
        except sqlite3.Error:
            pass
        self.conn.execute("UPDATE blocks SET first_order = rowid "
                          "WHERE first_order = 0")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_blocks_order "
                          "ON blocks(first_order)")
        self._pins: dict[str, set[str]] = {}
        self._last_gc: dict = {"at": None, "removed_blocks": 0,
                               "reclaimed_bytes": 0}
        self._reconcile_startup()

    # -- paths -----------------------------------------------------------

    def block_path(self, sha_hex: str) -> str:
        return os.path.join(self.blocks_dir, sha_hex[:2], sha_hex)

    def new_part_path(self) -> str:
        return os.path.join(self.tmp_dir, f"part-{uuid.uuid4().hex}.bin")

    def fsync_dir(self, path: str) -> None:
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    # -- startup reconciliation -----------------------------------------

    def _reconcile_startup(self) -> None:
        # Remove staging leftovers from killed uploads.
        for name in os.listdir(self.tmp_dir):
            p = os.path.join(self.tmp_dir, name)
            try:
                if os.path.isfile(p):
                    os.unlink(p)
            except OSError:
                pass
        # Remove block files that have no committed catalog row (orphans from
        # a crash between rename and the metadata transaction).
        known = {r[0] for r in self.conn.execute("SELECT sha FROM blocks")}
        for shard in os.listdir(self.blocks_dir):
            sd = os.path.join(self.blocks_dir, shard)
            if not os.path.isdir(sd):
                continue
            for name in os.listdir(sd):
                p = os.path.join(sd, name)
                if name not in known:
                    try:
                        os.unlink(p)
                    except OSError:
                        pass
            try:
                os.rmdir(sd)
            except OSError:
                pass
        # Any pin registry is in-memory and gone with the old process.
        self._pins.clear()

    def close(self) -> None:
        with self.lock:
            try:
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error:
                pass
            self.conn.close()

    # -- receipts / idempotency ------------------------------------------

    def get_receipt(self, request_id: str) -> Optional[sqlite3.Row]:
        with self.lock:
            return self.conn.execute(
                "SELECT * FROM receipts WHERE request_id=?", (request_id,)).fetchone()

    # -- graph / reachability --------------------------------------------

    def _children_locked(self, sha: str) -> list[str]:
        rows = self.conn.execute(
            "SELECT child_sha FROM block_refs WHERE block_sha=? ORDER BY ordinal",
            (sha,)).fetchall()
        return [r[0] for r in rows]

    def reachable_set(self, tips: list[str]) -> set[str]:
        """All block hashes reachable from the given tips (refs are edges
        parent -> child)."""
        with self.lock:
            seen: set[str] = set()
            stack = list(tips)
            while stack:
                sha = stack.pop()
                if sha in seen:
                    continue
                seen.add(sha)
                stack.extend(self._children_locked(sha))
            return seen

    def export_order(self, tip: str) -> list[str]:
        """Deterministic child-first deduped emission order (locked)."""
        with self.lock:
            return self._export_order_locked(tip)

    def _export_order_locked(self, tip: str) -> list[str]:
        """Iterative DFS postorder following refs in stored ordinal order.
        Cycle-safe (defensive; valid uploads form a DAG)."""
        order: list[str] = []
        emitted: set[str] = set()
        entered: set[str] = set()
        stack: list[tuple[str, int]] = [(tip, 0)]
        while stack:
            sha, phase = stack.pop()
            if phase == 1:
                if sha not in emitted:
                    emitted.add(sha)
                    order.append(sha)
                continue
            if sha in entered:
                continue
            entered.add(sha)
            children = self._children_locked(sha)
            stack.append((sha, 1))
            for ch in reversed(children):
                stack.append((ch, 0))
        return order

    def block_exists(self, sha_hex: str) -> bool:
        with self.lock:
            row = self.conn.execute("SELECT 1 FROM blocks WHERE sha=?",
                                    (sha_hex,)).fetchone()
            return row is not None

    def _items_with_sizes_locked(self, shas: list[str]) -> list[tuple[str, int]]:
        if not shas:
            return []
        sizes: dict[str, int] = {}
        for i in range(0, len(shas), 500):
            chunk = shas[i:i + 500]
            qmarks = ",".join("?" * len(chunk))
            rows = self.conn.execute(
                f"SELECT sha, size FROM blocks WHERE sha IN ({qmarks})",
                chunk).fetchall()
            for r in rows:
                sizes[r["sha"]] = int(r["size"])
        return [(s, sizes.get(s, 0)) for s in shas]

    def _ordered_locked(self, shas: set[str]) -> list[str]:
        """Child-first order by first-seen sequence.  The upload validation
        guarantees every child was already in the volume or appeared earlier
        in the same stream, so first-seen order is a topological child-first
        order and reproduces the canonical upload sequence (deduped)."""
        if not shas:
            return []
        orders: dict[str, int] = {}
        lst = list(shas)
        for i in range(0, len(lst), 500):
            chunk = lst[i:i + 500]
            qmarks = ",".join("?" * len(chunk))
            rows = self.conn.execute(
                f"SELECT sha, first_order FROM blocks WHERE sha IN ({qmarks})",
                chunk).fetchall()
            for r in rows:
                orders[r["sha"]] = int(r["first_order"])
        return sorted(lst, key=lambda s: (orders.get(s, 0), s))

    def snapshot_root_export(self, name: str) -> Optional[dict]:
        """Atomically compute a root's child-first order and pin every block
        so concurrent GC/delete cannot remove the stream's files."""
        with self.lock:
            r = self.conn.execute("SELECT * FROM roots WHERE name=?",
                                  (name,)).fetchone()
            if r is None:
                return None
            reachable = self.reachable_set([r["tip_sha"]])
            order = self._ordered_locked(reachable)
            pid = uuid.uuid4().hex
            self._pins[pid] = set(order)
            root = self._root_dict(r["name"], r["tip_sha"], r["current_seq"],
                                   r["created_at"], r["updated_at"],
                                   len(order), self._sum_sizes_locked(reachable))
            return {"pin_id": pid, "items": self._items_with_sizes_locked(order),
                    "order": order, "root": name, "root_info": root}

    def snapshot_all_export(self) -> dict:
        """Whole-repository frozen export: union of all root closures, ordered
        by first-seen (child-first), deduped."""
        with self.lock:
            rows = self.conn.execute(
                "SELECT name, tip_sha FROM roots ORDER BY name").fetchall()
            tips = [r["tip_sha"] for r in rows]
            reachable = self.reachable_set(tips)
            order = self._ordered_locked(reachable)
            pid = uuid.uuid4().hex
            self._pins[pid] = set(order)
            return {"pin_id": pid, "items": self._items_with_sizes_locked(order),
                    "order": order, "root": None,
                    "roots": [r["name"] for r in rows]}

    def finish_export(self, pin_id: str) -> dict:
        """Release an export pin and run reclaim so blocks only used by the
        finished stream can be collected."""
        with self.lock:
            self._pins.pop(pin_id, None)
            return self._gc_locked()

    def all_root_tips_ordered(self) -> list[tuple[str, str]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT name, tip_sha FROM roots ORDER BY name").fetchall()
            return [(r["name"], r["tip_sha"]) for r in rows]

    # -- pins (live export snapshots) ------------------------------------

    def add_pin(self, shas: list[str]) -> str:
        pid = uuid.uuid4().hex
        with self.lock:
            self._pins[pid] = set(shas)
        return pid

    def remove_pin(self, pid: str) -> None:
        with self.lock:
            self._pins.pop(pid, None)

    def pinned_set(self) -> set[str]:
        with self.lock:
            out: set[str] = set()
            for s in self._pins.values():
                out |= s
            return out

    # -- commit upload ----------------------------------------------------

    def commit_upload(self, *, request_id: str, root: str,
                      descriptor: dict, blocks: list[ParsedBlock],
                      receipt_builder) -> dict:
        """Atomically adopt block files and persist commit + receipt.

        ``receipt_builder(seq, new_count, dedup_count, hashes) -> dict``
        builds the receipt object; it is serialized and stored in the same
        transaction as the commit.  Returns the receipt dict plus meta.
        """
        with self.lock:
            existing = self.conn.execute(
                "SELECT receipt_json FROM receipts WHERE request_id=?",
                (request_id,)).fetchone()
            if existing is not None:
                return {"replay": True,
                        "receipt": json.loads(existing["receipt_json"])}

            # Adopt new block files first (content-addressed rename).
            new_count = 0
            dedup_count = 0
            hashes: list[str] = []
            order_for: dict[str, int] = {}
            dirs_to_fsync: set[str] = set()
            order_row = self.conn.execute(
                "SELECT COALESCE(MAX(first_order), 0) + 1 AS nxt FROM blocks"
            ).fetchone()
            next_order = int(order_row["nxt"])
            for pb in blocks:
                hashes.append(pb.sha)
                row = self.conn.execute(
                    "SELECT sha, size FROM blocks WHERE sha=?", (pb.sha,)).fetchone()
                final = self.block_path(pb.sha)
                if row is not None:
                    dedup_count += 1
                    try:
                        if os.path.exists(pb.part_path):
                            os.unlink(pb.part_path)
                    except OSError:
                        pass
                    continue
                shard_dir = os.path.dirname(final)
                os.makedirs(shard_dir, exist_ok=True)
                adopted = False
                if os.path.exists(final):
                    # Orphan file from a crashed earlier attempt with the same
                    # content address: verify size then adopt it.
                    try:
                        if os.path.getsize(final) == pb.size:
                            os.unlink(pb.part_path)
                            adopted = True
                    except OSError:
                        pass
                if not adopted:
                    os.replace(pb.part_path, final)
                    dirs_to_fsync.add(shard_dir)
                order_for[pb.sha] = next_order
                next_order += 1
                new_count += 1
            for d in dirs_to_fsync:
                self.fsync_dir(d)

            seq_row = self.conn.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM commits").fetchone()
            seq = int(seq_row["next"])
            ts = now_iso()
            tip = blocks[-1].sha

            receipt = receipt_builder(seq, new_count, dedup_count, hashes)
            receipt["request_id"] = request_id
            receipt["request_no"] = request_id
            receipt["request_number"] = request_id
            receipt["req_id"] = request_id
            receipt["root"] = root
            receipt["root_name"] = root
            receipt["commit"] = seq
            receipt["commit_number"] = seq
            receipt["seq"] = seq
            receipt["commit_seq"] = seq
            receipt["revision"] = seq
            receipt["commit_id"] = seq
            receipt["block_count"] = len(blocks)
            receipt["blocks"] = len(blocks)
            receipt["uploaded_blocks"] = len(blocks)
            receipt["new_blocks"] = new_count
            receipt["added_blocks"] = new_count
            receipt["dedup_blocks"] = dedup_count
            receipt["deduplicated"] = dedup_count
            receipt["root_hash"] = tip
            receipt["root_sha256"] = tip
            receipt["tip_sha256"] = tip
            receipt["root_digest"] = tip
            receipt["hashes"] = hashes
            receipt["block_hashes"] = hashes
            receipt["created_at"] = ts
            receipt["idempotent_replay"] = False
            receipt_json = json.dumps(receipt, ensure_ascii=False,
                                      separators=(",", ":"))
            descriptor_json = json.dumps(descriptor, ensure_ascii=False,
                                         sort_keys=True, separators=(",", ":"))

            try:
                self.conn.execute("BEGIN")
                for pb in blocks:
                    self.conn.execute(
                        "INSERT OR IGNORE INTO blocks(sha, size, first_order, created_at) "
                        "VALUES (?, ?, ?, ?)",
                        (pb.sha, pb.size, order_for.get(pb.sha, 0), ts))
                    for ordinal, ref in enumerate(pb.refs):
                        child_digest = ref[0]
                        # Refs are a deterministic function of the block bytes;
                        # deduped blocks already have their ref rows.
                        self.conn.execute(
                            "INSERT OR IGNORE INTO block_refs(block_sha, ordinal, child_sha) "
                            "VALUES (?, ?, ?)",
                            (pb.sha, ordinal, child_digest.hex()))
                self.conn.execute(
                    "INSERT INTO roots(name, tip_sha, current_seq, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(name) DO UPDATE SET tip_sha=excluded.tip_sha, "
                    "current_seq=excluded.current_seq, updated_at=excluded.updated_at",
                    (root, tip, seq, ts, ts))
                self.conn.execute(
                    "INSERT INTO commits(seq, request_id, root, tip_sha, block_count, "
                    "new_blocks, dedup_blocks, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (seq, request_id, root, tip, len(blocks), new_count,
                     dedup_count, ts))
                self.conn.execute(
                    "INSERT INTO receipts(request_id, descriptor, receipt_json, seq, "
                    "created_at) VALUES (?, ?, ?, ?, ?)",
                    (request_id, descriptor_json, receipt_json, seq, ts))
                self.conn.execute("COMMIT")
            except Exception:
                try:
                    self.conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

            return {"replay": False, "receipt": receipt, "receipt_json": receipt_json,
                    "seq": seq}

    # -- roots -------------------------------------------------------------

    def list_roots(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT r.name, r.tip_sha, r.current_seq, r.created_at, r.updated_at, "
                "c.block_count AS last_block_count "
                "FROM roots r LEFT JOIN commits c ON c.seq = r.current_seq "
                "ORDER BY r.name").fetchall()
            out = []
            for r in rows:
                reachable = self.reachable_set([r["tip_sha"]])
                size = self._sum_sizes_locked(reachable)
                out.append(self._root_dict(r["name"], r["tip_sha"],
                                           r["current_seq"], r["created_at"],
                                           r["updated_at"], len(reachable), size))
            return out

    def get_root(self, name: str) -> Optional[dict]:
        with self.lock:
            r = self.conn.execute("SELECT * FROM roots WHERE name=?",
                                  (name,)).fetchone()
            if r is None:
                return None
            reachable = self.reachable_set([r["tip_sha"]])
            size = self._sum_sizes_locked(reachable)
            return self._root_dict(r["name"], r["tip_sha"], r["current_seq"],
                                   r["created_at"], r["updated_at"],
                                   len(reachable), size)

    def root_commits(self, name: str) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT seq, request_id, tip_sha, block_count, new_blocks, "
                "dedup_blocks, created_at FROM commits WHERE root=? ORDER BY seq",
                (name,)).fetchall()
            return [dict(r) for r in rows]

    def delete_root(self, name: str) -> dict:
        with self.lock:
            r = self.conn.execute("SELECT name FROM roots WHERE name=?",
                                  (name,)).fetchone()
            if r is None:
                raise RootNotFound(name)
            self.conn.execute("DELETE FROM roots WHERE name=?", (name,))
            gc = self._gc_locked()
            return {"deleted": name, **gc}

    # -- stats / GC --------------------------------------------------------

    def _sum_sizes_locked(self, shas: set[str]) -> int:
        if not shas:
            return 0
        total = 0
        # Chunk to keep the SQL variable list small.
        lst = list(shas)
        for i in range(0, len(lst), 500):
            chunk = lst[i:i + 500]
            qmarks = ",".join("?" * len(chunk))
            row = self.conn.execute(
                f"SELECT COALESCE(SUM(size),0) AS s FROM blocks WHERE sha IN ({qmarks})",
                chunk).fetchone()
            total += int(row["s"])
        return total

    def list_blocks(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT b.sha, b.size, b.first_order, b.created_at, "
                "(SELECT COUNT(*) FROM block_refs r WHERE r.block_sha = b.sha) AS ref_count "
                "FROM blocks b ORDER BY b.first_order ASC, b.rowid ASC").fetchall()
            return [dict(r) for r in rows]

    def stats(self) -> dict:
        with self.lock:
            block_row = self.conn.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(size),0) AS b FROM blocks"
            ).fetchone()
            root_rows = self.conn.execute("SELECT tip_sha FROM roots").fetchall()
            tips = [r["tip_sha"] for r in root_rows]
            reachable = self.reachable_set(tips)
            reachable_bytes = self._sum_sizes_locked(reachable)
            physical = int(block_row["b"])
            pins = self.pinned_set()
            return {
                "ok": True,
                "root_count": len(tips),
                "roots": len(tips),
                "block_count": int(block_row["n"]),
                "blocks": int(block_row["n"]),
                "physical_bytes": physical,
                "disk_bytes": physical,
                "stored_bytes": physical,
                "reachable_bytes": reachable_bytes,
                "net_bytes": reachable_bytes,
                "reachable_net_bytes": reachable_bytes,
                "unreachable_bytes": max(0, physical - reachable_bytes),
                "pinned_blocks": len(pins & {r[0] for r in
                                             self.conn.execute("SELECT sha FROM blocks")}),
                "pin_count": len(self._pins),
                "last_gc": dict(self._last_gc),
                "data_dir": self.data_dir,
            }

    def gc(self) -> dict:
        with self.lock:
            return self._gc_locked()

    def _gc_locked(self) -> dict:
        started = time.time()
        root_rows = self.conn.execute("SELECT tip_sha FROM roots").fetchall()
        reachable = self.reachable_set([r["tip_sha"] for r in root_rows])
        pinned = self.pinned_set()
        protected = reachable | pinned
        all_rows = self.conn.execute("SELECT sha, size FROM blocks").fetchall()
        dead = [(r["sha"], r["size"]) for r in all_rows if r["sha"] not in protected]
        removed_blocks = 0
        reclaimed_bytes = 0
        for sha, size in dead:
            p = self.block_path(sha)
            try:
                if os.path.isfile(p):
                    os.unlink(p)
            except OSError:
                pass
            self.conn.execute("DELETE FROM block_refs WHERE block_sha=?", (sha,))
            self.conn.execute("DELETE FROM blocks WHERE sha=?", (sha,))
            removed_blocks += 1
            reclaimed_bytes += size
        # Remove emptied shard directories.
        if os.path.isdir(self.blocks_dir):
            for shard in os.listdir(self.blocks_dir):
                sd = os.path.join(self.blocks_dir, shard)
                if os.path.isdir(sd):
                    try:
                        os.rmdir(sd)
                    except OSError:
                        pass
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        physical_row = self.conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(SUM(size),0) AS b FROM blocks").fetchone()
        reachable_now = self.reachable_set([r["tip_sha"]
                                            for r in self.conn.execute(
                                                "SELECT tip_sha FROM roots").fetchall()])
        reachable_bytes = self._sum_sizes_locked(reachable_now)
        result = {
            "ok": True,
            "removed_blocks": removed_blocks,
            "reclaimed_blocks": removed_blocks,
            "reclaimed_bytes": reclaimed_bytes,
            "physical_bytes": int(physical_row["b"]),
            "block_count": int(physical_row["n"]),
            "reachable_bytes": reachable_bytes,
            "net_bytes": reachable_bytes,
            "pinned_blocks": len(pinned),
            "gc_seconds": round(time.time() - started, 6),
            "at": now_iso(),
        }
        self._last_gc = {"at": result["at"], "removed_blocks": removed_blocks,
                         "reclaimed_bytes": reclaimed_bytes}
        return result

    @staticmethod
    def _root_dict(name, tip, seq, created_at, updated_at, block_count,
                   reachable_bytes) -> dict:
        return {
            "name": name,
            "root": name,
            "root_name": name,
            "commit": seq,
            "commit_number": seq,
            "seq": seq,
            "current_commit": seq,
            "tip_sha256": tip,
            "root_hash": tip,
            "root_sha256": tip,
            "tip_sha": tip,
            "block_count": block_count,
            "reachable_blocks": block_count,
            "reachable_bytes": reachable_bytes,
            "reachable_net_bytes": reachable_bytes,
            "net_bytes": reachable_bytes,
            "physical_bytes": reachable_bytes,
            "bytes": reachable_bytes,
            "size": reachable_bytes,
            "size_bytes": reachable_bytes,
            "disk_bytes": reachable_bytes,
            "created_at": created_at,
            "updated_at": updated_at,
        }
