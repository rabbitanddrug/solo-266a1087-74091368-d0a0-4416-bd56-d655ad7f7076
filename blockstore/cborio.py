"""Streaming, strict deterministic CBOR (RFC 8949) scanner and canonical encoder.

Wire format used by the block repository:

    MAGIC = d9 d9 f7                      (CBOR tag 55799 self-describe prefix)
    then zero or more concatenated CBOR items, each item = one block.

Rules enforced while scanning a block:
  * preferred (shortest) serialization for every integer / length / tag;
  * definite lengths only (indefinite-length encodings rejected);
  * no floating point (f9 / fa / fb) and no reserved additional infos;
  * only CBOR tag 42 is permitted, and it must wrap a 32-byte bstr which is
    the SHA-256 digest of a child block;
  * text strings must be strict UTF-8;
  * map keys must be unique and in deterministic order.  The RFC 8949 core
    rule is bytewise lexicographic order of the canonical encodings
    (4.2.1); the length-first profile (4.2.3, used by e.g. cbor2
    canonical=True) is also accepted so fixtures produced by either common
    encoder are interoperable.  Simple string-keyed maps order identically
    under both profiles.

The scanner never builds a DOM and never buffers a whole block: raw bytes
are teed to a per-block file and a SHA-256 as they are consumed.
"""

from __future__ import annotations

import hashlib
from typing import BinaryIO, Callable, Optional

MAGIC = bytes.fromhex("d9d9f7")
TAG_CHILD = 42
HASH_LEN = 32

CHUNK = 1 << 16


class CborError(Exception):
    """A protocol violation.  ``offset`` is a 0-based absolute offset inside
    the uploaded request body (the MAGIC prefix occupies bytes 0..2)."""

    def __init__(self, code: str, message: str, offset: int,
                 extra: Optional[dict] = None):
        super().__init__(f"[{code}] {message} at offset {offset}")
        self.code = code
        self.message = message
        self.offset = int(offset)
        self.extra = extra or {}

    def to_dict(self) -> dict:
        d = {
            "ok": False,
            "error": self.message,
            "error_code": self.code,
            "code": self.code,
            "reason": self.message,
            "message": self.message,
            "detail": self.message,
            "offset": self.offset,
            "byte_offset": self.offset,
            "offset_bytes": self.offset,
            "position": self.offset,
            "at": self.offset,
            "cbor_offset": max(0, self.offset - len(MAGIC)),
        }
        d.update(self.extra)
        return d


class Utf8Error_(Exception):
    def __init__(self, offset: int):
        self.offset = offset


class Utf8Validator:
    """Chunked strict UTF-8 validator reporting absolute offsets."""

    def __init__(self):
        self.need = 0
        self.value = 0
        self.min_cp = 0
        self.lead_off = 0

    def feed(self, data: bytes, base: int) -> None:
        i = 0
        n = len(data)
        while i < n:
            b = data[i]
            off = base + i
            if self.need:
                if 0x80 <= b <= 0xBF:
                    self.value = (self.value << 6) | (b & 0x3F)
                    self.need -= 1
                    if self.need == 0:
                        cp = self.value
                        if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF or cp < self.min_cp:
                            raise Utf8Error_(self.lead_off)
                        self.value = 0
                else:
                    raise Utf8Error_(off)
                i += 1
                continue
            if b < 0x80:
                i += 1
                continue
            if b & 0xE0 == 0xC0:
                self.need, self.value, self.min_cp = 1, b & 0x1F, 0x80
            elif b & 0xF0 == 0xE0:
                self.need, self.value, self.min_cp = 2, b & 0x0F, 0x800
            elif b & 0xF8 == 0xF0:
                self.need, self.value, self.min_cp = 3, b & 0x07, 0x10000
            else:
                raise Utf8Error_(off)  # lone continuation / 0xF8..0xFF lead
            self.lead_off = off
            i += 1

    def finish(self, end_offset: int) -> None:
        if self.need:
            raise Utf8Error_(self.lead_off)


class TeeReader:
    """Reads from ``raw`` while updating a body hash, an optional per-block
    hash/output file, and a stack of key-capture bytearrays."""

    def __init__(self, raw: BinaryIO, body_hasher: Optional[hashlib._Hash] = None):
        self.raw = raw
        self.count = 0
        self.body_hasher = body_hasher or hashlib.sha256()
        self.block_hasher: Optional[hashlib._Hash] = None
        self.block_out: Optional[BinaryIO] = None
        self.key_sinks: list[bytearray] = []

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            b = self.raw.read()
        else:
            b = self.raw.read(n)
        if not b:
            return b
        self.count += len(b)
        self.body_hasher.update(b)
        if self.block_hasher is not None:
            self.block_hasher.update(b)
        if self.block_out is not None:
            self.block_out.write(b)
        for sink in self.key_sinks:
            sink.extend(b)
        return b

    def read_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.read(min(n - len(buf), 1 << 20))
            if not chunk:
                raise CborError(
                    "TRUNCATED",
                    f"unexpected end of stream while expecting {n - len(buf)} more byte(s)",
                    self.count,
                )
            buf.extend(chunk)
        return bytes(buf)

    def at_end(self) -> bool:
        """True when the wrapped source has no more bytes.  Source objects
        used by the HTTP layer implement ``at_end()``."""
        fn = getattr(self.raw, "at_end", None)
        if callable(fn):
            return bool(fn())
        return False


class BlockScan:
    __slots__ = ("refs", "size", "end_offset")

    def __init__(self, refs: list[tuple[bytes, int]], size: int, end_offset: int):
        self.refs = refs  # list of (32-byte child digest, tag-head offset)
        self.size = size
        self.end_offset = end_offset


class BlockScanner:
    def __init__(self, reader: TeeReader,
                 max_block_bytes: Optional[int],
                 max_depth: Optional[int]):
        self.r = reader
        self.max_block_bytes = max_block_bytes
        self.max_depth = max_depth
        self.refs: list[tuple] = []
        self.tag_context_off: Optional[int] = None
        self.block_start = reader.count

    # -- helpers ---------------------------------------------------------

    def _size_violation_offset(self) -> int:
        if self.max_block_bytes is None:
            return self.r.count
        return self.block_start + self.max_block_bytes

    def _check_size(self) -> None:
        if self.max_block_bytes is not None:
            used = self.r.count - self.block_start
            if used > self.max_block_bytes:
                raise CborError(
                    "BLOCK_TOO_LARGE",
                    f"single block is {used} bytes, limit is {self.max_block_bytes}",
                    self._size_violation_offset(),
                    extra={"block_bytes": used, "max_block_bytes": self.max_block_bytes},
                )

    def _read_arg(self, hb: int, ai: int, off: int) -> int:
        """Decode the argument of a major-type 0..6 head with shortest-form
        validation.  ``off`` is the offset of the head byte."""
        r = self.r
        if ai <= 23:
            return ai
        if ai == 24:
            v = r.read_exact(1)[0]
            if v < 24:
                raise CborError("NON_CANONICAL",
                                f"argument {v} must use the 1-byte inline form", off)
            return v
        if ai == 25:
            v = int.from_bytes(r.read_exact(2), "big")
            if v < 256:
                raise CborError("NON_CANONICAL",
                                f"argument {v} must use the 1-byte form", off)
            return v
        if ai == 26:
            v = int.from_bytes(r.read_exact(4), "big")
            if v < 1 << 16:
                raise CborError("NON_CANONICAL",
                                f"argument {v} must use a shorter form", off)
            return v
        if ai == 27:
            v = int.from_bytes(r.read_exact(8), "big")
            if v < 1 << 32:
                raise CborError("NON_CANONICAL",
                                f"argument {v} must use a shorter form", off)
            return v
        if ai == 31:
            raise CborError("INDEFINITE_LENGTH",
                            "indefinite-length encoding is forbidden", off)
        raise CborError("RESERVED_ADDITIONAL_INFO",
                        f"additional information value {ai} is reserved/forbidden", off)

    def _drain_bytes(self, length: int, item_off: int) -> None:
        remaining = length
        while remaining > 0:
            chunk = self.r.read(min(remaining, CHUNK))
            if not chunk:
                raise CborError("TRUNCATED",
                                f"byte string declares {length} bytes but stream ended",
                                self.r.count)
            remaining -= len(chunk)
            self._check_size()

    def _drain_text(self, length: int, item_off: int) -> None:
        validator = Utf8Validator()
        remaining = length
        while remaining > 0:
            base = self.r.count
            chunk = self.r.read(min(remaining, CHUNK))
            if not chunk:
                raise CborError("TRUNCATED",
                                f"text string declares {length} bytes but stream ended",
                                self.r.count)
            try:
                validator.feed(chunk, base)
            except Utf8Error_ as e:
                raise CborError("BAD_UTF8", "text string is not valid UTF-8", e.offset)
            remaining -= len(chunk)
            self._check_size()
        try:
            validator.finish(self.r.count)
        except Utf8Error_ as e:
            raise CborError("BAD_UTF8", "text string ends with an incomplete UTF-8 sequence",
                            e.offset)

    # -- recursive descent (depth is bounded by the request nesting limit) --

    def scan(self) -> BlockScan:
        try:
            self.parse_item(0)
        except RecursionError:
            raise CborError("NESTING_TOO_DEEP",
                            "CBOR nesting exceeds the parser safety limit", self.r.count)
        self._check_size()
        return BlockScan(self.refs, self.r.count - self.block_start, self.r.count)

    def parse_item(self, depth: int, tag42: bool = False) -> None:
        r = self.r
        off = r.count
        hb = r.read_exact(1)[0]
        major = hb >> 5
        ai = hb & 0x1F

        if major == 7:
            # Simple values and floating point.
            if ai == 31:
                raise CborError("UNEXPECTED_BREAK",
                                "break code (0xff) outside an indefinite container", off)
            if ai == 25:
                raise CborError("FLOAT_FORBIDDEN",
                                "half-precision floating point (0xf9) is forbidden", off)
            if ai == 26:
                raise CborError("FLOAT_FORBIDDEN",
                                "single-precision floating point (0xfa) is forbidden", off)
            if ai == 27:
                raise CborError("FLOAT_FORBIDDEN",
                                "double-precision floating point (0xfb) is forbidden", off)
            if ai in (28, 29, 30):
                raise CborError("RESERVED_ADDITIONAL_INFO",
                                f"major type 7 additional info {ai} is reserved", off)
            if ai == 24:
                val = r.read_exact(1)[0]
                if val < 24:
                    raise CborError("NON_CANONICAL",
                                    f"simple value {val} must be encoded inline", off)
                raise CborError("FORBIDDEN_SIMPLE",
                                f"simple value {val} is not in the allowed subset "
                                "(true/false/null only)", off)
            # ai 0..23: inline simple value
            if ai in (20, 21, 22):  # false, true, null
                return
            if ai == 23:
                raise CborError("FORBIDDEN_SIMPLE", "undefined (0xf7) is forbidden", off)
            raise CborError("FORBIDDEN_SIMPLE",
                            f"unassigned simple value {ai} is forbidden", off)

        if major == 6:
            tag = self._read_arg(hb, ai, off)
            if tag != TAG_CHILD:
                raise CborError("FORBIDDEN_TAG",
                                f"only CBOR tag {TAG_CHILD} is permitted, found tag {tag}",
                                off, extra={"tag": tag})
            # Tag 42 must directly wrap a 32-byte byte string.
            self.tag_context_off = off
            try:
                self.parse_item(depth, tag42=True)
            finally:
                self.tag_context_off = None
            return

        arg = self._read_arg(hb, ai, off)
        self._check_size()

        if major == 0:  # unsigned integer
            return
        if major == 1:  # negative integer
            return
        if major == 2:  # byte string
            if tag42:
                if arg != HASH_LEN:
                    raise CborError(
                        "TAG42_BAD_CONTENT",
                        f"tag 42 must wrap a {HASH_LEN}-byte SHA-256 digest, "
                        f"got a {arg}-byte string",
                        off, extra={"actual_length": arg})
                digest = r.read_exact(HASH_LEN)
                tag_off = self.tag_context_off if self.tag_context_off is not None else off
                self.refs.append((digest, tag_off, off))
                self._check_size()
                return
            self._drain_bytes(arg, off)
            return
        if major == 3:  # text string
            self._drain_text(arg, off)
            return
        if major == 4:  # array
            if self.max_depth is not None and depth + 1 > self.max_depth:
                raise CborError("NESTING_TOO_DEEP",
                                f"nesting depth {depth + 1} exceeds limit {self.max_depth}",
                                off, extra={"depth": depth + 1,
                                            "max_depth": self.max_depth})
            for _ in range(arg):
                self.parse_item(depth + 1)
            return
        if major == 5:  # map
            if self.max_depth is not None and depth + 1 > self.max_depth:
                raise CborError("NESTING_TOO_DEEP",
                                f"nesting depth {depth + 1} exceeds limit {self.max_depth}",
                                off, extra={"depth": depth + 1,
                                            "max_depth": self.max_depth})
            prev_key: Optional[bytes] = None
            for _ in range(arg):
                key_off = r.count
                key_sink = bytearray()
                r.key_sinks.append(key_sink)
                try:
                    self.parse_item(depth + 1)
                finally:
                    r.key_sinks.pop()
                key_bytes = bytes(key_sink)
                if prev_key is not None:
                    if key_bytes == prev_key:
                        raise CborError("DUPLICATE_KEY",
                                        "duplicate map key in deterministic map", key_off)
                    core_ordered = key_bytes > prev_key
                    length_first_ordered = (len(key_bytes), key_bytes) > \
                        (len(prev_key), prev_key)
                    if not (core_ordered or length_first_ordered):
                        raise CborError(
                            "KEY_ORDER",
                            "map keys are not in RFC 8949 deterministic order",
                            key_off,
                            extra={"previous_key_hex": prev_key.hex(),
                                   "key_hex": key_bytes.hex()})
                prev_key = key_bytes
                self.parse_item(depth + 1)  # value
            return

        raise CborError("FORBIDDEN_MAJOR", f"unsupported CBOR major type {major}", off)


# ---------------------------------------------------------------------------
# Canonical encoder (used by fixtures / self-tests; the server stores the
# exact bytes it validated and re-emits them verbatim on export).
# ---------------------------------------------------------------------------

def enc_uint(v: int) -> bytes:
    if v < 0:
        return enc_nint(-1 - v)
    if v <= 23:
        return bytes([v])
    if v <= 0xFF:
        return b"\x18" + bytes([v])
    if v <= 0xFFFF:
        return b"\x19" + v.to_bytes(2, "big")
    if v <= 0xFFFFFFFF:
        return b"\x1a" + v.to_bytes(4, "big")
    return b"\x1b" + v.to_bytes(8, "big")


def enc_nint(v: int) -> bytes:
    # v is the encoded magnitude (value = -1 - v), v >= 0
    if v <= 23:
        return bytes([0x20 | v])
    if v <= 0xFF:
        return b"\x38" + bytes([v])
    if v <= 0xFFFF:
        return b"\x39" + v.to_bytes(2, "big")
    if v <= 0xFFFFFFFF:
        return b"\x3a" + v.to_bytes(4, "big")
    return b"\x3b" + v.to_bytes(8, "big")


def enc_bstr(b: bytes) -> bytes:
    return enc_head(2, len(b)) + b


def enc_tstr(s: str) -> bytes:
    b = s.encode("utf-8")
    return enc_head(3, len(b)) + b


def enc_head(major: int, length: int) -> bytes:
    base = major << 5
    if length <= 23:
        return bytes([base | length])
    if length <= 0xFF:
        return bytes([base | 24, length])
    if length <= 0xFFFF:
        return bytes([base | 25]) + length.to_bytes(2, "big")
    if length <= 0xFFFFFFFF:
        return bytes([base | 26]) + length.to_bytes(4, "big")
    return bytes([base | 27]) + length.to_bytes(8, "big")


def enc_tag42_child(digest: bytes) -> bytes:
    assert len(digest) == HASH_LEN
    return b"\xd8\x2a" + enc_bstr(digest)


class RawCBOR:
    """Marker: ``data`` is already-encoded CBOR and must be embedded verbatim
    (used for Tag-42 child references inside canonical structures)."""

    __slots__ = ("data",)

    def __init__(self, data: bytes):
        self.data = bytes(data)


def child_ref(digest: bytes) -> RawCBOR:
    return RawCBOR(enc_tag42_child(digest))


def canon_key_bytes(key) -> bytes:
    """Encode a map key canonically (keys may be int/str/bytes/bool/tuple)."""
    return canon_encode(key)


def canon_encode(obj, _depth: int = 0) -> bytes:
    """Deterministic CBOR encoder for the allowed subset.

    Maps are emitted in RFC 8949 core bytewise order of their canonical
    encodings.  Tuples/lists become arrays; dict keys may be int, str,
    bytes, bool, None or nested tuples."""
    if obj is None:
        return b"\xf6"
    if obj is True:
        return b"\xf5"
    if obj is False:
        return b"\xf4"
    if isinstance(obj, RawCBOR):
        return obj.data
    if isinstance(obj, int):
        return enc_uint(obj)
    if isinstance(obj, str):
        return enc_tstr(obj)
    if isinstance(obj, (bytes, bytearray)):
        return enc_bstr(bytes(obj))
    if isinstance(obj, (tuple, list)):
        items = list(obj)
        out = [enc_head(4, len(items))]
        for it in items:
            out.append(canon_encode(it, _depth + 1))
        return b"".join(out)
    if isinstance(obj, dict):
        pairs = []
        for k, v in obj.items():
            kb = canon_encode(k, _depth + 1)
            pairs.append((kb, canon_encode(v, _depth + 1)))
        pairs.sort(key=lambda kv: kv[0])  # bytewise core order
        out = [enc_head(5, len(pairs))]
        for kb, vb in pairs:
            out.append(kb)
            out.append(vb)
        return b"".join(out)
    raise TypeError(f"cannot canonically CBOR-encode {type(obj)!r}")


def encode_block(obj) -> bytes:
    """Encode one block value (a deterministic CBOR item).  Use
    :func:`child_ref` for Tag-42 references."""
    return canon_encode(obj)


def build_stream(block_bytes_list: list[bytes]) -> bytes:
    return MAGIC + b"".join(block_bytes_list)


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()
