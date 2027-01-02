#!/usr/bin/env python3
"""Offline #115 emulation & differential verification for 12-field ExchangeMisc decoder 0x31050e0.

Target binary: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, never executed).
Uses `tools/x86_115.py` to emulate `0x31050e0..0x3107ed1` (`11,761 B`) and all reachable
callees with only allocator (`malloc`/`realloc`/`free`) and libc byte primitives
(`memcpy`/`memmove`/`memcmp`/`bcmp`) hooked.

Modes:
  --emit   Emulate all test vectors against #115 and write `vectors.jsonl`.
  --check  Verify target SHA-256, exact `.eh_frame` FDE bounds, field/constant tables,
           full vector parity against `vectors.jsonl`, non-vacuous surgical ELF mutants,
           and isolated Rust mutation controls (`rc == 101` + `"test result: FAILED."`).
"""

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

if not __debug__:
    raise SystemExit("verify.py refuses to run under python -O / optimized mode")

PACKET_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET_REL = pathlib.Path("artifacts/node/115/hl-node")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x31050E0
VECTORS_PATH = PACKET_DIR / "vectors.jsonl"
CRATE_DIR = REPO_ROOT / "src" / "node115-assets"

H = x.HEAP_BASE
OUT = H + 0x100
DE = H + 0x400
BUF = H + 0x1000
BUMP = H + 0x20000

GOT_ALLOC = {
    0x64DF480: (0x6355830, "malloc"),
    0x64DF4A0: (0x635DE30, "free"),
    0x64DF588: (0x635A7A0, "realloc"),
}
PANIC_SLOTS = {
    0x64DF490: "alloc-error-1",
    0x64DF498: "alloc-error-2",
    0x64DF4C0: "panic-cannot-unwind",
    0x64DF520: "panic-add-overflow",
    0x64DF620: "panic-bounds",
    0x64DF670: "panic",
    0x64DF730: "panic-assert",
    0x64DF848: "panic-sub-overflow",
}
IMPORTS = {
    0x64DF508: "memcpy",
    0x64DF568: "memmove",
    0x64DF9F8: "bcmp",
    0x64DFB50: "memcmp",
}

# Exact .eh_frame FDE extents [start, end) verified against node #115.
FDES = [
    (0x31050E0, 0x3107ED1, "ExchangeMisc::deserialize"),
    (0x2FAE640, 0x2FAE740, "ExchangeMisc::FieldVisitor::visit_bytes"),
    (0x3BD28C0, 0x3BD2A52, "ExchangeMisc::FieldVisitor::visit_str"),
    (0x349F540, 0x349F801, "ExchangeMisc::FieldVisitor::deserialize_any"),
    (0x318ABF0, 0x318B409, "Map<User,(u64,AccountType)>::deserialize (uta)"),
    (0x3212390, 0x3212CCA, "(u64,AccountType)::deserialize"),
    (0x2F396C0, 0x2F398E5, "AccountType::deserialize"),
    (0x3190650, 0x3190D39, "AccountType::VariantVisitor::deserialize_any"),
    (0x3296E10, 0x3298939, "OracleUpdates::deserialize (mou)"),
    (0x2F5FC70, 0x2F60EDD, "OracleKindMap::deserialize (mou.u)"),
    (0x3217910, 0x32180E8, "Vec<(u64,Px)>::deserialize"),
    (0x31C6EE0, 0x31C77F2, "(u64,Px)::deserialize"),
    (0x2F629C0, 0x2F63393, "PxPriv::deserialize"),
    (0x3BD0300, 0x3BD0488, "PxPriv::visit_seq"),
    (0x2F3D6A0, 0x2F3D8C5, "OracleSource::deserialize (mou.l)"),
    (0x33065F0, 0x3306CD9, "OracleSource::VariantVisitor::deserialize_any"),
    (0x2F404C0, 0x2F405A0, "Option<Duration>::deserialize (sgd)"),
    (0x46F3CB0, 0x46F3DF6, "Duration::deserialize"),
    (0x3423120, 0x34233B4, "rmp_serde::Deserializer::deserialize_f64"),
    (0x2F413A0, 0x2F42AA7, "BucketGuard::deserialize (sog)"),
    (0x2FAC1C0, 0x2FAC281, "BucketGuard::FieldVisitor::visit_bytes"),
    (0x1567990, 0x1567A38, "BucketGuard::default_last_bucket_helper"),
    (0x37CE740, 0x37CE7D0, "bool::deserialize (tde/tce)"),
    (0x2F3F030, 0x2F3F9B4, "Option<(u64,bool)>::deserialize (i)"),
    (0x14B7AA0, 0x14B7DBE, "usize/u64::deserialize (mtpt)"),
    (0x3D4F3C0, 0x3D4F3D1, "Time::deserialize wrapper (pmc)"),
    (0x2F6CA60, 0x2F6CD46, "NaiveDateTime::deserialize"),
    (0x2F6FA30, 0x2F70424, "rmp_serde::Deserializer::deserialize_newtype_struct"),
    (0x472E750, 0x472E8B9, "chrono::NaiveDateTimeVisitor::visit_str"),
    (0x1620BE0, 0x1621728, "chrono::format::parse_and_remainder"),
    (0x1627E60, 0x16284C7, "chrono::format::Parsed::to_naive_datetime_with_offset"),
    (0x325EC80, 0x325F8A5, "BTreeSet<User>::deserialize (sre)"),
    (0x32E36C0, 0x32E3EDE, "H160/User::deserialize"),
    (0x32B7490, 0x32B7CA9, "Map<CValidator,PublisherVisorVersionReport>::deserialize (vpv)"),
    (0x3101700, 0x3102B90, "PublisherVisorVersionReport::deserialize"),
    (0x2F3E680, 0x2F3E82B, "Option<H160>::deserialize (vpv.version)"),
    (0x45A9070, 0x45A9100, "NonZeroU64::deserialize wrapper (aci)"),
    (0x33CB6F0, 0x33CBA4E, "NonZeroU64::deserialize core"),
    (0x31D5E50, 0x31D6461, "IgnoredAny::deserialize"),
]

# Surgical 1-byte ELF mutants:
# (name, insn_va, orig_insn_hex, patch_va, orig_byte, new_byte, probe_vector, description)
ELF_MUTANTS = [
    (
        "elf_mut_sog_bm_map",
        0x310685F, "b8b80b0000", 0x3106860, 0xB8, 0xB7,
        "outer_map16_defaults",
        "map-mode sog.bucket_millis default 3000 -> 2999 (mov $0xbb8,%eax)",
    ),
    (
        "elf_mut_sog_shift_map",
        0x3106853, "48c1ea0b", 0x3106856, 0x0B, 0x0C,
        "outer_map16_defaults",
        "map-mode sog.last_bucket magic-div shr $0xb -> $0xc (10512000 -> 5256000)",
    ),
    (
        "elf_mut_tce_default_map",
        0x3106886, "b801000000", 0x3106887, 0x01, 0x00,
        "outer_map16_defaults",
        "map-mode tce default true -> false (mov $0x1,%eax)",
    ),
    (
        "elf_mut_pmc_default_map",
        0x31068AF, "b91a40f600", 0x31068B0, 0x1A, 0x2A,
        "outer_map16_defaults",
        "map-mode pmc default packed_date 0x00f6401a -> 0x00f6402a",
    ),
    (
        "elf_mut_mtpt_default_map",
        0x3106467, "41bfe8030000", 0x3106469, 0xE8, 0xE7,
        "outer_map16_defaults",
        "map-mode mtpt default 1000 -> 999 (mov $0x3e8,%r15d)",
    ),
    (
        "elf_mut_aci_default_map",
        0x310695D, "41b8e8030000", 0x310695F, 0xE8, 0xE7,
        "outer_map16_defaults",
        "map-mode aci default 1000 -> 999 (mov $0x3e8,%r8d)",
    ),
    (
        "elf_mut_sog_bm_seq",
        0x3106B63, "b8b80b0000", 0x3106B64, 0xB8, 0xB7,
        "seq_len_2_defaults",
        "seq-mode sog.bucket_millis default 3000 -> 2999 (mov $0xbb8,%eax)",
    ),
    (
        "elf_mut_mtpt_default_seq",
        0x3106BD5, "b8e8030000", 0x3106BD6, 0xE8, 0xE7,
        "seq_len_2_defaults",
        "seq-mode mtpt default 1000 -> 999 (mov $0x3e8,%eax)",
    ),
    (
        "elf_mut_aci_default_seq",
        0x31074CB, "b8e8030000", 0x31074CC, 0xE8, 0xE7,
        "seq_len_2_defaults",
        "seq-mode aci default 1000 -> 999 (mov $0x3e8,%eax)",
    ),
    (
        "elf_mut_sgd_duration_guard",
        0x46F3D9F, "7438", 0x46F3D9F, 0x74, 0x75,
        "sgd_pos_f64",
        "Duration::deserialize finite/non-negative branch je -> jne",
    ),
]

# Isolated Rust mutation controls applied to a temp copy of src/node115-assets/src/exchange_misc.rs.
RUST_MUTANTS = [
    (
        "rust_mut_default_sog_bm",
        "pub const DEFAULT_SOG_BUCKET_MILLIS: u64 = 3_000;",
        "pub const DEFAULT_SOG_BUCKET_MILLIS: u64 = 2_999;",
    ),
    (
        "rust_mut_default_sog_lb",
        "pub const DEFAULT_SOG_LAST_BUCKET: u64 = 10_512_000;",
        "pub const DEFAULT_SOG_LAST_BUCKET: u64 = 10_512_001;",
    ),
    (
        "rust_mut_default_tce",
        "tce: tce.unwrap_or(true),",
        "tce: tce.unwrap_or(false),",
    ),
    (
        "rust_mut_default_mtpt",
        "pub const DEFAULT_MTPT: u64 = 1_000;",
        "pub const DEFAULT_MTPT: u64 = 999;",
    ),
    (
        "rust_mut_default_aci",
        "pub const DEFAULT_ACI: u64 = 1_000;",
        "pub const DEFAULT_ACI: u64 = 999;",
    ),
    (
        "rust_mut_duration_neg_zero",
        "if value.is_finite() && value >= 0.0 {",
        "if value.is_finite() && value > 0.0 {",
    ),
    (
        "rust_mut_tuesday_year_flags",
        "let low3 = ((jan1_mon0 + 5) % 7) + 1;",
        "let low3 = (jan1_mon0 + 6) % 7;",
    ),
    (
        "rust_mut_px_legacy_tuple",
        "if len >= 2 {\n                    // Legacy `(NonZeroU64, PhantomData<A>)` 2-tuple skips 1 trailing element (`0x3bd0424`).",
        "if len > 2 {\n                    // Legacy `(NonZeroU64, PhantomData<A>)` 2-tuple skips 1 trailing element (`0x3bd0424`).",
    ),
    (
        "rust_mut_dup_field_uta",
        'return Err(syntax("duplicate field `uta`"));',
        'return Err(syntax("duplicate key"));',
    ),
    (
        "rust_mut_seq_extra_13",
        "if len > 12 {\n        return Err(ExchangeMiscDecodeError::LengthMismatch(12));",
        "if len > 13 {\n        return Err(ExchangeMiscDecodeError::LengthMismatch(12));",
    ),
    (
        "rust_mut_signed_field_key",
        "        Marker::I8 => {\n            let v = r.read_i8()?;\n            Err(syntax(format!(\n                \"invalid type: integer `{v}`, expected field identifier\"\n            )))\n        }",
        "        Marker::I8 => {\n            let v = r.read_i8()?;\n            if v >= 0 { Ok(FieldKey::Index(v as u64)) } else { Err(syntax(format!(\"invalid type: integer `{v}`, expected field identifier\"))) }\n        }",
    ),
    (
        "rust_mut_float_decimal_point",
        "    if is_finite && !s.contains('.') {\n        s.push_str(\".0\");\n    }",
        "    if is_finite && !s.contains('.') && s == \"1\" {\n        s.push_str(\".0\");\n    }",
    ),
]


def require(cond: bool, msg: str) -> None:
    if type(cond) is not bool:
        raise TypeError(f"require() condition must be exact bool, got {type(cond).__name__}")
    if type(msg) is not str:
        raise TypeError(f"require() message must be exact str, got {type(msg).__name__}")
    if not cond:
        raise AssertionError(msg)


# ---------------------------------------------------------------------------
# MessagePack encoders for deterministic vector construction
# ---------------------------------------------------------------------------

def mp_nil() -> bytes:
    return b"\xC0"


def mp_bool(v: bool) -> bytes:
    return b"\xC3" if v else b"\xC2"


def mp_u64(v: int) -> bytes:
    require(type(v) is int and 0 <= v < (1 << 64), "mp_u64 range")
    if v < 128:
        return bytes([v])
    if v < 256:
        return bytes([0xCC, v])
    if v < 65536:
        return struct.pack(">BH", 0xCD, v)
    if v < (1 << 32):
        return struct.pack(">BI", 0xCE, v)
    return struct.pack(">BQ", 0xCF, v)


def mp_i64(v: int) -> bytes:
    require(type(v) is int and -(1 << 63) <= v < (1 << 63), "mp_i64 range")
    if -32 <= v < 0:
        return bytes([v & 0xFF])
    if -128 <= v < 128:
        return struct.pack(">Bb", 0xD0, v)
    if -32768 <= v < 32768:
        return struct.pack(">Bh", 0xD1, v)
    if -(1 << 31) <= v < (1 << 31):
        return struct.pack(">Bi", 0xD2, v)
    return struct.pack(">Bq", 0xD3, v)


def mp_f64(v: float) -> bytes:
    return struct.pack(">Bd", 0xCB, v)


def mp_f64_bits(bits: int) -> bytes:
    return struct.pack(">BQ", 0xCB, bits)


def mp_str(s: str) -> bytes:
    b = s.encode("utf-8")
    if len(b) < 32:
        return bytes([0xA0 | len(b)]) + b
    if len(b) < 256:
        return bytes([0xD9, len(b)]) + b
    if len(b) < 65536:
        return struct.pack(">BH", 0xDA, len(b)) + b
    return struct.pack(">BI", 0xDB, len(b)) + b


def mp_bin(b: bytes) -> bytes:
    if len(b) < 256:
        return bytes([0xC4, len(b)]) + b
    return struct.pack(">BH", 0xC5, len(b)) + b


def mp_arr(items: list[bytes]) -> bytes:
    n = len(items)
    if n < 16:
        out = bytearray([0x90 | n])
    elif n < 65536:
        out = bytearray(struct.pack(">BH", 0xDC, n))
    else:
        out = bytearray(struct.pack(">BI", 0xDD, n))
    for it in items:
        out.extend(it)
    return bytes(out)


def mp_map(items: list[tuple[bytes, bytes]]) -> bytes:
    n = len(items)
    if n < 16:
        out = bytearray([0x80 | n])
    elif n < 65536:
        out = bytearray(struct.pack(">BH", 0xDE, n))
    else:
        out = bytearray(struct.pack(">BI", 0xDF, n))
    for k, v in items:
        out.extend(k)
        out.extend(v)
    return bytes(out)


# ---------------------------------------------------------------------------
# Node #115 offline emulator wrapper over tools/x86_115.py
# ---------------------------------------------------------------------------

class Node115Runner:
    def __init__(self, img: x.Image):
        self.img = img
        self.rel = img.relative()
        self.m = x.Machine(img)
        self.m.memory.statics.update(self.rel)
        hooks = {}
        for slot, (target, role) in GOT_ALLOC.items():
            require(
                self.rel.get(slot) == target,
                f"GOT allocator slot 0x{slot:x} mismatch: got {self.rel.get(slot)}, want 0x{target:x}",
            )
            hooks[target] = getattr(self, role)
        for slot, label in PANIC_SLOTS.items():
            require(slot in self.rel, f"missing panic relocation slot 0x{slot:x} ({label})")
            hooks[self.rel[slot]] = self._make_panic(label)
        for idx, (slot, role) in enumerate(IMPORTS.items()):
            mark = 0xFEED0000 + 0x100 * idx
            self.m.memory.statics[slot] = mark
            hooks[mark] = getattr(self, role)
        self.m.slots = hooks
        self.m.calls = {}
        hooked = frozenset(hooks)

        class Native:
            def __contains__(self, va):
                return va not in hooked

        self.m.real = Native()
        self.m.step_limit = 2_000_000
        self.bump = BUMP
        self.alloc_sizes: dict[int, int] = {}

    def malloc(self, m):
        size = m.regs[x.RDI]
        at = self.bump
        self.bump = (self.bump + max(size, 1) + 15) & ~15
        self.alloc_sizes[at] = size
        m.regs[x.RAX] = at

    def free(self, m):
        pass

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        at = self.bump
        self.bump = (self.bump + max(size, 1) + 15) & ~15
        old_size = self.alloc_sizes.get(old, size)
        copy_len = min(old_size, size)
        if old and copy_len:
            m.memory.put_bytes(at, m.memory.bytes_at(old, copy_len))
        self.alloc_sizes[at] = size
        m.regs[x.RAX] = at

    def memcpy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[x.RAX] = dst

    memmove = memcpy

    def memcmp(self, m):
        a, b, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        ba = m.memory.bytes_at(a, n) if n else b""
        bb = m.memory.bytes_at(b, n) if n else b""
        m.regs[x.RAX] = 0 if ba == bb else (0xFFFFFFFF if ba < bb else 1)

    bcmp = memcmp

    def _make_panic(self, label: str):
        def h(m):
            raise x.Panicked(label)
        return h

    def _decode_error(self, tag: int, base: int) -> dict:
        m = self.m
        if tag == 0:
            return {"err": "InvalidMarkerRead"}
        if tag == 1:
            return {"err": "InvalidDataRead"}
        if tag == 2:
            m0 = m.memory.read(base + 1, 1)
            # Only FixPos(0x00), FixMap(0x80), FixArray(0x90), FixStr(0xa0), and FixNeg(0xe0)
            # carry a defined payload byte at base + 2; unit markers leave base + 2 as padding.
            m1 = m.memory.read(base + 2, 1) if m0 in (0x00, 0x80, 0x90, 0xA0, 0xE0) else 0
            return {"err": "TypeMismatch", "detail": [m0, m1]}
        if tag == 3:
            return {"err": "OutOfRange"}
        if tag == 4:
            n = m.memory.read(base + 4, 4)
            return {"err": "LengthMismatch", "detail": n}
        if tag == 5:
            return {"err": "Uncategorized"}
        if tag == 6:
            ptr = m.memory.read(base + 16, 8)
            ln = m.memory.read(base + 24, 8)
            msg = m.memory.bytes_at(ptr, ln).decode("utf-8", "strict") if ln else ""
            return {"err": "Syntax", "detail": msg}
        if tag == 7:
            return {"err": "Utf8Error"}
        if tag == 8:
            return {"err": "DepthLimitExceeded"}
        raise AssertionError(f"unexpected rmp_serde::decode::Error discriminant {tag}")

    def _read_uta(self, words: tuple[int, int, int, int]) -> list:
        w0, w1, w2, ln = words
        if ln == 0:
            return []
        if w0 == 0x8000000000000000:
            # BTreeMap<User, (u64, AccountType)>: root=w1, height=w2, len=ln.
            out = []

            def walk(node: int, height: int) -> None:
                size = 408 if height == 0 else 408 + 12 * 8
                raw = self.m.memory.bytes_at(node, size)
                nlen = struct.unpack_from("<H", raw, 406)[0]
                edges = struct.unpack_from("<12Q", raw, 408) if height > 0 else ()
                for idx in range(nlen):
                    if height > 0:
                        walk(edges[idx], height - 1)
                    key_hex = raw[184 + idx * 20 : 184 + (idx + 1) * 20].hex()
                    amt, kind = struct.unpack_from("<QB", raw, idx * 16)
                    require(kind in (0, 1), f"invalid AccountType tag {kind}")
                    out.append([key_hex, amt, "technical" if kind == 0 else "treasury"])
                if height > 0:
                    walk(edges[nlen], height - 1)

            walk(w1, w2)
            require(len(out) == ln, f"uta BTreeMap length mismatch {len(out)} != {ln}")
            return out

        # Small sorted Vec<(User, (u64, AccountType))> (n <= 64, stride 40B).
        raw = self.m.memory.bytes_at(w1, ln * 40)
        out = []
        for idx in range(ln):
            entry = raw[idx * 40 : (idx + 1) * 40]
            key_hex = entry[:20].hex()
            amt, kind = struct.unpack_from("<QB", entry, 24)
            require(kind in (0, 1), f"invalid AccountType tag {kind}")
            out.append([key_hex, amt, "technical" if kind == 0 else "treasury"])
        return out

    def _read_vpv(self, words: tuple[int, int, int, int]) -> list:
        w0, w1, w2, ln = words
        if ln == 0:
            return []
        require(w0 != 0x8000000000000000, "unexpected BTreeMap vpv in test vector")
        raw = self.m.memory.bytes_at(w1, ln * 56)
        out = []
        for idx in range(ln):
            entry = raw[idx * 56 : (idx + 1) * 56]
            val_hex = entry[:20].hex()
            pdate, secs, nanos = struct.unpack_from("<III", entry, 20)
            vtag = entry[32]
            require(vtag in (0, 1), f"invalid vpv version tag {vtag}")
            ver = entry[33:53].hex() if vtag == 1 else None
            out.append([val_hex, ver, [f"0x{pdate:08x}", secs, nanos]])
        return out

    def _read_mou(self, raw_struct: bytes) -> dict:
        buckets = []
        for bi in range(3):
            _cap, ptr, ln = struct.unpack_from("<QQQ", raw_struct, 0x10 + bi * 24)
            ents = []
            if ln:
                mem = self.m.memory.bytes_at(ptr, ln * 16)
                for j in range(ln):
                    asset, px = struct.unpack_from("<QQ", mem, j * 16)
                    ents.append([asset, px])
            buckets.append(ents)
        l_tag = raw_struct[0x58]
        require(l_tag in (0, 1), f"invalid OracleSource tag {l_tag}")
        return {
            "u": buckets,
            "l": "Oracle" if l_tag == 0 else "ReferenceOracle",
        }

    def _read_sre(self, words: tuple[int, int, int]) -> list:
        root, height, ln = words
        if ln == 0:
            require(root == 0, "empty BTreeSet root must be null")
            return []
        out = []

        def walk(node: int, h: int) -> None:
            raw = self.m.memory.bytes_at(node, 232 if h == 0 else 232 + 12 * 8)
            nlen = struct.unpack_from("<H", raw, 230)[0]
            edges = struct.unpack_from("<12Q", raw, 232) if h > 0 else ()
            for k in range(nlen):
                if h > 0:
                    walk(edges[k], h - 1)
                out.append(raw[8 + k * 20 : 8 + (k + 1) * 20].hex())
            if h > 0:
                walk(edges[nlen], h - 1)

        walk(root, height)
        require(len(out) == ln, f"sre BTreeSet length mismatch {len(out)} != {ln}")
        return out

    def run(self, payload: bytes, depth: int = 1024, poison_byte: int = 0) -> dict:
        m = self.m
        m.memory.reset(x.HEAP_SIZE)
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.bump = BUMP
        self.alloc_sizes = {}
        m.memory.put_bytes(OUT, bytes([poison_byte]) * 0x100)
        m.memory.put_bytes(BUF, payload)
        de_bytes = struct.pack(
            "<QQQQBBHB",
            BUF, len(payload), BUF, len(payload),
            1, 0, depth, 0,
        )
        m.memory.put_bytes(DE, de_bytes)
        m.run(ENTRY, {x.RDI: OUT, x.RSI: DE})
        rem = m.memory.read(DE + 0x18, 8)
        disc = m.memory.read(OUT, 8)
        if disc == 2:
            err_tag = m.memory.read(OUT + 8, 1)
            return {"ok": False, "remaining": rem, **self._decode_error(err_tag, OUT + 8)}

        raw = m.memory.bytes_at(OUT, 0xF8)
        sgd_tag, sgd_bits = struct.unpack_from("<QQ", raw, 0x00)
        require(sgd_tag in (0, 1), f"invalid sgd tag {sgd_tag}")
        i_height, i_tag = struct.unpack_from("<QB", raw, 0xA0)
        require(i_tag in (0, 1, 2), f"invalid i tag {i_tag}")
        sog_bm, sog_lb = struct.unpack_from("<QQ", raw, 0xB0)
        aci, mtpt = struct.unpack_from("<QQ", raw, 0xC0)
        sre_words = struct.unpack_from("<QQQ", raw, 0xD0)
        pmc_date, pmc_secs, pmc_nanos = struct.unpack_from("<III", raw, 0xE8)
        tde, tce = raw[0xF4], raw[0xF5]
        require(tde in (0, 1) and tce in (0, 1), f"invalid bool tags {tde}, {tce}")
        uta_words = struct.unpack_from("<4Q", raw, 0x60)
        vpv_words = struct.unpack_from("<4Q", raw, 0x80)
        return {
            "ok": True,
            "remaining": rem,
            "uta": self._read_uta(uta_words),
            "mou": self._read_mou(raw),
            "sgd_bits": f"0x{sgd_bits:016x}" if sgd_tag == 1 else None,
            "sog": [sog_lb, sog_bm],
            "tde": bool(tde),
            "tce": bool(tce),
            "i": None if i_tag == 2 else [i_height, bool(i_tag)],
            "mtpt": mtpt,
            "pmc": [f"0x{pmc_date:08x}", pmc_secs, pmc_nanos],
            "sre": self._read_sre(sre_words),
            "vpv": self._read_vpv(vpv_words),
            "aci": aci,
        }


# ---------------------------------------------------------------------------
# Comprehensive deterministic vector suite (all 12 fields + framing + errors)
# ---------------------------------------------------------------------------

def build_cases() -> list[tuple[str, bytes, int]]:
    empty_uta = mp_map([])
    empty_mou = mp_map([
        (mp_str("u"), mp_arr([mp_arr([]), mp_arr([]), mp_arr([])])),
        (mp_str("l"), mp_str("Oracle")),
    ])
    a1 = bytes([0x11] * 20)
    a2 = bytes([0x02] * 20)
    a3 = bytes([0xAB] * 20)
    a4 = bytes(range(20))

    def with_field(k: str, v: bytes) -> bytes:
        return mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str(k), v)])

    uta65_items = [
        (mp_bin(struct.pack(">I", i) + bytes(16)), mp_arr([mp_u64(1000 + i), mp_u64(i & 1)]))
        for i in range(65, 0, -1)
    ]

    cases: list[tuple[str, bytes, int]] = [
        # 1. Outer framing & type errors
        ("empty_input", b"", 1024),
        ("outer_neverused_c1", b"\xC1", 1024),
        ("outer_int_err", mp_u64(5), 1024),
        ("outer_bool_err", mp_bool(True), 1024),
        ("outer_nil_err", mp_nil(), 1024),
        ("outer_str_err", mp_str("hi"), 1024),
        ("outer_f64_err", mp_f64(1.0), 1024),
        ("outer_bin_err", mp_bin(b"\x01\x02"), 1024),
        ("outer_ext_err", b"\xD4\x01\xAA", 1024),
        ("outer_trunc_map16", b"\xDE\x00", 1024),
        ("outer_trunc_str_key", b"\x81\xA5abc", 1024),
        ("outer_map16_defaults", struct.pack(">BH", 0xDE, 2) + mp_str("uta") + empty_uta + mp_str("mou") + empty_mou, 1024),
        ("outer_map32_defaults", struct.pack(">BI", 0xDF, 2) + mp_str("uta") + empty_uta + mp_str("mou") + empty_mou, 1024),
        ("outer_arr16_defaults", struct.pack(">BH", 0xDC, 2) + empty_uta + empty_mou, 1024),
        ("outer_arr32_defaults", struct.pack(">BI", 0xDD, 2) + empty_uta + empty_mou, 1024),
        ("outer_trailing_bytes", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou)]) + b"\xAA\xBB\xCC", 1024),

        # 2. Outer map keys, missing fields, unknown skipping, all 12 duplicates
        ("map_empty_missing_uta", mp_map([]), 1024),
        ("map_only_uta_missing_mou", mp_map([(mp_str("uta"), empty_uta)]), 1024),
        ("map_bin_keys", mp_map([(mp_bin(b"uta"), empty_uta), (mp_bin(b"mou"), empty_mou), (mp_bin(b"tde"), mp_bool(True))]), 1024),
        ("map_str8_str16_keys", mp_map([(bytes([0xD9, 3]) + b"uta", empty_uta), (bytes([0xDA, 0, 3]) + b"mou", empty_mou)]), 1024),
        ("map_int_keys", mp_map([(mp_u64(0), empty_uta), (mp_u64(1), empty_mou), (mp_u64(4), mp_bool(True)), (mp_u64(5), mp_bool(False)), (mp_u64(7), mp_u64(55)), (mp_u64(11), mp_u64(99))]), 1024),
        ("map_int_key_unknown_12", mp_map([(mp_u64(0), empty_uta), (mp_u64(1), empty_mou), (mp_u64(12), mp_u64(999))]), 1024),
        ("map_neg_int_key_err", mp_map([(mp_i64(-1), empty_uta)]), 1024),
        ("map_invalid_utf8_key_unknown", mp_map([(bytes([0xA2, 0xFF, 0xFE]), empty_uta), (mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou)]), 1024),
        ("map_unknown_complex_skip", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), empty_mou),
            (mp_str("u_ext1"), b"\xD4\x01\xAA"),
            (mp_str("u_ext2"), b"\xD5\x02\xAA\xBB"),
            (mp_str("u_ext4"), b"\xD6\x03" + b"\x11" * 4),
            (mp_str("u_ext8"), b"\xD7\x04" + b"\x22" * 8),
            (mp_str("u_ext16"), b"\xD8\x05" + b"\x33" * 16),
            (mp_str("u_ext8v"), b"\xC7\x03\x06abc"),
            (mp_str("u_ext16v"), b"\xC8\x00\x02\x07de"),
            (mp_str("u_nested"), mp_arr([mp_map([(mp_str("k"), mp_bin(b"\xFF\xFE"))]), b"\xA2\xFF\xFE"])),
        ]), 1024),
        ("dup_uta", mp_map([(mp_str("uta"), empty_uta), (mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou)]), 1024),
        ("dup_mou", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("mou"), empty_mou)]), 1024),
        ("dup_sgd", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("sgd"), mp_nil()), (mp_str("sgd"), mp_nil())]), 1024),
        ("dup_sog", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("sog"), mp_arr([mp_u64(1), mp_u64(2)])), (mp_str("sog"), mp_arr([mp_u64(1), mp_u64(2)]))]), 1024),
        ("dup_tde", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("tde"), mp_bool(True)), (mp_str("tde"), mp_bool(False))]), 1024),
        ("dup_tce", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("tce"), mp_bool(True)), (mp_str("tce"), mp_bool(False))]), 1024),
        ("dup_i", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("i"), mp_nil()), (mp_str("i"), mp_nil())]), 1024),
        ("dup_mtpt", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("mtpt"), mp_u64(1)), (mp_str("mtpt"), mp_u64(2))]), 1024),
        ("dup_pmc", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("pmc"), mp_str("1970-01-01T00:00:00")), (mp_str("pmc"), mp_str("1970-01-01T00:00:00"))]), 1024),
        ("dup_sre", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("sre"), mp_arr([])), (mp_str("sre"), mp_arr([]))]), 1024),
        ("dup_vpv", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("vpv"), mp_map([])), (mp_str("vpv"), mp_map([]))]), 1024),
        ("dup_aci", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("aci"), mp_u64(1)), (mp_str("aci"), mp_u64(2))]), 1024),

        # 3. Outer seq mode lengths 0..=13
        ("seq_len_0_err", mp_arr([]), 1024),
        ("seq_len_1_err", mp_arr([empty_uta]), 1024),
        ("seq_len_2_defaults", mp_arr([empty_uta, empty_mou]), 1024),
        ("seq_len_4_sog", mp_arr([empty_uta, empty_mou, mp_f64(2.5), mp_arr([mp_u64(7), mp_u64(8)])]), 1024),
        ("seq_len_7_i", mp_arr([empty_uta, empty_mou, mp_nil(), mp_arr([mp_u64(7), mp_u64(8)]), mp_bool(True), mp_bool(False), mp_arr([mp_u64(99), mp_bool(True)])]), 1024),
        ("seq_len_10_pmc_sre", mp_arr([empty_uta, empty_mou, mp_nil(), mp_arr([mp_u64(7), mp_u64(8)]), mp_bool(True), mp_bool(False), mp_nil(), mp_u64(77), mp_str("2025-01-02T03:04:05"), mp_arr([mp_bin(a3)])]), 1024),
        ("seq_len_12_full", mp_arr([
            mp_map([(mp_bin(a1), mp_arr([mp_u64(12), mp_str("technical")]))]),
            mp_arr([mp_arr([mp_arr([mp_arr([mp_u64(1), mp_u64(500)])]), mp_arr([]), mp_arr([])]), mp_u64(1)]),
            mp_f64(3.25),
            mp_arr([mp_u64(111), mp_u64(222)]),
            mp_bool(True),
            mp_bool(False),
            mp_arr([mp_u64(42), mp_bool(False)]),
            mp_u64(77),
            mp_str("2025-01-02T03:04:05.123"),
            mp_arr([mp_bin(a2), mp_bin(a1)]),
            mp_map([(mp_bin(a3), mp_arr([mp_bin(a4), mp_str("2025-06-07T08:09:10")]))]),
            mp_u64(555),
        ]), 1024),
        ("seq_len_13_extra_err", mp_arr([
            empty_uta, empty_mou, mp_nil(), mp_arr([mp_u64(5), mp_u64(100)]),
            mp_bool(False), mp_bool(True), mp_nil(), mp_u64(1000),
            mp_str("1970-01-01T00:00:00"), mp_arr([]), mp_map([]), mp_u64(1000), mp_u64(99),
        ]), 1024),

        # 4. Field 0: uta
        ("uta_map_sorted_and_types", mp_map([
            (mp_str("uta"), mp_map([
                (mp_bin(a1), mp_arr([mp_u64(100), mp_str("treasury")])),
                (mp_bin(a2), mp_arr([mp_u64(200), mp_str("technical")])),
            ])),
            (mp_str("mou"), empty_mou),
        ]), 1024),
        ("uta_enum_variants_all_forms", mp_map([
            (mp_str("uta"), mp_map([
                (mp_bin(a1), mp_arr([mp_u64(1), mp_u64(0)])),
                (mp_bin(a2), mp_arr([mp_u64(2), mp_u64(1)])),
                (mp_bin(a3), mp_arr([mp_u64(3), mp_map([(mp_str("treasury"), mp_nil())])])),
                (mp_bin(a4), mp_arr([mp_u64(4), mp_bin(b"technical")])),
            ])),
            (mp_str("mou"), empty_mou),
        ]), 1024),
        ("uta_seq_of_pairs", mp_map([
            (mp_str("uta"), mp_arr([mp_arr([mp_bin(a1), mp_arr([mp_u64(7), mp_str("technical")])])])),
            (mp_str("mou"), empty_mou),
        ]), 1024),
        ("uta_key_formats_hex_and_seq20", mp_map([
            (mp_str("uta"), mp_map([
                (mp_str("0x" + a1.hex()), mp_arr([mp_u64(1), mp_u64(0)])),
                (mp_str("0x" + a2.hex().upper()), mp_arr([mp_u64(2), mp_u64(1)])),
                (mp_str(a3.hex()), mp_arr([mp_u64(3), mp_u64(0)])),
                (mp_arr([mp_u64(i) for i in range(20)]), mp_arr([mp_u64(4), mp_u64(1)])),
            ])),
            (mp_str("mou"), empty_mou),
        ]), 1024),
        ("uta_n65_btreemap_transition", mp_map([
            (mp_str("uta"), mp_map(uta65_items)),
            (mp_str("mou"), empty_mou),
        ]), 1024),
        ("uta_dup_key_err", mp_map([
            (mp_str("uta"), mp_map([
                (mp_bin(a1), mp_arr([mp_u64(1), mp_str("technical")])),
                (mp_bin(a1), mp_arr([mp_u64(2), mp_str("treasury")])),
            ])),
            (mp_str("mou"), empty_mou),
        ]), 1024),
        ("uta_enum_bad_int_err", mp_map([
            (mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(7), mp_u64(2)]))])),
            (mp_str("mou"), empty_mou),
        ]), 1024),
        ("uta_enum_bad_str_err", mp_map([
            (mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(7), mp_str("other")]))])),
            (mp_str("mou"), empty_mou),
        ]), 1024),
        ("uta_tuple_len3_err", mp_map([
            (mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_u64(0), mp_u64(9)]))])),
            (mp_str("mou"), empty_mou),
        ]), 1024),
        ("uta_seq_pair_len1_err", mp_map([
            (mp_str("uta"), mp_arr([mp_arr([mp_bin(a1)])])),
            (mp_str("mou"), empty_mou),
        ]), 1024),
        ("uta_wrong_type_err", mp_map([(mp_str("uta"), mp_u64(5)), (mp_str("mou"), empty_mou)]), 1024),

        # 5. Field 1: mou (OracleUpdates)
        ("mou_full_buckets_and_px_legacy", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_map([
                (mp_str("u"), mp_arr([
                    mp_arr([mp_arr([mp_u64(1), mp_u64(101)]), mp_arr([mp_u64(2), mp_arr([mp_u64(202)])])]),
                    mp_arr([mp_arr([mp_u64(3), mp_arr([mp_u64(303), mp_map([(mp_str("ignored"), mp_u64(9))])])])]),
                    mp_arr([mp_arr([mp_u64(4), mp_u64((1 << 64) - 1)])]),
                ])),
                (mp_str("l"), mp_str("ReferenceOracle")),
                (mp_str("extra"), mp_bool(True)),
            ])),
        ]), 1024),
        ("mou_seq_form", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_arr([
                mp_arr([mp_arr([]), mp_arr([mp_arr([mp_u64(1), mp_u64(500)])]), mp_arr([])]),
                mp_u64(1),
            ])),
        ]), 1024),
        ("mou_int_and_bin_keys", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_map([
                (mp_u64(0), mp_arr([mp_arr([]), mp_arr([]), mp_arr([])])),
                (mp_bin(b"l"), mp_map([(mp_str("ReferenceOracle"), mp_nil())])),
            ])),
        ]), 1024),
        ("mou_px_zero_err", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_map([
                (mp_str("u"), mp_arr([mp_arr([mp_arr([mp_u64(1), mp_u64(0)])]), mp_arr([]), mp_arr([])])),
                (mp_str("l"), mp_str("Oracle")),
            ])),
        ]), 1024),
        ("mou_px_neg_err", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_map([
                (mp_str("u"), mp_arr([mp_arr([mp_arr([mp_u64(1), mp_i64(-1)])]), mp_arr([]), mp_arr([])])),
                (mp_str("l"), mp_str("Oracle")),
            ])),
        ]), 1024),
        ("mou_px_seq_empty_err", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_map([
                (mp_str("u"), mp_arr([mp_arr([mp_arr([mp_u64(1), mp_arr([])])]), mp_arr([]), mp_arr([])])),
                (mp_str("l"), mp_str("Oracle")),
            ])),
        ]), 1024),
        ("mou_px_seq_len3_err", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_map([
                (mp_str("u"), mp_arr([mp_arr([mp_arr([mp_u64(1), mp_arr([mp_u64(10), mp_u64(20), mp_u64(30)])])]), mp_arr([]), mp_arr([])])),
                (mp_str("l"), mp_str("Oracle")),
            ])),
        ]), 1024),
        ("mou_u_len2_err", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_map([
                (mp_str("u"), mp_arr([mp_arr([]), mp_arr([])])),
                (mp_str("l"), mp_str("Oracle")),
            ])),
        ]), 1024),
        ("mou_missing_l_err", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_map([(mp_str("u"), mp_arr([mp_arr([]), mp_arr([]), mp_arr([])]))])),
        ]), 1024),
        ("mou_dup_u_err", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_map([
                (mp_str("u"), mp_arr([mp_arr([]), mp_arr([]), mp_arr([])])),
                (mp_str("u"), mp_arr([mp_arr([]), mp_arr([]), mp_arr([])])),
                (mp_str("l"), mp_str("Oracle")),
            ])),
        ]), 1024),
        ("mou_seq_len3_err", mp_map([
            (mp_str("uta"), empty_uta),
            (mp_str("mou"), mp_arr([mp_arr([mp_arr([]), mp_arr([]), mp_arr([])]), mp_u64(0), mp_u64(9)])),
        ]), 1024),

        # 6. Field 2: sgd (Option<Duration>)
        ("sgd_nil", with_field("sgd", mp_nil()), 1024),
        ("sgd_pos_f64", with_field("sgd", mp_f64(1.5)), 1024),
        ("sgd_neg_zero", with_field("sgd", mp_f64_bits(1 << 63)), 1024),
        ("sgd_pos_subnorm", with_field("sgd", mp_f64_bits(1)), 1024),
        ("sgd_neg_subnorm_err", with_field("sgd", mp_f64_bits((1 << 63) | 1)), 1024),
        ("sgd_inf_err", with_field("sgd", mp_f64(float("inf"))), 1024),
        ("sgd_nan_err", with_field("sgd", mp_f64(float("nan"))), 1024),
        ("sgd_bool_err", with_field("sgd", mp_bool(True)), 1024),
        ("sgd_str_type_mismatch", with_field("sgd", mp_str("1.0")), 1024),

        # 7. Field 3: sog (BucketGuard)
        ("sog_map_and_unknown", with_field("sog", mp_map([(mp_str("last_bucket"), mp_u64(42)), (mp_str("extra"), mp_u64(9)), (mp_str("bucket_millis"), mp_u64(500))])), 1024),
        ("sog_seq_order", with_field("sog", mp_arr([mp_u64(111), mp_u64(222)])), 1024),
        ("sog_int_keys", with_field("sog", mp_map([(mp_u64(0), mp_u64(10)), (mp_u64(1), mp_u64(20))])), 1024),
        ("sog_bm_zero_err", with_field("sog", mp_map([(mp_str("last_bucket"), mp_u64(0)), (mp_str("bucket_millis"), mp_u64(0))])), 1024),
        ("sog_missing_bm_err", with_field("sog", mp_map([(mp_str("last_bucket"), mp_u64(5))])), 1024),
        ("sog_seq_len3_err", with_field("sog", mp_arr([mp_u64(1), mp_u64(2), mp_u64(3)])), 1024),

        # 8. Fields 4 & 5: tde / tce
        ("tde_tce_explicit_flipped", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("tde"), mp_bool(True)), (mp_str("tce"), mp_bool(False))]), 1024),
        ("tde_int_err", with_field("tde", mp_u64(1)), 1024),
        ("tde_str_type_mismatch", with_field("tde", mp_str("true")), 1024),
        ("tce_nil_err", with_field("tce", mp_nil()), 1024),

        # 9. Field 6: i
        ("i_nil", with_field("i", mp_nil()), 1024),
        ("i_some_false", with_field("i", mp_arr([mp_u64(123456789), mp_bool(False)])), 1024),
        ("i_len1_err", with_field("i", mp_arr([mp_u64(123)])), 1024),
        ("i_len3_err", with_field("i", mp_arr([mp_u64(123), mp_bool(True), mp_u64(0)])), 1024),
        ("i_elem0_neg_err", with_field("i", mp_arr([mp_i64(-1), mp_bool(True)])), 1024),

        # 10. Field 7: mtpt
        ("mtpt_signed_pos", with_field("mtpt", mp_i64(42)), 1024),
        ("mtpt_u64_max", with_field("mtpt", mp_u64((1 << 64) - 1)), 1024),
        ("mtpt_neg_err", with_field("mtpt", mp_i64(-1)), 1024),
        ("mtpt_str_type_mismatch", with_field("mtpt", mp_str("10")), 1024),

        # 11. Field 8: pmc (NaiveDateTime)
        ("pmc_leap_year_max_ns", with_field("pmc", mp_str("2024-02-29T23:59:59.999999999")), 1024),
        ("pmc_frac10_truncate", with_field("pmc", mp_str("2025-01-02T03:04:05.1234567899")), 1024),
        ("pmc_leap_second_frac", with_field("pmc", mp_str("2025-01-02T23:59:60.5")), 1024),
        ("pmc_tuesday_leap_2008", with_field("pmc", mp_str("2008-01-01T00:00:00")), 1024),
        ("pmc_tuesday_common_2019", with_field("pmc", mp_str("2019-01-01T00:00:00")), 1024),
        ("pmc_year_min_neg", with_field("pmc", mp_str("-262143-01-01T00:00:00")), 1024),
        ("pmc_year_max_pos", with_field("pmc", mp_str("+262142-12-31T23:59:59")), 1024),
        ("pmc_leap_bad_err", with_field("pmc", mp_str("2025-02-29T00:00:00")), 1024),
        ("pmc_tz_trailing_err", with_field("pmc", mp_str("2025-01-02T03:04:05+00:00")), 1024),
        ("pmc_lowercase_t_err", with_field("pmc", mp_str("2025-01-02t03:04:05")), 1024),
        ("pmc_trailing_dot_err", with_field("pmc", mp_str("2025-01-02T03:04:05.")), 1024),
        ("pmc_bad_utf8_err", with_field("pmc", b"\xA2\xFF\xFE"), 1024),
        ("pmc_seq_err", with_field("pmc", mp_arr([mp_str("2025-01-02T03:04:05")])), 1024),

        # 12. Field 9: sre (BTreeSet<User>) & H160 validation
        ("sre_dedup_sorted_15", with_field("sre", mp_arr([mp_bin(bytes([i] * 20)) for i in range(15, 0, -1)] + [mp_bin(bytes([5] * 20))])), 1024),
        ("sre_bin_19_err", with_field("sre", mp_arr([mp_bin(b"\x11" * 19)])), 1024),
        ("sre_hex_0X_err", with_field("sre", mp_arr([mp_str("0X" + "11" * 20)])), 1024),
        ("sre_hex_badchar_0x", with_field("sre", mp_arr([mp_str("0x0g" + "00" * 19)])), 1024),
        ("sre_hex_badchar_no0x", with_field("sre", mp_arr([mp_str("zz" + "00" * 19)])), 1024),
        ("sre_seq_21_err", with_field("sre", mp_arr([mp_arr([mp_u64(1)] * 21)])), 1024),
        ("sre_seq_256_err", with_field("sre", mp_arr([mp_arr([mp_u64(256)] + [mp_u64(0)] * 19)])), 1024),
        ("sre_trunc_bin_err", with_field("sre", mp_arr([b"\xC4\x14\x01\x02"])), 1024),
        ("sre_map_err", with_field("sre", mp_map([])), 1024),

        # 13. Field 10: vpv (Map<CValidator, PublisherVisorVersionReport>)
        ("vpv_mixed_some_none", with_field("vpv", mp_map([
            (mp_bin(a1), mp_map([(mp_str("time"), mp_str("2025-06-07T08:09:10")), (mp_str("extra"), mp_bool(True))])),
            (mp_bin(a2), mp_map([(mp_str("version"), mp_bin(a3)), (mp_str("time"), mp_str("2024-02-29T23:59:59.5"))])),
        ])), 1024),
        ("vpv_seq_and_int_keys", with_field("vpv", mp_arr([
            mp_arr([mp_bin(a1), mp_arr([mp_nil(), mp_str("2025-06-07T08:09:10")])]),
            mp_arr([mp_bin(a2), mp_map([(mp_u64(0), mp_bin(a4)), (mp_u64(1), mp_str("2025-01-02T03:04:05"))])]),
        ])), 1024),
        ("vpv_missing_time_err", with_field("vpv", mp_map([(mp_bin(a1), mp_map([(mp_str("version"), mp_nil())]))])), 1024),
        ("vpv_dup_key_err", with_field("vpv", mp_map([
            (mp_bin(a1), mp_map([(mp_str("time"), mp_str("2025-06-07T08:09:10"))])),
            (mp_bin(a1), mp_map([(mp_str("time"), mp_str("2025-06-07T08:09:11"))])),
        ])), 1024),
        ("vpv_dup_ver_err", with_field("vpv", mp_map([
            (mp_bin(a1), mp_map([(mp_str("version"), mp_nil()), (mp_str("version"), mp_nil()), (mp_str("time"), mp_str("2025-06-07T08:09:10"))])),
        ])), 1024),
        ("vpv_seq_len3_err", with_field("vpv", mp_map([
            (mp_bin(a1), mp_arr([mp_nil(), mp_str("2025-06-07T08:09:10"), mp_u64(1)])),
        ])), 1024),

        # 14. Field 11: aci (NonZeroU64)
        ("aci_signed_pos", with_field("aci", mp_i64(50)), 1024),
        ("aci_u64_max", with_field("aci", mp_u64((1 << 64) - 1)), 1024),
        ("aci_zero_err", with_field("aci", mp_u64(0)), 1024),
        ("aci_neg_err", with_field("aci", mp_i64(-5)), 1024),
        ("aci_str_type_mismatch", with_field("aci", mp_str("10")), 1024),

        # 15. Recursion depth limit
        ("depth_1_outer_err", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou)]), 1),
        ("depth_4_nested_unk_err", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("x"), mp_arr([mp_arr([mp_arr([])])]))]), 4),
        ("depth_5_nested_unk_ok", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou), (mp_str("x"), mp_arr([mp_arr([mp_arr([])])]))]), 5),

        # 16. Adversarial regressions (signed idents, unit enums, chrono 18-item grammar, H160, Ext depth, float fmt, unit Marker padding)
        ("map_i8_zero_key_err", mp_map([(mp_i64(0), empty_uta)]), 1024),
        ("map_i64_zero_key_err", mp_map([(struct.pack(">Bq", 0xD3, 0), empty_uta)]), 1024),
        ("uta_enum_i8_zero_err", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_i64(0)]))])), (mp_str("mou"), empty_mou)]), 1024),
        ("uta_enum_neg1_err", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_i64(-1)]))])), (mp_str("mou"), empty_mou)]), 1024),
        ("mou_l_i64_one_err", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), mp_map([(mp_str("u"), mp_arr([mp_arr([]), mp_arr([]), mp_arr([])])), (mp_str("l"), struct.pack(">Bq", 0xD3, 1))]))]), 1024),
        ("uta_enum_map0_err", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_map([])]))])), (mp_str("mou"), empty_mou)]), 1024),
        ("uta_enum_map2_err", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_map([(mp_str("technical"), mp_nil()), (mp_str("treasury"), mp_nil())])]))])), (mp_str("mou"), empty_mou)]), 1024),
        ("uta_enum_map_arr0_err", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_map([(mp_str("technical"), mp_arr([]))])]))])), (mp_str("mou"), empty_mou)]), 1024),
        ("uta_enum_map_int0_err", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_map([(mp_str("technical"), mp_u64(0))])]))])), (mp_str("mou"), empty_mou)]), 1024),
        ("uta_enum_bool_err", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_bool(True)]))])), (mp_str("mou"), empty_mou)]), 1024),
        ("uta_enum_nil_err", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_nil()]))])), (mp_str("mou"), empty_mou)]), 1024),
        ("uta_enum_seq_err", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_arr([])]))])), (mp_str("mou"), empty_mou)]), 1024),
        ("uta_enum_map_depth4_past_uta", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_map([(mp_str("technical"), mp_nil())])]))]))]), 4),
        ("uta_enum_seq_depth4_err", mp_map([(mp_str("uta"), mp_map([(mp_bin(a1), mp_arr([mp_u64(1), mp_arr([])]))]))]), 4),
        ("mou_l_bool_err", mp_map([(mp_str("uta"), empty_uta), (mp_str("mou"), mp_map([(mp_str("u"), mp_arr([mp_arr([]), mp_arr([]), mp_arr([])])), (mp_str("l"), mp_bool(False))]))]), 1024),
        ("pmc_yr3_short", with_field("pmc", mp_str("999-01-01T00:00:00")), 1024),
        ("pmc_yr1_single_digits", with_field("pmc", mp_str("0-1-1T0:0:0")), 1024),
        ("pmc_yr5_nosign_err", with_field("pmc", mp_str("20255-01-01T00:00:00")), 1024),
        ("pmc_ws_unicode_full", with_field("pmc", mp_str("\u00a02025 - 1 - 2 T 3 : 4 : 5.5\u2003")), 1024),
        ("pmc_ws_before_dot_err", with_field("pmc", mp_str("2025-01-01T00:00:00 .5")), 1024),
        ("pmc_ws_after_dot_err", with_field("pmc", mp_str("2025-01-01T00:00:00. 5")), 1024),
        ("pmc_m001_range_err", with_field("pmc", mp_str("2025-001-01T00:00:00")), 1024),
        ("pmc_feb30_trail_err", with_field("pmc", mp_str("2025-02-30T00:00:00xyz")), 1024),
        ("pmc_ws_after_sign_err", with_field("pmc", mp_str("- 1-01-01T00:00:00")), 1024),
        ("sre_seq_22_drain_err", with_field("sre", mp_arr([mp_arr([mp_u64(1)] * 22)])), 1024),
        ("sre_seq_22_bad_elem21_err", with_field("sre", mp_arr([mp_arr([mp_u64(1)] * 20 + [mp_u64(256), mp_u64(1)])])), 1024),
        ("sre_hex_nonascii_latin1_err", with_field("sre", mp_arr([mp_str("0x" + "00" * 19 + "é")])), 1024),
        ("ext_unk_depth2_err", mp_map([(mp_str("x"), b"\xD4\x01\xAA"), (mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou)]), 2),
        ("ext_pmc_depth2_err", mp_map([(mp_str("pmc"), b"\xD4\x01\xAA"), (mp_str("uta"), empty_uta), (mp_str("mou"), empty_mou)]), 2),
        ("ext_outer_depth1_err", b"\xD4\x01\xAA", 1),
        ("outer_f64_1e20_err", mp_f64(1e20), 1024),
        ("outer_f64_1e_neg10_err", mp_f64(1e-10), 1024),
        ("outer_f64_neg_zero_err", mp_f64(-0.0), 1024),
        ("outer_f64_inf_err", mp_f64(float("inf")), 1024),
        ("outer_f64_nan_err", mp_f64(float("nan")), 1024),
        ("tde_bin8_type_mismatch", with_field("tde", mp_bin(b"\x01\x02\x03\x04")), 1024),
    ]
    names = [c[0] for c in cases]
    require(len(names) == len(set(names)), "duplicate vector names")
    return cases


# ---------------------------------------------------------------------------
# Verification phases
# ---------------------------------------------------------------------------

def verify_static(blob: bytes, img: x.Image) -> None:
    got_sha = hashlib.sha256(blob).hexdigest()
    require(got_sha == TARGET_SHA256, f"node #115 SHA-256 mismatch: {got_sha}")
    print(f"binary: {TARGET_REL} sha256={got_sha} size={len(blob)}")

    for start, end, label in FDES:
        got = img.exact_fde(start)
        require(got == (start, end), f"FDE mismatch for {label}: got {got}, want {(start, end)}")
    print(f"fdes: {len(FDES)}/{len(FDES)} exact .eh_frame bounds verified (entry 0x{ENTRY:x}..0x{FDES[0][1]:x}, {FDES[0][1]-ENTRY} B)")

    # Verify default 1971-01-01T00:00:00 constant at 0x464984 (chrono NaiveDateTime)
    c_off = img.offset(0x464984)
    c_date, c_secs, c_nanos = struct.unpack_from("<III", blob, c_off)
    require((c_date, c_secs, c_nanos) == (0x00F6601B, 0, 0), f"unexpected 0x464984 constant: {(hex(c_date), c_secs, c_nanos)}")
    print(f"const_1971_01_01: va=0x464984 packed_date=0x{c_date:08x} secs={c_secs} nanos={c_nanos}")


def emulate_all(img: x.Image, cases: list[tuple[str, bytes, int]], poison_byte: int = 0) -> list[dict]:
    runner = Node115Runner(img)
    rows = []
    for name, payload, depth in cases:
        res = runner.run(payload, depth=depth, poison_byte=poison_byte)
        rows.append({
            "name": name,
            "depth": depth,
            "payload_hex": payload.hex(),
            **res,
        })
    return rows


def verify_elf_mutants(blob: bytes, cases_by_name: dict[str, tuple[bytes, int]], baseline_by_name: dict[str, dict]) -> None:
    for name, insn_va, orig_hex, patch_va, orig_byte, new_byte, probe_name, desc in ELF_MUTANTS:
        base_img = x.Image(blob)
        insn_off = base_img.offset(insn_va)
        orig_bytes = bytes.fromhex(orig_hex)
        actual_insn = blob[insn_off : insn_off + len(orig_bytes)]
        require(
            actual_insn == orig_bytes,
            f"{name}: instruction bytes at 0x{insn_va:x} mismatch: {actual_insn.hex()} != {orig_hex}",
        )
        patch_off = base_img.offset(patch_va)
        require(
            blob[patch_off] == orig_byte,
            f"{name}: byte at 0x{patch_va:x} is 0x{blob[patch_off]:02x}, expected 0x{orig_byte:02x}",
        )
        mut_blob = bytearray(blob)
        mut_blob[patch_off] = new_byte
        mut_runner = Node115Runner(x.Image(bytes(mut_blob)))
        payload, depth = cases_by_name[probe_name]
        mut_res = mut_runner.run(payload, depth=depth)
        base_res = {k: v for k, v in baseline_by_name[probe_name].items() if k not in ("name", "depth", "payload_hex")}
        require(mut_res != base_res, f"ELF mutant {name} was vacuous on {probe_name}")
        diff_keys = sorted(k for k in set(base_res) | set(mut_res) if base_res.get(k) != mut_res.get(k))
        print(f"elf_mutant {name:28s}: DETECTED on {probe_name} (va=0x{patch_va:x} {orig_byte:02x}->{new_byte:02x}, changed={diff_keys})")


def verify_rust_mutants() -> None:
    with tempfile.TemporaryDirectory(prefix="re004-i3908-rustmut-") as tmp:
        tmp_path = pathlib.Path(tmp)
        tmp_src = tmp_path / "src"
        tmp_src.mkdir(parents=True)
        for entry in (REPO_ROOT / "src").iterdir():
            if entry.name == "node115-assets":
                continue
            os.symlink(entry.resolve(), tmp_src / entry.name)

        crate_copy = tmp_src / "node115-assets"
        target_dir = tmp_path / "target"
        (crate_copy / "src").mkdir(parents=True)
        (crate_copy / "tests").mkdir(parents=True)

        shutil.copytree(CRATE_DIR / "src", crate_copy / "src", dirs_exist_ok=True)
        shutil.copy2(CRATE_DIR / "Cargo.toml", crate_copy / "Cargo.toml")
        shutil.copy2(CRATE_DIR / "Cargo.lock", crate_copy / "Cargo.lock")
        shutil.copy2(
            CRATE_DIR / "tests" / "exchange_misc_decoder_115.rs",
            crate_copy / "tests" / "exchange_misc_decoder_115.rs",
        )

        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["EXCHANGE_MISC_VECTORS_PATH"] = str(VECTORS_PATH.resolve())

        def run_test() -> subprocess.CompletedProcess:
            return subprocess.run(
                ["cargo", "test", "--offline", "--locked", "--test", "exchange_misc_decoder_115"],
                cwd=crate_copy,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

        clean = run_test()
        clean_out = clean.stdout + "\n" + clean.stderr
        require(
            clean.returncode == 0 and "test result: ok." in clean_out,
            f"unmutated Rust replay failed (rc={clean.returncode}):\n{clean_out}",
        )
        print("rust_baseline: ok (rc=0, test result: ok.)")

        target_rs = crate_copy / "src" / "exchange_misc.rs"
        orig_rs = target_rs.read_text(encoding="utf-8")
        for name, old, new in RUST_MUTANTS:
            require(orig_rs.count(old) == 1, f"Rust mutant {name} pattern count != 1")
            target_rs.write_text(orig_rs.replace(old, new, 1), encoding="utf-8")
            try:
                res = run_test()
            finally:
                target_rs.write_text(orig_rs, encoding="utf-8")
            combined = res.stdout + "\n" + res.stderr
            require(
                res.returncode == 101 and "test result: FAILED." in combined,
                f"Rust mutant {name} did not fail cleanly (rc={res.returncode}):\n{combined}",
            )
            print(f"rust_mutant {name:28s}: DETECTED (rc=101, test result: FAILED.)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--emit", action="store_true", help="emulate #115 and write vectors.jsonl")
    group.add_argument("--check", action="store_true", help="verify static anchors, vectors, ELF mutants, and Rust mutants")
    args = parser.parse_args()

    elf_path = REPO_ROOT / TARGET_REL
    require(elf_path.is_file(), f"missing target binary: {elf_path}")
    blob = elf_path.read_bytes()
    img = x.Image(blob)

    verify_static(blob, img)
    cases = build_cases()
    emulated = emulate_all(img, cases)
    ok_count = sum(1 for r in emulated if r["ok"])
    err_count = len(emulated) - ok_count

    if args.emit:
        text = "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in emulated)
        VECTORS_PATH.write_text(text, encoding="utf-8")
        print(f"emitted: {len(emulated)} vectors ({ok_count} ok, {err_count} err) -> {VECTORS_PATH.name}")
        return 0

    require(VECTORS_PATH.is_file(), f"missing committed vectors file: {VECTORS_PATH}")
    committed = [json.loads(line) for line in VECTORS_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    require(len(committed) == len(emulated), f"vector count mismatch: committed={len(committed)} emulated={len(emulated)}")
    for idx, (want, got) in enumerate(zip(committed, emulated)):
        require(want == got, f"vector #{idx} ({got['name']}) drifted:\n  want={want}\n  got ={got}")
    vec_sha = hashlib.sha256(VECTORS_PATH.read_bytes()).hexdigest()
    print(f"vectors: {len(emulated)}/{len(emulated)} exact #115 emulation match ({ok_count} ok, {err_count} err, sha256={vec_sha})")

    poisoned = emulate_all(img, cases, poison_byte=0xAA)
    for idx, (zero_row, aa_row) in enumerate(zip(emulated, poisoned)):
        require(zero_row == aa_row, f"OUT 0xAA poison divergence on #{idx} ({zero_row['name']}):\n  0x00={zero_row}\n  0xAA={aa_row}")
    print(f"out_poison: {len(poisoned)}/{len(poisoned)} vectors invariant under OUT=0xAA fill")

    cases_by_name = {name: (payload, depth) for name, payload, depth in cases}
    baseline_by_name = {row["name"]: row for row in emulated}
    verify_elf_mutants(blob, cases_by_name, baseline_by_name)
    verify_rust_mutants()
    print("status: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
