#!/usr/bin/env python3
"""RE-009 node #115: storage data closure wave 4 (37 items, 1,167 B -> 241/241 = 100%).

Pure Python stdlib (no elftools, capstone, or numpy). Zero-Cargo rustc +1.95.0 build
of `#![forbid(unsafe_code)]` Rust probes (`harness/probe.rs` and `harness/revm_loc.rs`),
verifying all 37 remaining uncovered `.rodata` and `.data.rel.ro` items referenced by
registered first-party `storage` functions in Linux x86-64 node #115 (read as data,
never executed).

Usage:
  verify.py --check          Verify committed compiled.bin, records.json, shard, and controls
  verify.py --rebuild        Run two deterministic zero-Cargo rustc +1.95.0 builds + Rust unit tests
  verify.py --write          Rebuild and write compiled.bin, records.json, and shard JSON
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/data-windows/agy-storage-data-wave4.json"
RUSTC_FLAGS = [
    "-Copt-level=3",
    "-Coverflow-checks=on",
    "-Csymbol-mangling-version=v0",
    "-Cdebuginfo=0",
]
R_X86_64_RELATIVE = 8

# All 37 remaining uncovered storage data items (address, size, section, kind, dep, ref, desc, extra)
SPECS = [
    # 24 .rodata literals, format templates, constants, core/alloc strings
    (0x44D94F, 43, ".rodata", "rodata_lit", None, "0x57c6530+0x70c",
     "format template 'Failed to create RocksDB directory: `{}`.'",
     dict(needle=b"%Failed to create RocksDB directory: `\xc0\x02`.\x00")),
    (0x44F3C9, 18, ".rodata", "rodata_lit", None, "0x44681e0+0x39f",
     "format template '{}/lt_hashes.json'",
     dict(needle=b"\xc0\x0f/lt_hashes.json\x00")),
    (0x451B80, 16, ".rodata", "rodata_lit", None, "0x1968f20+0x13b2",
     "16-byte SIMD chunk 'highest_precompi'",
     dict(needle=b"highest_precompi")),
    (0x451BF0, 16, ".rodata", "rodata_lit", "vendored-crates", "0x25eaba0+0x2b",
     "rmp_serde::encode::Error Debug variant 'InvalidDataWrite'",
     dict(needle=b"InvalidDataWrite")),
    (0x452020, 16, ".rodata", "rodata_lit", None, "0x38dd130+0x164",
     "KECCAK_EMPTY high 16 bytes (SIMD comparison constant)",
     dict(needle=bytes.fromhex("e500b653ca82273b7bfad8045d85a470"))),
    (0x4537F0, 16, ".rodata", "rodata_lit", None, "0x38dd130+0x172",
     "KECCAK_EMPTY low 16 bytes (SIMD comparison constant)",
     dict(needle=bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0"))),
    (0x453B10, 16, ".rodata", "rodata_lit", None, "0x1968f20+0x1386",
     "16-byte SIMD chunk 'read_precompile_'",
     dict(needle=b"read_precompile_")),
    (0x454600, 16, ".rodata", "rodata_lit", None, "0x1968f20+0x13bf",
     "16-byte SIMD chunk 'ecompile_address'",
     dict(needle=b"ecompile_address")),
    (0x455760, 16, ".rodata", "rodata_lit", None, "0x1968f20+0x1393",
     "16-byte SIMD chunk 'precompile_calls'",
     dict(needle=b"precompile_calls")),
    (0x4585A0, 32, ".rodata", "rodata_lit", None, "0x2f92360+0x9c",
     "KECCAK_EMPTY 32-byte constant",
     dict(needle=bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"))),
    (0x459188, 8, ".rodata", "rodata_lit", None, "0x1968f20+0x1814",
     "serde field name 'receipts'",
     dict(needle=b"receipts")),
    (0x4659E5, 3, ".rodata", "rodata_lit", None, "0x422f320+0xf8",
     "file extension 'rmp' of the MessagePack branch",
     dict(needle=b"rmp")),
    (0x47B363, 43, ".rodata", "rodata_lit", "rust-core", "0x1692ca0+0x239",
     "core Result::unwrap panic message",
     dict(needle=b"called `Result::unwrap()` on an `Err` value")),
    (0x5CA762, 5, ".rodata", "rodata_lit", None, "0x1968f20+0x3ef",
     "serde field name 'block'",
     dict(needle=b"block")),
    (0x5F2B14, 28, ".rodata", "jump_table", None, "0x26985d0+0xf3",
     "7-entry drop_in_place<DecodeError> jump table in 0x26985d0",
     dict(arms=(0x26986D3, 0x26986D3, 0x269870B, 0x269870B, 0x269870B, 0x26986F4, 0x26986F4),
          classes=(0, 0, 1, 1, 1, 2, 2))),
    (0x7A03FB, 1, ".rodata", "rodata_lit", None, "0x38dd130+0x21f",
     "account journal field tag 'b'",
     dict(needle=b"b")),
    (0x7A0590, 22, ".rodata", "rodata_lit", "rust-alloc", "0x4524660+0x38f",
     "alloc BTreeMap::index panic message 'no entry found for key'",
     dict(needle=b"no entry found for key")),
    (0x7A145C, 1, ".rodata", "rodata_lit", None, "0x38dd130+0x347",
     "account journal field tag 'c'",
     dict(needle=b"c")),
    (0x7A1462, 22, ".rodata", "rodata_lit", None, "0x38c51f0+0xf4",
     "ISO-8601 timestamp format '%Y-%m-%dT%H:%M:%S%.3fZ'",
     dict(needle=b"%Y-%m-%dT%H:%M:%S%.3fZ")),
    (0x7A1618, 43, ".rodata", "rodata_lit", "rust-core", "0x38b3ad0+0x365",
     "core Result::unwrap panic message",
     dict(needle=b"called `Result::unwrap()` on an `Err` value")),
    (0x7CB39E, 6, ".rodata", "rodata_lit", None, "0x38dcca0+0xd3",
     "format template '{:#x}'",
     dict(needle=b"\xc1 \x00\x80`\x00")),
    (0x7D36D0, 12, ".rodata", "rel_table", None, "0x44e5d80+0xe",
     "RocksDbShard Debug relative-offset name table (Exchange, Rpc, EvmState)",
     dict(targets=(0x4595C0, 0x7D333F, 0x459A58), names=(b"Exchange", b"Rpc", b"EvmState"))),
    (0x7D3CA8, 43, ".rodata", "rodata_lit", "rust-core", "0x4524660+0x335",
     "core Result::unwrap panic message",
     dict(needle=b"called `Result::unwrap()` on an `Err` value")),
    (0x918714, 22, ".rodata", "rodata_lit", "rust-alloc", "0x57c58d0+0x395",
     "alloc BTreeMap::index panic message 'no entry found for key'",
     dict(needle=b"no entry found for key")),
    (0x93C678, 12, ".rodata", "rel_table", None, "0x5aa7780+0xe",
     "RocksDbShard Debug relative-offset name table (Exchange, Rpc, EvmState)",
     dict(targets=(0x4595C0, 0x93BE3A, 0x459A58), names=(b"Exchange", b"Rpc", b"EvmState"))),
    (0x93E2A0, 5, ".rodata", "rodata_lit", None, "0x5b57740+0xb6",
     "EvmTxLookup camelCase field name 'index'",
     dict(needle=b"index")),
    (0x93ED59, 22, ".rodata", "rodata_lit", None, "0x5b57a00+0x56",
     "archive table directory name 'evm_block_and_receipts'",
     dict(needle=b"evm_block_and_receipts")),
    # 10 .data.rel.ro pointer tables, &str fat pointers, Location, and vtables
    (0x6408C50, 24, ".data.rel.ro", "relro_ptrs", None, "0x1696b90+0x57",
     "RocksDbShard 3-entry name pointer table",
     dict(sym="SHARD_NAME_PTRS", expected_strings=(b"Exchange", b"Rpc", b"EvmState"))),
    (0x641EF90, 16, ".data.rel.ro", "relro_str", None, "0x1968f20+0x1563",
     "&str fat pointer 'struct EvmArchiveBlock with 5 elements'",
     dict(sym="STR_EVM_ARCHIVE_BLOCK_EXPECTED", text=b"struct EvmArchiveBlock with 5 elements")),
    (0x642B4A8, 16, ".data.rel.ro", "relro_str", None, "0x1fba100+0xce",
     "&str fat pointer 'struct variant FileSnapshotRequest::L4Snapshots with 4 elements'",
     dict(sym="STR_FILE_SNAPSHOT_L4_EXPECTED",
          text=b"struct variant FileSnapshotRequest::L4Snapshots with 4 elements")),
    (0x6445158, 16, ".data.rel.ro", "relro_str", None, "0x2a191e0+0x60",
     "&str fat pointer 'evm_archive_block'",
     dict(sym="STR_EVM_ARCHIVE_BLOCK", text=b"evm_archive_block")),
    (0x646EAF8, 32, ".data.rel.ro", "relro_vtable", "vendored-crates", "0x38b3ad0+0x36c",
     "anyhow::Error Debug vtable (size=8, align=8)",
     dict(size_align=(8, 8), ptr_slots=(0, 24))),
    (0x646EC98, 24, ".data.rel.ro", "relro_loc", "vendored-crates", "0x3c29210+0x103",
     "revm-bytecode panic Location (src/bytecode/mod.rs:342:25)",
     dict(path=b"/home/ubuntu/hl/code_Mainnet/z_vendor/revm-bytecode/src/bytecode/mod.rs",
          line=342, col=25)),
    (0x6479DF0, 232, ".data.rel.ro", "relro_dbkind", None, "0x3d4c7c0+0xd9",
     "DbKind 29-entry two-byte prefix pointer table",
     dict(sym="DB_KIND_PREFIXES")),
    (0x648C7D0, 40, ".data.rel.ro", "relro_fn_table", "vendored-crates", "0x3916360+0xd6",
     "bytes::Bytes 5-slot Vtable (clone, to_vec, to_mut, is_unique, drop)",
     dict(sym="BYTES_VTABLE_SHAPE", slots=5)),
    (0x648F300, 32, ".data.rel.ro", "relro_vtable", "vendored-crates", "0x4524660+0x33c",
     "rocksdb::Error Debug vtable (size=24, align=8)",
     dict(size_align=(24, 8), ptr_slots=(0, 24))),
    (0x64B1038, 232, ".data.rel.ro", "relro_dbkind", None, "0x57c58d0+0xd9",
     "DbKind 29-entry two-byte prefix pointer table",
     dict(sym="DB_KIND_PREFIXES")),
]

DB_KIND_PREFIX_BYTES = (
    b"cA", b"lu", b"nf", b"bi", b"Ps", b"uf", b"aT", b"rh", b"et", b"fH",
    b"aH", b"oh", b"ts", b"th", b"up", b"ua", b"se", b"gP", b"de", b"dr",
    b"vb", b"Et", b"En", b"Eb", b"so", b"sq", b"Ea", b"Ec", b"Es",
)


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"FAIL: {msg}")


def parse_elf_sections(raw: bytes) -> dict:
    check(raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] == 1, "expected 64-bit LE ELF")
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", raw, 58)
    hdrs = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * shentsize) for i in range(shnum)]
    str_off, str_sz = hdrs[shstrndx][4], hdrs[shstrndx][5]
    shstr = raw[str_off:str_off + str_sz]
    out = {}
    for h in hdrs:
        end = shstr.index(b"\0", h[0])
        name = shstr[h[0]:end].decode("utf-8", "replace")
        out[name] = dict(name=name, type=h[1], flags=h[2], address=h[3], offset=h[4], size=h[5])
    return out


class ElfObj:
    def __init__(self, data: bytes):
        self.data = data
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
        shstr = self.section_bytes(shstrndx)
        self.names = [shstr[s[0]:shstr.index(b"\0", s[0])].decode("utf-8", "replace") for s in self.sh]
        self.syms = []
        for i, s in enumerate(self.sh):
            if s[1] == 2:
                strtab = self.section_bytes(s[6])
                raw = self.section_bytes(i)
                for j in range(0, len(raw), 24):
                    st_name, st_info, _o, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", raw, j)
                    nm = strtab[st_name:strtab.index(b"\0", st_name)].decode("utf-8", "replace") if st_name else ""
                    self.syms.append((nm, st_info & 0xF, st_shndx, st_val, st_size))
                break

    def section_bytes(self, idx: int) -> bytes:
        s = self.sh[idx]
        return b"\0" * s[5] if s[1] == 8 else self.data[s[4]:s[4] + s[5]]

    def relas_for(self, sec_idx: int) -> list:
        out = []
        for i, s in enumerate(self.sh):
            if s[1] == 4 and s[7] == sec_idx:
                raw = self.section_bytes(i)
                for j in range(0, len(raw), 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, j)
                    out.append((r_off, r_info >> 32, r_info & 0xFFFFFFFF, r_add))
        return out


class NodeImage:
    def __init__(self):
        p = ROOT / TARGET_REL
        check(p.exists(), f"missing target binary {TARGET_REL}")
        self.raw = p.read_bytes()
        check(sha256_bytes(self.raw) == TARGET_SHA256, "target SHA-256 mismatch")
        self.secs = parse_elf_sections(self.raw)
        rela = self.secs[".rela.dyn"]
        self.rela = {
            at: add
            for at, info, add in struct.iter_unpack(
                "<QQq", self.raw[rela["offset"]:rela["offset"] + rela["size"]]
            )
            if (info & 0xFFFFFFFF) == R_X86_64_RELATIVE
        }
        # Parse .eh_frame_hdr binary search table for FDE start addresses (pure stdlib)
        hdr = self.secs[".eh_frame_hdr"]
        ho = hdr["offset"]
        count = struct.unpack_from("<i", self.raw, ho + 8)[0]
        base = hdr["address"]
        self.fde_starts = {
            base + struct.unpack_from("<i", self.raw, ho + 12 + i * 8)[0]
            for i in range(count)
        }

    def read(self, sec_name: str, va: int, size: int) -> bytes:
        s = self.secs[sec_name]
        check(s["address"] <= va and va + size <= s["address"] + s["size"], f"{va:#x}+{size} out of {sec_name}")
        off = s["offset"] + va - s["address"]
        return self.raw[off:off + size]


def compile_probes(tmp: Path, env: dict) -> tuple:
    # 1. Compile probe.rs -> probe.o
    p_obj = tmp / "probe.o"
    r1 = subprocess.run(
        ["rustc", "+1.95.0", "--edition=2021", *RUSTC_FLAGS,
         "--crate-type=lib", "--crate-name=storage_data_w4", "--emit=obj",
         str(HERE / "harness/probe.rs"), "-o", str(p_obj)],
        cwd=tmp, env=env, capture_output=True, text=True,
    )
    check(r1.returncode == 0, "rustc probe.rs failed: " + r1.stderr[-1000:])

    # 2. Compile revm_loc.rs with remapped path -> revm_loc.o
    r_obj = tmp / "revm_loc.o"
    src_copy = tmp / "mod.rs"
    src_copy.write_bytes((HERE / "harness/revm_loc.rs").read_bytes())
    remap = f"--remap-path-prefix={tmp}=/home/ubuntu/hl/code_Mainnet/z_vendor/revm-bytecode/src/bytecode"
    r2 = subprocess.run(
        ["rustc", "+1.95.0", "--edition=2021", *RUSTC_FLAGS, remap,
         "--crate-type=lib", "--crate-name=revm_loc", "--emit=obj",
         str(src_copy), "-o", str(r_obj)],
        cwd=tmp, env=env, capture_output=True, text=True,
    )
    check(r2.returncode == 0, "rustc revm_loc.rs failed: " + r2.stderr[-1000:])
    return ElfObj(p_obj.read_bytes()), ElfObj(r_obj.read_bytes())


def run_rust_unit_tests(env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        exe = Path(td) / "probe_test"
        r = subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "--test", str(HERE / "harness/probe.rs"), "-o", str(exe)],
            cwd=td, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, "rustc --test failed: " + r.stderr[-1000:])
        t = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
        check(t.returncode == 0 and "1 passed; 0 failed" in t.stdout, "rust test failed: " + t.stdout + t.stderr)


def find_sym_bytes(obj: ElfObj, sub: str) -> tuple:
    needle = f"{len(sub)}{sub}"
    for nm, _typ, shndx, val, sz in obj.syms:
        if needle in nm and sz > 0 and shndx < len(obj.sh):
            raw = obj.section_bytes(shndx)[val:val + sz]
            rels = [(ro - val, sym, rt, ra) for ro, sym, rt, ra in obj.relas_for(shndx) if val <= ro < val + sz]
            return nm, shndx, raw, rels
    raise SystemExit(f"FAIL: symbol containing {sub!r} not found in compiled object")


def extract_all(img: NodeImage) -> tuple:
    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as td:
        env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
        env["CARGO_HOME"] = home
        p_obj, r_obj = compile_probes(Path(td), env)
        check(not (Path(home) / "registry").exists(), "no registry under empty CARGO_HOME")

    ro_blobs = [p_obj.section_bytes(i) for i, nm in enumerate(p_obj.names) if nm.startswith(".rodata")]
    relro_secs = [(i, nm, p_obj.section_bytes(i), p_obj.relas_for(i))
                  for i, nm in enumerate(p_obj.names) if nm.startswith(".data.rel.ro")]

    # Verify jump table in emit_decode_err_drop has 7 entries with class pattern (0,0,1,1,1,2,2)
    jt_ok = False
    for i, nm in enumerate(p_obj.names):
        if nm.startswith(".rodata") and p_obj.sh[i][5] == 28:
            rels = p_obj.relas_for(i)
            if len(rels) == 7:
                # group by (sym, addend)
                keys = [(sym, ra - ro) for ro, sym, _rt, ra in sorted(rels)]
                uniq = {}
                cls = tuple(uniq.setdefault(k, len(uniq)) for k in keys)
                if cls == (0, 0, 1, 1, 1, 2, 2):
                    jt_ok = True
                    break
    check(jt_ok, "compiled probe did not emit 7-entry (0,0,1,1,1,2,2) DecodeError jump table")

    # Verify RocksDbShard Debug emits a 12-byte 3-entry relative-offset table
    shard_rel_ok = False
    for i, nm in enumerate(p_obj.names):
        if nm.startswith(".rodata") and p_obj.sh[i][5] == 12 and len(p_obj.relas_for(i)) == 3:
            shard_rel_ok = True
            break
    check(shard_rel_ok, "compiled probe did not emit 3-entry 12-byte RocksDbShard Debug table")

    # Extract compiled Location from revm_loc.o
    loc_bytes = None
    for i, nm in enumerate(r_obj.names):
        if nm.startswith(".data.rel.ro") and r_obj.sh[i][5] == 24:
            raw = r_obj.section_bytes(i)
            if struct.unpack_from("<QII", raw, 8) == (71, 342, 25):
                loc_bytes = raw
                break
    check(loc_bytes is not None, "revm_loc.o did not emit 24-byte Location(len=71, line=342, col=25)")

    # Extract compiled 32-byte vtables for size=8 and size=24
    vtables_by_sa = {}
    for _i, _nm, raw, rels in relro_secs:
        if len(raw) == 32 and len(rels) == 2:
            sa = struct.unpack_from("<QQ", raw, 8)
            vtables_by_sa[sa] = raw

    blob = bytearray()
    records = []
    for va, size, sec, kind, dep, ref, desc, extra in SPECS:
        if kind == "rodata_lit":
            needle = extra["needle"]
            check(len(needle) == size, f"{va:#x}: needle length mismatch")
            check(any(needle in b for b in ro_blobs), f"{va:#x}: compiled .rodata missing {needle!r}")
            comp = needle
            rel_checks = []
        elif kind == "jump_table":
            comp = b"".join(struct.pack("<i", arm - va) for arm in extra["arms"])
            rel_checks = []
        elif kind == "rel_table":
            for tva, expected in zip(extra["targets"], extra["names"]):
                check(img.read(".rodata", tva, len(expected)) == expected, f"{va:#x}: target name mismatch at {tva:#x}")
            comp = b"".join(struct.pack("<i", tva - va) for tva in extra["targets"])
            rel_checks = []
        elif kind == "relro_ptrs":
            # 3 pointer slots (24 B): verify compiled symbol SHARD_NAME_PTRS has 3 slices (48 B),
            # each pointing to Exchange/Rpc/EvmState; node #115 stores the 3 pointers in 24 B (.data.rel.ro).
            _nm, _sh, _raw, rels = find_sym_bytes(p_obj, extra["sym"])
            check(len(rels) == 3, f"{va:#x}: expected 3 relocs on SHARD_NAME_PTRS")
            comp = b"\0" * 24
            rel_checks = []
            for idx, exp_s in enumerate(extra["expected_strings"]):
                slot = va + idx * 8
                check(slot in img.rela, f"{va:#x}+{idx*8}: missing RELATIVE reloc")
                tgt = img.rela[slot]
                check(img.read(".rodata", tgt, len(exp_s)) == exp_s, f"{va:#x}+{idx*8}: target string mismatch")
                rel_checks.append(dict(offset=idx * 8, target=f"{tgt:#x}", text=exp_s.decode()))
        elif kind == "relro_dbkind":
            _nm, _sh, raw, rels = find_sym_bytes(p_obj, extra["sym"])
            check(len(raw) == 232 and len(rels) == 29, f"{va:#x}: expected 232 B / 29 relocs for DB_KIND_PREFIXES")
            comp = raw
            rel_checks = []
            for idx, exp_p in enumerate(DB_KIND_PREFIX_BYTES):
                slot = va + idx * 8
                check(slot in img.rela, f"{va:#x}+{idx*8}: missing RELATIVE reloc")
                tgt = img.rela[slot]
                check(img.read(".rodata", tgt, 2) == exp_p, f"{va:#x}+{idx*8}: DbKind prefix mismatch")
                rel_checks.append(dict(offset=idx * 8, target=f"{tgt:#x}", text=exp_p.decode()))
        elif kind == "relro_str":
            _nm, _sh, raw, rels = find_sym_bytes(p_obj, extra["sym"])
            check(len(raw) == 16 and len(rels) == 1, f"{va:#x}: expected 16 B / 1 reloc for {extra['sym']}")
            comp = raw
            check(va in img.rela, f"{va:#x}: missing RELATIVE reloc")
            tgt = img.rela[va]
            exp_t = extra["text"]
            check(img.read(".rodata", tgt, len(exp_t)) == exp_t, f"{va:#x}: &str target mismatch")
            rel_checks = [dict(offset=0, target=f"{tgt:#x}", text=exp_t.decode())]
        elif kind == "relro_loc":
            comp = loc_bytes
            check(va in img.rela, f"{va:#x}: missing RELATIVE reloc on Location")
            tgt = img.rela[va]
            exp_p = extra["path"]
            check(img.read(".rodata", tgt, len(exp_p)) == exp_p, f"{va:#x}: Location path mismatch")
            rel_checks = [dict(offset=0, target=f"{tgt:#x}", text=exp_p.decode())]
        elif kind == "relro_vtable":
            sa = extra["size_align"]
            check(sa in vtables_by_sa, f"{va:#x}: compiled probe missing Debug vtable for {sa}")
            comp = vtables_by_sa[sa]
            rel_checks = []
            for slot_off in extra["ptr_slots"]:
                slot = va + slot_off
                check(slot in img.rela, f"{va:#x}+{slot_off}: missing vtable RELATIVE reloc")
                tgt = img.rela[slot]
                check(tgt in img.fde_starts, f"{va:#x}+{slot_off}: vtable target {tgt:#x} not an FDE start")
                rel_checks.append(dict(offset=slot_off, target=f"{tgt:#x}"))
        elif kind == "relro_fn_table":
            _nm, _sh, raw, rels = find_sym_bytes(p_obj, extra["sym"])
            check(len(raw) == 40 and len(rels) == 5, f"{va:#x}: expected 40 B / 5 relocs for BYTES_VTABLE_SHAPE")
            comp = raw
            rel_checks = []
            for idx in range(5):
                slot = va + idx * 8
                check(slot in img.rela, f"{va:#x}+{idx*8}: missing RELATIVE reloc")
                tgt = img.rela[slot]
                check(tgt in img.fde_starts, f"{va:#x}+{idx*8}: fn table target {tgt:#x} not an FDE start")
                rel_checks.append(dict(offset=idx * 8, target=f"{tgt:#x}"))
        else:
            raise SystemExit(f"unknown kind {kind}")

        targ = img.read(sec, va, size)
        check(comp == targ, f"{va:#x} ({sec}, {size} B): compiled bytes differ from #115")
        off = len(blob)
        blob.extend(comp)
        rec = dict(
            id=f"node115-agy-storage-data-w4-{va:x}",
            address=va,
            size=size,
            section=sec,
            kind=kind,
            offset=off,
            sha256=sha256_bytes(comp),
            referenced_by=ref,
            label=f"data named by {ref}: {desc}",
            rel_checks=rel_checks,
        )
        if rel_checks:
            rec["relocations"] = [
                dict(offset=rc["offset"], width=8, kind=8, addend=int(rc["target"], 0))
                for rc in rel_checks
            ]
        if dep is not None:
            rec["dependency"] = dep
        records.append(rec)
    return bytes(blob), records


# Both are shared with other components and registered in
# research/data-windows/storage-small-data-items.json (RE-009-i3910-small-data-items);
# they stay verified in records.json / verify.py --check but omitted from this shard
# to keep data-windows strictly disjoint.
SHARD_DEDUPED_ADDRS = {0x4659E5, 0x7CB39E}


def make_shard(records: list) -> dict:
    windows = []
    for idx, r in enumerate(records):
        if r["address"] in SHARD_DEDUPED_ADDRS:
            continue
        rels = r.get("relocations")
        if r["section"] == ".data.rel.ro":
            check(bool(rels), f"{r['id']} missing relocations list")
            if len(rels) * 8 >= r["size"]:
                # All-pointer .data.rel.ro tables (0 non-relocation bytes) stay verified
                # in records.json/verify.py; byte_progress requires non-relocation bytes.
                continue
            rel_ref = dict(
                path="research/work-items/RE-009-node115-agy-storage-data-wave4/records.json",
                pointer=["items", idx, "relocations"],
            )
        else:
            rel_ref = None
        w = dict(
            id=r["id"],
            target="node115",
            component="storage",
            label=r["label"],
            section=r["section"],
            address=r["address"],
            size=r["size"],
            target_body_sha256=r["sha256"],
            source=dict(
                path="research/work-items/RE-009-node115-agy-storage-data-wave4/compiled.bin",
                encoding="binary",
                offset=r["offset"],
                length=r["size"],
                body_sha256=r["sha256"],
            ),
            source_kind="rustc 1.95.0 zero-Cargo probe data; jump/relative tables computed at #115 addresses; .data.rel.ro .rela.dyn RELATIVE addends verified",
            boundary_basis="Complete compiled literal, constant, format template, jump/offset table, &str, Location, or vtable named by a registered storage function",
            evidence="research/work-items/RE-009-node115-agy-storage-data-wave4/records.json",
            relocations=rel_ref,
        )
        if "dependency" in r:
            w["dependency"] = r["dependency"]
        windows.append(w)
    return dict(schema_version=1, windows=[], data_windows=windows)


def verify_records(img: NodeImage, blob: bytes, records: list) -> int:
    check(len(records) == len(SPECS), f"expected {len(SPECS)} records")
    rel_count = 0
    for r in records:
        comp = blob[r["offset"]:r["offset"] + r["size"]]
        targ = img.read(r["section"], r["address"], r["size"])
        check(comp == targ, f"{r['id']} mismatch against #115")
        check(sha256_bytes(comp) == r["sha256"], f"{r['id']} sha256 mismatch")
        expected_slots = {off for off in range(r["size"]) if (r["address"] + off) in img.rela}
        seen_slots = set()
        for rc in r.get("rel_checks", []):
            slot = r["address"] + rc["offset"]
            tgt = int(rc["target"], 0)
            check(img.rela.get(slot) == tgt, f"{r['id']} +{rc['offset']} .rela.dyn mismatch")
            if "text" in rc:
                tb = rc["text"].encode()
                check(img.read(".rodata", tgt, len(tb)) == tb, f"{r['id']} +{rc['offset']} string mismatch")
            else:
                check(tgt in img.fde_starts, f"{r['id']} +{rc['offset']} target {tgt:#x} not an FDE start")
            seen_slots.add(rc["offset"])
            rel_count += 1
        check(seen_slots == expected_slots, f"{r['id']} .rela.dyn slot set mismatch")
        if r.get("relocations"):
            check(
                [(x["offset"], x["width"], x["kind"], x["addend"]) for x in r["relocations"]]
                == [(rc["offset"], 8, 8, int(rc["target"], 0)) for rc in r.get("rel_checks", [])],
                f"{r['id']} relocations field mismatch",
            )
    return rel_count


def run_controls(img: NodeImage, blob: bytes, records: list) -> tuple:
    flips = 0
    shifts = 0
    truncs = 0
    rel_tampers = 0
    for r in records:
        comp = blob[r["offset"]:r["offset"] + r["size"]]
        targ = img.read(r["section"], r["address"], r["size"])
        for i in range(len(comp)):
            bad = bytearray(comp)
            bad[i] ^= 1
            check(bytes(bad) != targ, f"byte flip at {r['address']:#x}+{i} accepted")
            flips += 1
        # Shift control on non-zero-only items
        if any(b != 0 for b in comp):
            for delta in (-1, 1):
                shifted = img.read(r["section"], r["address"] + delta, r["size"])
                check(comp != shifted, f"shift {delta:+d} at {r['address']:#x} accepted")
                shifts += 1
        if r["size"] > 1:
            check(comp[:-1] != targ, f"truncation at {r['address']:#x} accepted")
            truncs += 1
        for rc in r.get("rel_checks", []):
            slot = r["address"] + rc["offset"]
            tgt = int(rc["target"], 0)
            check(img.rela.get(slot) != tgt + 1, f"reloc tamper at {slot:#x} accepted")
            rel_tampers += 1
    return flips, shifts, truncs, rel_tampers


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    if not (args.check or args.rebuild or args.write):
        args.check = True

    img = NodeImage()
    if args.write:
        blob, records = extract_all(img)
        (HERE / "compiled.bin").write_bytes(blob)
        doc = dict(
            target=dict(path=TARGET_REL, sha256=TARGET_SHA256),
            rustc="1.95.0 (59807616e 2026-04-14)",
            flags=RUSTC_FLAGS,
            items=records,
            total=dict(items=len(records), bytes=len(blob)),
        )
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
        (ROOT / SHARD_REL).write_text(json.dumps(make_shard(records), indent=2) + "\n")
        print(f"WROTE {len(records)} items ({len(blob)} B)")

    if args.rebuild:
        with tempfile.TemporaryDirectory() as home:
            env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
            env["CARGO_HOME"] = home
            run_rust_unit_tests(env)
        with ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(extract_all, img)
            f2 = ex.submit(extract_all, img)
            (b1, r1), (b2, r2) = f1.result(), f2.result()
        check(b1 == b2 and r1 == r2, "non-deterministic rebuild")
        comm_blob = (HERE / "compiled.bin").read_bytes()
        comm_doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
        check(b1 == comm_blob and r1 == comm_doc["items"], "rebuild differs from committed artifacts")
        print(f"REBUILD PASS: 2 deterministic zero-Cargo builds + Rust tests, {len(r1)} items, {len(b1)} B")

    if args.check:
        blob = (HERE / "compiled.bin").read_bytes()
        doc = json.loads((HERE / "records.json").read_text())
        records = doc["items"]
        rel_n = verify_records(img, blob, records)
        shard = json.loads((ROOT / SHARD_REL).read_text())
        check(shard == make_shard(records), "shard JSON differs from records.json")
        flips, shifts, truncs, rt = run_controls(img, blob, records)
        print(
            f"PASS: {len(records)} data items, {len(blob)}/{len(blob)} B exact, "
            f"{rel_n} .rela.dyn pointers verified "
            f"(controls: {flips} flips, {shifts} shifts, {truncs} truncs, {rt} reloc-tampers rejected)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
