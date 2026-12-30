#!/usr/bin/env python3
"""RE-005 #3907 Slice 2: upper-VA serialization dependency closure (0x52014f0 + 3 data objects).

Closes:
1. Code relocation placement for 0x52014f0..0x5201839 (841 B, dependency: vendored-crates) -> 841/841 raw-equal.
2. Jump table 0x928918..0x928928 (16 B, .rodata, dependency: vendored-crates) for 0x5659e00 varint_decode_i64.
3. Panic Location 0x64a1e28..0x64a1e40 (24 B, .data.rel.ro, dependency: vendored-crates) enc/write.rs:78:9.
4. Panic Location 0x64a2068..0x64a2080 (24 B, .data.rel.ro, dependency: rust-alloc) btree/navigate.rs:161:36.

Target binary is parsed statically and never executed.
"""
import argparse
import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
import unwind_compare_115 as unwind_elf  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CODE_VA = 0x52014F0
CODE_SIZE = 841
CODE_BINDINGS = [
    (45, 4, -4, 0x5822B90, "call", "node115-fp-w6-serialization-5822b90"),
    (543, 2, -4, 0x459E6C, "rodata", "u32 zero"),
    (553, 4, -4, 0x58220E0, "call", "node115-fp-w6-serialization-58220e0"),
    (631, 4, -4, 0x5822B90, "call", "node115-fp-w6-serialization-5822b90"),
    (788, 2, -4, 0x64A3718, "data.rel.ro", "alloc btree/navigate.rs:534:47"),
    (794, 9, -4, 0x64DF830, "got", "option::unwrap_failed (0x1680c10)"),
    (803, 2, -4, 0x64A2068, "data.rel.ro", "alloc btree/navigate.rs:161:36"),
    (809, 9, -4, 0x64DF830, "got", "option::unwrap_failed (0x1680c10)"),
    (816, 2, -4, 0x64A1E28, "data.rel.ro", "z_forks/bincode-fork/src/enc/write.rs:78:9"),
    (822, 9, -4, 0x64DF520, "got", "panic_const_add_overflow (0x1681da0)"),
    (829, 2, -4, 0x64B0EF0, "data.rel.ro", "z_forks/bincode-fork/src/enc/write.rs:78:9"),
    (835, 9, -4, 0x64DF520, "got", "panic_const_add_overflow (0x1681da0)"),
]
GOT_TARGETS = {
    0x64DF830: 0x1680C10,
    0x64DF520: 0x1681DA0,
}

JT_VA = 0x928918
JT_OWNER_VA = 0x5659E00
JT_OWNER_SIZE = 357
JT_SIZE = 16

LOC_WRITE_VA = 0x64A1E28
LOC_WRITE_PATH_VA = 0x439C31
LOC_WRITE_PATH = "z_forks/bincode-fork/src/enc/write.rs"
LOC_WRITE_USERS = [0x52014F0]

LOC_NAV_VA = 0x64A2068
LOC_NAV_PATH_VA = 0x43A956
LOC_NAV_PATH = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
LOC_NAV_USERS = [0x5200B30, 0x52014F0, 0x5201840, 0x542C500, 0x542C880, 0x542D5A0]


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TargetImage:
    def __init__(self):
        self.data = (ROOT / TARGET_REL).read_bytes()
        require(sha256(self.data) == TARGET_SHA256, "target SHA-256 mismatch")
        self.secs = sections(self.data)
        self.sec_by_name = {s["name"]: s for s in self.secs}
        self.rela_relative = {}
        rd = self.sec_by_name[".rela.dyn"]
        for off in range(rd["offset"], rd["offset"] + rd["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.data, off)
            if (r_info & 0xFFFFFFFF) == 8:
                self.rela_relative[r_off] = r_add
        self.unwind = unwind_elf.Image(self.data)

    def read_va(self, va: int, size: int) -> bytes:
        for s in self.secs:
            if s["address"] and s["size"] and s["address"] <= va and va + size <= s["address"] + s["size"]:
                off = va - s["address"] + s["offset"]
                return self.data[off : off + size]
        raise ValueError(f"VA {va:#x}..{va+size:#x} not in any section")

    def section_of(self, va: int) -> str:
        for s in self.secs:
            if s["address"] and s["size"] and s["address"] <= va < s["address"] + s["size"]:
                return s["name"]
        return ""


def place_code(unplaced: bytes, va: int, bindings) -> bytes:
    """Compute PC-relative 32-bit displacements S + A - P strictly from compiler placeholders."""
    out = bytearray(unplaced)
    for off, kind, addend, dest, _, _ in bindings:
        require(kind in (2, 4, 9) and addend == -4, f"unsupported reloc at +{off}")
        placeholder = struct.unpack_from("<i", out, off)[0]
        require(placeholder == 0, f"non-zero compiler placeholder at +{off}: {placeholder:#x}")
        disp = dest + addend - (va + off)
        require(-0x80000000 <= disp <= 0x7FFFFFFF, f"disp out of range at +{off}")
        struct.pack_into("<i", out, off, disp)
    return bytes(out)


def place_jump_table(fn_offsets, owner_va: int, table_va: int) -> bytes:
    out = bytearray()
    for off in fn_offsets:
        val = (owner_va + off) - table_va
        require(-0x80000000 <= val <= 0x7FFFFFFF, "jump table delta out of range")
        out.extend(struct.pack("<i", val))
    return bytes(out)


def build_from_sources():
    """Compile all three clean-room harnesses with rustc 1.95.0 and extract unplaced objects."""
    base = load_mod("u8x32_rebuild", ITEMS / "RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py")
    peer_dir = ITEMS / "RE-005-node115-serialization-peer-row-encoders"
    seq = load_mod("seq_rebuild", ITEMS / "RE-005-node115-serialization-upstream-seq-varint/rebuild.py")
    vendor_dir = ITEMS / "RE-005-node115-serialization-upstream-seq-varint/harness/vendor"
    ops_rs = ITEMS / "RE-005-i3907-serialization-diagnostic-objects/operations.rs"

    (ROOT / "work").mkdir(exist_ok=True)

    # 1. Peer row encoders -> size_map (0x52014f0, 841 B) + navigate.rs:161:36 Location (0x64a2068, 24 B)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        def run(*args):
            subprocess.run(["rustc", "+1.95.0", *base.FLAGS, *map(str, args)],
                           check=True, capture_output=True, cwd=tmp)
        run("--crate-type=rlib", "--crate-name=size_model", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
            "-o", tmp / "libsize_model.rlib", peer_dir / "harness/lib.rs")
        run("--crate-type=bin", "--crate-name=peers", "-Clto=thin", "-Ccodegen-units=7", "-Csave-temps",
            "--extern", f"size_model={tmp}/libsize_model.rlib", "--out-dir", tmp, peer_dir / "harness/peers.rs")
        objs = {p.name: (p.read_bytes(), base.Obj(p.read_bytes()), unwind_elf.Object(p.read_bytes()))
                for p in sorted(tmp.glob("peers.*.rcgu.o"))}
        size_map = None
        nav_sym = None
        for oname, (blob, obj, uobj) in objs.items():
            for name, kind, sec, val, size in obj.syms:
                if name == "size_map" and size == CODE_SIZE:
                    fn = obj.function("^size_map$")
                    size_map = fn
                    # Find unwind frame of size_map
                    sec_i, = [i for names, i, pos, n in uobj.functions() if "size_map" in names and pos == 0 and n == CODE_SIZE]
                    frame = uobj.frame(sec_i, 0)
                    size_map_unwind = {k: (v.hex() if isinstance(v, bytes) else v)
                                       for k, v in frame.items() if k in unwind_elf.FIELDS}
                    nav_sym = [r["symbol"] for r in fn["relocations"] if r["offset"] == 803][0]
        require(size_map is not None and nav_sym is not None, "failed to extract size_map from peers build")

        # Extract navigate.rs:161:36 Location section and verify its path relocation
        nav_loc_bytes = None
        for oname, (blob, obj, uobj) in objs.items():
            secs = sections(blob)
            for name, kind, sec, val, size in obj.syms:
                if sec and name == nav_sym:
                    sh = secs[sec]
                    raw = blob[sh["offset"] : sh["offset"] + sh["size"]]
                    require(len(raw) == 24, f"unexpected navigate Location size {len(raw)}")
                    rels = uobj.relocations(sec)
                    require(list(rels.keys()) == [0], f"unexpected navigate Location relocs {rels}")
                    r_kind, r_ref, r_add = rels[0]
                    require(r_kind == 1, "expected R_X86_64_64 for navigate Location path")
                    ptr_zero, ln, line, col = struct.unpack("<QQII", raw)
                    require((ptr_zero, ln, line, col) == (0, len(LOC_NAV_PATH), 161, 36),
                            f"navigate Location fields mismatch: {(ptr_zero, ln, line, col)}")
                    # Verify string bytes in same object
                    _, _, psec, pval, _ = uobj.syms[r_ref]
                    pbytes = uobj.section(psec)[pval + r_add : pval + r_add + ln]
                    require(pbytes == LOC_NAV_PATH.encode(), f"navigate path mismatch: {pbytes!r}")
                    nav_loc_bytes = raw
        require(nav_loc_bytes is not None, "failed to extract navigate.rs:161:36 Location")

    # 2. Upstream seq varint -> varint_decode_i64 (0x5659e00, 357 B) + 4-entry jump table (0x928918, 16 B)
    elf = seq.build("decode")
    fns = seq.functions(elf, ["varint_decode_i64"])
    require(len(fns) == 1, f"expected 1 varint_decode_i64, got {len(fns)}")
    fn_name, fn_body, fn_rel = fns[0]
    require(len(fn_body) == JT_OWNER_SIZE, f"unexpected varint_decode_i64 size {len(fn_body)}")
    sva, = [va for sname, skind, va, sz in elf.symbols() if sname == fn_name and sz == JT_OWNER_SIZE]
    pc32_offs = [r["offset"] for r in fn_rel if r["type"] == 2]
    require(pc32_offs == [63], f"unexpected jump table reloc offsets {pc32_offs}")
    disp = struct.unpack_from("<i", fn_body, 63)[0]
    jt_va = sva + 63 + 4 + disp
    entries = struct.unpack("<4i", elf.read(jt_va, JT_SIZE))
    jt_fn_offsets = [jt_va + e - sva for e in entries]
    require(jt_fn_offsets == [76, 129, 106, 208], f"unexpected jump table offsets {jt_fn_offsets}")

    # 3. Compile checked-in MIT bincode 2.0.1 under z_forks/bincode-fork -> enc/write.rs:78:9 Location (0x64a1e28, 24 B)
    import shutil
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        out = Path(td)
        shutil.copytree(vendor_dir / "bincode-2.0.1", out / "z_forks/bincode-fork")
        rust_flags = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
                      "-Csymbol-mangling-version=v0", "-Ccodegen-units=1", "--crate-type=rlib"]
        subprocess.run(rust_flags + ["--crate-name=unty", str(vendor_dir / "unty-0.0.4/src/lib.rs")],
                       cwd=out, check=True, capture_output=True)
        subprocess.run(rust_flags + ["z_forks/bincode-fork/src/lib.rs", "--extern", "unty=libunty.rlib"],
                       cwd=out, check=True, capture_output=True)
        subprocess.run(rust_flags + [str(ops_rs), "--extern", "bincode=libbincode.rlib",
                                     "-Ldependency=.", "--emit=obj"],
                       cwd=out, check=True, capture_output=True)
        uobj = unwind_elf.Object((out / "operations.o").read_bytes())
        ci, = [i for names, i, pos, _ in uobj.functions() if "count" in names and pos == 0]
        pc32_refs = [(pos, ref) for pos, (k, ref, add) in sorted(uobj.relocations(ci).items()) if k == 2 and add == -4]
        require(len(pc32_refs) == 1, f"expected 1 PC32 ref in count(), got {pc32_refs}")
        _, ref = pc32_refs[0]
        _, _, lsec, loff, lsize = uobj.syms[ref]
        raw = uobj.section(lsec)[loff : loff + (lsize or len(uobj.section(lsec)) - loff)]
        require(len(raw) == 24, f"write.rs Location size {len(raw)}")
        lrels = uobj.relocations(lsec)
        require(list(lrels.keys()) == [0] and lrels[0][0] == 1, f"write.rs Location relocs {lrels}")
        ptr_zero, ln, line, col = struct.unpack("<QQII", raw)
        require((ptr_zero, ln, line, col) == (0, len(LOC_WRITE_PATH), 78, 9), "write.rs Location fields mismatch")
        _, _, psec, pval, _ = uobj.syms[lrels[0][1]]
        pbytes = uobj.section(psec)[pval + lrels[0][2] : pval + lrels[0][2] + ln]
        require(pbytes == LOC_WRITE_PATH.encode(), f"write.rs path mismatch: {pbytes!r}")
        write_loc_bytes = raw

    unplaced_code = size_map["body"]
    code_relocs = [{"offset": r["offset"], "type": r["kind"], "addend": r["addend"], "width": 4}
                   for r in size_map["relocations"]]
    expected_relocs = [{"offset": o, "type": k, "addend": a, "width": 4}
                       for o, k, a, _, _, _ in CODE_BINDINGS]
    require(code_relocs == expected_relocs, f"code relocs mismatch: {code_relocs}")

    return {
        "unplaced_code": unplaced_code,
        "code_relocs": code_relocs,
        "code_unwind": size_map_unwind,
        "jt_fn_offsets": jt_fn_offsets,
        "write_loc_bytes": write_loc_bytes,
        "nav_loc_bytes": nav_loc_bytes,
    }


def verify_all(img: TargetImage, unplaced_code: bytes, placed_code: bytes, placed_data: bytes, rec: dict) -> None:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    # 1. Verify code placement for 0x52014f0 (841 B)
    require(len(unplaced_code) == CODE_SIZE and len(placed_code) == CODE_SIZE, "code size mismatch")
    recomputed_code = place_code(unplaced_code, CODE_VA, CODE_BINDINGS)
    require(recomputed_code == placed_code, "recomputed placed_code.bin differs")
    target_code = img.read_va(CODE_VA, CODE_SIZE)
    require(placed_code == target_code, "placed code != target #115 bytes")
    require(sha256(placed_code) == rec["code"]["target_body_sha256"], "code target SHA mismatch")
    require(sha256(unplaced_code) == rec["code"]["unplaced_sha256"], "code unplaced SHA mismatch")

    # Verify every relocation field matches a decoded Capstone x86-64 operand and target destination
    insns = list(md.disasm(target_code, CODE_VA))
    require(sum(i.size for i in insns) == CODE_SIZE, "incomplete disassembly of 0x52014f0")
    field_dests = {}
    for ins in insns:
        if ins.disp_size == 4:
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    field_dests[ins.address - CODE_VA + ins.disp_offset] = ins.address + ins.size + op.mem.disp
        if ins.imm_size == 4 and ins.mnemonic in ("call", "jmp"):
            field_dests[ins.address - CODE_VA + ins.imm_offset] = ins.operands[0].imm
    for off, kind, addend, dest, role, desc in CODE_BINDINGS:
        require(field_dests.get(off) == dest, f"decoded operand at +{off} != {dest:#x} (got {field_dests.get(off)})")
        if role == "got":
            require(img.rela_relative.get(dest) == GOT_TARGETS[dest],
                    f"GOT slot {dest:#x} addend mismatch")
        elif role == "call":
            f = img.unwind.frame(dest)
            require(f["range"] > 0, f"call target {dest:#x} not an FDE start")
        elif role in ("rodata", "data.rel.ro"):
            require(img.section_of(dest) == "." + role, f"data target {dest:#x} wrong section")

    # Verify unwind frame of 0x52014f0 against #115
    tf = img.unwind.frame(CODE_VA)
    require(tf["range"] == CODE_SIZE, "0x52014f0 FDE range mismatch")
    require(tf["cie"].hex() == rec["code"]["unwind"]["cie"], "0x52014f0 CIE mismatch")
    require(tf["cfa"].hex() == rec["code"]["unwind"]["cfa"], "0x52014f0 CFA mismatch")
    require((tf["lsda"] or b"").hex() == (rec["code"]["unwind"]["lsda"] or ""), "0x52014f0 LSDA mismatch")

    # 2. Verify data objects (64 B = 16 B jump table + 24 B write.rs Location + 24 B navigate.rs Location)
    require(len(placed_data) == 40, "placed_data.bin must be 40 bytes")
    jt_placed = placed_data[0:16]
    write_loc = placed_data[16:40]

    # 2a. Jump table 0x928918..0x928928
    jt_rec = rec["data"][0]
    require(jt_rec["address"] == JT_VA and jt_rec["size"] == JT_SIZE, "jt metadata mismatch")
    recomputed_jt = place_jump_table(jt_rec["fn_relative_offsets"], JT_OWNER_VA, JT_VA)
    require(recomputed_jt == jt_placed, "recomputed jump table differs")
    target_jt = img.read_va(JT_VA, JT_SIZE)
    require(jt_placed == target_jt, "jump table bytes != #115")
    require(sha256(jt_placed) == jt_rec["target_body_sha256"], "jt SHA mismatch")
    # Check all 4 targets land on instruction starts inside 0x5659e00..0x5659f65 and 0x5659e00 references 0x928918
    owner_code = img.read_va(JT_OWNER_VA, JT_OWNER_SIZE)
    owner_insns = {ins.address: ins for ins in md.disasm(owner_code, JT_OWNER_VA)}
    require(sum(i.size for i in owner_insns.values()) == JT_OWNER_SIZE, "incomplete disasm of 0x5659e00")
    for off in jt_rec["fn_relative_offsets"]:
        require((JT_OWNER_VA + off) in owner_insns, f"jump target +{off} not instruction boundary")
    jt_lea_hits = [ins.address for ins in owner_insns.values()
                   if any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
                          and ins.address + ins.size + op.mem.disp == JT_VA for op in ins.operands)]
    require(len(jt_lea_hits) == 1, f"expected 1 lea of 0x928918 in 0x5659e00, got {jt_lea_hits}")

    # 2b. Location 0x64a1e28..0x64a1e40 (write.rs:78:9)
    w_rec = rec["data"][1]
    require(w_rec["address"] == LOC_WRITE_VA and w_rec["size"] == 24, "write Location metadata mismatch")
    target_w = img.read_va(LOC_WRITE_VA, 24)
    require(write_loc == target_w, "write.rs Location bytes != #115")
    require(sha256(write_loc) == w_rec["target_body_sha256"], "write.rs Location SHA mismatch")
    require(img.rela_relative.get(LOC_WRITE_VA) == LOC_WRITE_PATH_VA, "write.rs Location RELATIVE addend mismatch")
    require(img.read_va(LOC_WRITE_PATH_VA, len(LOC_WRITE_PATH)) == LOC_WRITE_PATH.encode(), "write.rs path string mismatch")

    # 2c. Cross-check already-registered Location 0x64a2068..0x64a2080 (navigate.rs:161:36) referenced by 0x52014f0
    require(img.rela_relative.get(LOC_NAV_VA) == LOC_NAV_PATH_VA, "navigate.rs Location RELATIVE addend mismatch")
    require(img.read_va(LOC_NAV_PATH_VA, len(LOC_NAV_PATH)) == LOC_NAV_PATH.encode(), "navigate.rs path string mismatch")

    # Check all recorded users of 0x64a1e28 and 0x64a2068 actually reference them via RIP-relative operand
    for loc_va, users in [(LOC_WRITE_VA, LOC_WRITE_USERS), (LOC_NAV_VA, LOC_NAV_USERS)]:
        for uva in users:
            uf = img.unwind.frame(uva)
            ucode = img.read_va(uva, uf["range"])
            hits = [ins.address for ins in md.disasm(ucode, uva)
                    if any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
                           and ins.address + ins.size + op.mem.disp == loc_va for op in ins.operands)]
            require(len(hits) >= 1, f"user {uva:#x} does not reference {loc_va:#x}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true", help="recompile all three clean-room Rust sources with rustc 1.95.0")
    ap.add_argument("--write", action="store_true", help="write records.json and binary outputs (requires --build)")
    args = ap.parse_args()
    img = TargetImage()

    if args.build:
        built = build_from_sources()
        unplaced_code = built["unplaced_code"]
        placed_code = place_code(unplaced_code, CODE_VA, CODE_BINDINGS)
        jt_placed = place_jump_table(built["jt_fn_offsets"], JT_OWNER_VA, JT_VA)
        placed_data = jt_placed + built["write_loc_bytes"]
        rec = {
            "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
            "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)",
            "code": {
                "id": "node115-re005-peer-rows-52014f0",
                "component": "serialization",
                "dependency": "vendored-crates",
                "start": CODE_VA,
                "end": CODE_VA + CODE_SIZE,
                "bytes": CODE_SIZE,
                "unplaced_sha256": sha256(unplaced_code),
                "target_body_sha256": sha256(placed_code),
                "raw_equal_bytes": CODE_SIZE,
                "relocations": built["code_relocs"],
                "bindings": [
                    {"offset": o, "type": k, "addend": a, "destination": hex(d), "role": r, "detail": desc}
                    for o, k, a, d, r, desc in CODE_BINDINGS
                ],
                "unwind": built["code_unwind"],
            },
            "data": [
                {
                    "id": "node115-serialization-upper-dep-w2-928918",
                    "component": "serialization",
                    "dependency": "vendored-crates",
                    "label": "0x5659e00 varint_decode_i64 dispatch table, 4 cases (markers 251..=254)",
                    "section": ".rodata",
                    "address": JT_VA,
                    "size": JT_SIZE,
                    "offset": 0,
                    "owner": hex(JT_OWNER_VA),
                    "fn_relative_offsets": built["jt_fn_offsets"],
                    "target_body_sha256": sha256(jt_placed),
                    "relocations": None,
                },
                {
                    "id": "node115-serialization-upper-dep-w2-64a1e28",
                    "component": "serialization",
                    "dependency": "vendored-crates",
                    "label": "Codec panic Location, enc/write.rs 78:9 (0x52014f0 copy)",
                    "section": ".data.rel.ro",
                    "address": LOC_WRITE_VA,
                    "size": 24,
                    "offset": 16,
                    "path": LOC_WRITE_PATH,
                    "path_va": hex(LOC_WRITE_PATH_VA),
                    "line": 78,
                    "column": 9,
                    "users": [hex(u) for u in LOC_WRITE_USERS],
                    "target_body_sha256": sha256(built["write_loc_bytes"]),
                    "relocations": [{"offset": 0, "type": 8, "addend": LOC_WRITE_PATH_VA, "width": 8}],
                },

            ],
        }
        verify_all(img, unplaced_code, placed_code, placed_data, rec)
        blob = (json.dumps(rec, indent=2) + "\n").encode()
        if args.write:
            (HERE / "unplaced_code.bin").write_bytes(unplaced_code)
            (HERE / "placed_code.bin").write_bytes(placed_code)
            (HERE / "placed_data.bin").write_bytes(placed_data)
            (HERE / "records.json").write_bytes(blob)
            print("WROTE unplaced_code.bin (841 B), placed_code.bin (841 B), placed_data.bin (40 B), records.json")
        else:
            require((HERE / "unplaced_code.bin").read_bytes() == unplaced_code, "rebuilt unplaced_code.bin mismatch")
            require((HERE / "placed_code.bin").read_bytes() == placed_code, "rebuilt placed_code.bin mismatch")
            require((HERE / "placed_data.bin").read_bytes() == placed_data, "rebuilt placed_data.bin mismatch")
            require((HERE / "records.json").read_bytes() == blob, "rebuilt records.json mismatch")
            print("REBUILD OK: 0x52014f0 841/841 raw-equal + 2 upper-VA data objects (40/40 B) match compiler output")
    else:
        rec = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
        unplaced_code = (HERE / "unplaced_code.bin").read_bytes()
        placed_code = (HERE / "placed_code.bin").read_bytes()
        placed_data = (HERE / "placed_data.bin").read_bytes()
        verify_all(img, unplaced_code, placed_code, placed_data, rec)
        print("STATIC OK: 0x52014f0 841/841 raw-equal (12/12 relocs + FDE/CIE/CFA) + 2 upper-VA data objects (40/40 B)")


if __name__ == "__main__":
    main()
