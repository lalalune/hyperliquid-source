#!/usr/bin/env python3
"""RE-006 #3915. Check independently compiled calls at the lower book addresses.

Run from repository root. Static ELF inputs only. The only executables run here
are the host tools and the Rust test harnesses built by this script.
"""
import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records
from byte_progress import compare, load_registry

PACKET = HERE.relative_to(ROOT).as_posix()
SHARD = "research/byte-windows/ob-cancelcalls.json"
NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
FIXTURES = HERE.parent / "RE-014-mid-market-order-builder-115/builder_cases.tsv"
CS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
CS.detail = True
COMPILER = ["rustc", "+1.95.0"]
RLIB = ["--crate-type=rlib", "-Ccodegen-units=256", "-Copt-level=3", "-Coverflow-checks=yes",
        "-Crelocation-model=pie", "-Csave-temps", "-Cllvm-args=-inline-threshold=250"]
# Start, expected extent, compiler symbol, upper peer, incoming (caller FDE, call VA) pairs.
CASES = {
    0x23cdb30: (1081, "cancel_ref", 0x58e0280, [
        (0x23cdb30, 0x23cdee2), (0x23def70, 0x23defd4), (0x23e4340, 0x23e47a9),
        (0x23e4c80, 0x23e57ab), (0x23ebea0, 0x23edd7c), (0x23ebea0, 0x23efa04),
        (0x23ebea0, 0x23f00eb), (0x2c31910, 0x2c3196b), (0x2c3f5e0, 0x2c40c44)]),
    0x23cdf70: (1126, "cancel_val", 0x58e06e0, [
        (0x23cdf70, 0x23ce34d), (0x23df070, 0x23df0ed), (0x23e47e0, 0x23e4c49),
        (0x23f0a80, 0x23f2e16), (0x2c31ae0, 0x2c31b5f), (0x2d1d880, 0x2d1e389)]),
    0x23e3680: (1201, "cancel", 0x58f40f0, [
        (0x22f2160, 0x22f21f7), (0x22f2160, 0x22f224b), (0x23e6570, 0x23e66cc),
        (0x23e8450, 0x23e87ee), (0x2c55040, 0x2c55193), (0x2d1d880, 0x2d1d9f9),
        (0x2d21c80, 0x2d21ec5)]),
    0x23e3b40: (1011, "build_order", 0x58f4c70, [(0x2c3f5e0, 0x2c40f74)]),
    0x23e3f40: (1011, "build_order", 0x58f5450, [(0x2bf8d70, 0x2bf92e2)]),
}
LABELS = {
    0x23cdb30: "Recursive order cancellation with inline index lookup and borrowed user",
    0x23cdf70: "Recursive order cancellation with inline index lookup and copied user",
    0x23e3680: "Book user cancellation with inline primary and secondary ID selection",
    0x23e3b40: "Midpoint order builder with tag 6 and marker 1",
    0x23e3f40: "Wide midpoint order builder with tag 1 and marker 4",
}
# Explicit placement hypotheses. Never infer a displacement by diffing bodies.
# Each row gives field offset, ELF RELA kind, symbol fragment and VA.
SWEEP = [
    (0xc3, 9, "memcmp", 0x64dfb50), (0x135, 4, "binary_search_by", 0x24c6ea0),
    (0x23b, 4, "9from_iter", 0x22bb2f0), (0x339, 4, "9from_iter", 0x22bf3b0),
    (0x3b7, 4, "10dying_next", 0x2444c50), (0x404, 4, "6unlink", 0x23d0600),
    (0x427, 4, "10dying_next", 0x2444c50), (0x449, 4, "6remove", 0x2dcc500),
    (0x464, 4, "Removed$u20$as", 0x243a2c0), (0x497, 4, "10dying_next", 0x2444c50),
    (0x4a7, 4, "_Unwind_Resume", 0x63f0a50), (0x4ad, 9, "panic_in_cleanup", 0x64df4c0),
]


def midpoint(wide):
    return [
        (0x7b, 4, "drop_in_place", 0x44e0810), (0x8f, 4, "4pair17h", 0x22f6370),
        (0xed, 2, ".LCPI", 0x451210), (0xf5, 2, ".LCPI", 0x450170),
        (0x110, 2, ".LCPI", 0x4592c8 if wide else 0x4592c0),
        (0x11a, 2, ".LCPI", 0x459bf0 if wide else 0x459790),
        (0x129, 9, "round", 0x64e1890), (0x139, 2, ".LCPI", 0x459010),
        (0x147, 2, ".LCPI", 0x459090), (0x155, 2, ".LCPI", 0x459090),
        (0x169, 2, ".LCPI", 0x459360), (0x18a, 2, ".LCPI", 0x458d58),
        (0x1ab, 4, "4tick17h", 0x2891f50), (0x388, 4, "6insert17h", 0x23ebea0),
        (0x3ae, 2, ".rodata.", 0x7d3212), (0x3b5, 2, ".data.rel.ro.", 0x648c5f8),
        (0x3bc, 2, ".data.rel.ro.", 0x648b990), (0x3cf, 9, "unwrap_failed", 0x64df6a0),
        (0x3e1, 4, "drop_in_place", 0x44e0810), (0x3e9, 4, "_Unwind_Resume", 0x63f0a50),
        (0x3ef, 9, "panic_in_cleanup", 0x64df4c0),
    ]


def recursive(copied):
    return [
        (0x96 if copied else 0x93, 4, "12get_index_of", 0x26f5c10),
        (0x175 if copied else 0x157, 9, "memcmp", 0x64dfb50),
        (0x238 if copied else 0x218, 4, "11binary_user", 0x24c6ea0),
        (0x30c if copied else 0x2ec, 4, "binary_wait", 0x24c68e0),
        (0x37a if copied else 0x357, 9, "_rjem_malloc", 0x64df480),
        (0x395 if copied else 0x372, 9, "memcpy", 0x64df508),
        (0x3de, 4, "cancel_val", 0x23cdf70) if copied else (0x3b3, 4, "cancel_ref", 0x23cdb30),
        (0x3f5 if copied else 0x3c8, 9, "_rjem_sdallocx", 0x64df4a0),
        (0x414, 4, "unlink_value", 0x23d0600) if copied else (0x3e7, 4, "unlink_ref", 0x23ce3e0),
        (0x42c if copied else 0x3ff, 2, "anon.", 0x644ac08),
        (0x43b if copied else 0x40e, 9, "panic_bounds_check", 0x64df620),
        (0x449 if copied else 0x41c, 9, "handle_error", 0x64df498),
        (0x45a if copied else 0x42d, 9, "_rjem_sdallocx", 0x64df4a0),
        (0x462 if copied else 0x435, 4, "_Unwind_Resume", 0x63f0a50),
    ]


BINDINGS = {0x23cdb30: recursive(False), 0x23cdf70: recursive(True), 0x23e3680: SWEEP,
            0x23e3b40: midpoint(False), 0x23e3f40: midpoint(True)}
# Decoded upper-copy references in instruction order, including loads from RIP.
PEERS = {
    0x58f40f0: [0x64dfb50, 0x57f7bd0, 0x5913270, 0x51e1590, 0x58e1f40, 0x51e1590,
                0x4ddf270, 0x5957df0, 0x51e1590, 0x63f0a50, 0x64df4c0],
    0x58f46b0: [0x64dfb50, 0x57f7bd0, 0x5913270, 0x51e1590, 0x58e1400, 0x51e1590,
                0x4ddf270, 0x5957df0, 0x51e1590, 0x63f0a50, 0x64df4c0],
}
for peer, unlink in ((0x58e0280, 0x58e2a80), (0x58e06e0, 0x58e1f40)):
    PEERS[peer] = [0x4ef4010, 0x64dfb50, 0x57f7bd0, 0x57fbf50, 0x64df498, 0x64df480,
                   0x64df508, peer, 0x64df4a0, unlink, 0x649e918, 0x64df620, 0x64df498,
                   0x64df4a0, 0x63f0a50]
for peer, wide in ((0x58f4c70, False), (0x58f5450, True)):
    replacements = {0x22f6370: 0x50eaf10, 0x2891f50: 0x5a01110, 0x23ebea0: 0x5901dd0}
    PEERS[peer] = [replacements.get(d, d) for _, _, _, d in midpoint(wide)]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(blob):
    return sha256(blob).hexdigest()


def disasm(data, va):
    insns = list(CS.disasm(data, va))
    require(sum(i.size for i in insns) == len(data), f"incomplete decode {va:#x}")
    return insns


def references(data, va):
    """The branch or memory operand must start at the RELA position."""
    edges = []
    for ins in disasm(data, va):
        if ins.mnemonic == "call" and ins.operands[0].type == cs.x86.X86_OP_IMM:
            require(ins.imm_size == 4 and ins.bytes[0] == 0xe8, "direct call")
            off, dst = ins.imm_offset, ins.operands[0].imm
        elif any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in ins.operands):
            # Capstone 5.0.7 reports disp_size=2 on 66-prefixed SSE
            # loads. Check the actual signed field and its end instead.
            require(ins.disp_offset + 4 == ins.size and
                    struct.unpack_from("<i", ins.bytes, ins.disp_offset)[0] == ins.disp, "RIP displacement")
            off, dst = ins.disp_offset, ins.address + ins.size + ins.disp
        else:
            continue
        edges.append([ins.address - va + off, dst, ins.bytes.hex()])
    return edges


def unwind(obj, idx, sym):
    # The CIE and FDE locations may differ from the target. Check the
    # compiler's three PC-relative labels before doing any placement.
    data = obj.get_section_by_name(".eh_frame").data()
    rel = obj.get_section_by_name(".rela.eh_frame")
    table = obj.get_section(rel["sh_link"])
    labels = {r["r_offset"]: table.get_symbol(r["r_info_sym"]) for r in rel.iter_relocations()
              if r["r_info_type"] == 2 and r["r_addend"] == 0}
    pc, = [i for i, s in labels.items() if s["st_shndx"] == idx and s["st_value"] == 0]
    at = pc - 8
    length, dist, start, size = struct.unpack_from("<IIII", data, at)
    cie = at + 4 - dist
    require(start == 0 and size == sym["st_size"], "unwind span")
    require(labels[cie + 19].name == "DW.ref.rust_eh_personality", "personality")
    exc = obj.get_section(labels[pc + 9]["st_shndx"])
    require(exc.name == ".gcc_except_table." + sym.name, "LSDA section")
    return data[cie:cie + 32], data[at:at + length + 4], exc.data()


def inspect_obj(obj, name):
    table = obj.get_section_by_name(".symtab")
    sym, = table.get_symbol_by_name(name)
    idx = sym["st_shndx"]
    sec = obj.get_section(idx)
    require(sec.name == ".text." + name and sym["st_info"]["type"] == "STT_FUNC"
            and sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "whole compiler symbol")
    rel = obj.get_section_by_name(".rela" + sec.name)
    require(rel["sh_info"] == idx, "RELA section")
    rows, pools = [], {}
    for r in rel.iter_relocations():
        ref = table.get_symbol(r["r_info_sym"])
        label = ref.name or obj.get_section(ref["st_shndx"]).name
        off = r["r_offset"]
        rows.append(dict(offset=off, width=4, kind=r["r_info_type"], addend=r["r_addend"], symbol=label))
        if r["r_info_type"] == 2 and ref["st_shndx"] != "SHN_UNDEF":
            block = obj.get_section(ref["st_shndx"]).data()[ref["st_value"]:]
            width = {0xed: 16, 0xf5: 16, 0x3ae: 43, 0x3b5: 32, 0x3bc: 24}.get(off, 8)
            require(len(block) >= width, "constant length")
            pools[off] = block[:width]
    return sec.data(), rows, pools, unwind(obj, idx, sym)


def build(name, edition, flags, symbol, test):
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        src = name + ".rs"
        shutil.copyfile(HERE / src, out / src)
        if name == "mid":
            cases = FIXTURES.read_bytes()
            require(sha(cases) == "5110b96a86623344220e0f30a3f7a9bf603ac7bff211ee3df5f87c8333b0d557",
                    "RE-014 fixture digest")
            (out / "builder_cases.tsv").write_bytes(cases)
        base = [*COMPILER, "--edition=" + edition, *flags, src]
        flags = RLIB.copy()
        if name == "sweep":
            flags[1] = "-Ccodegen-units=8"
        if test:
            subprocess.run(base + ["--test", "-o", "tests"], cwd=tmp, check=True)
            result = subprocess.check_output(["./tests", "--test-threads=1"], cwd=tmp, text=True)
            require("3 passed" in result, "Rust tests")
            print(" ".join(base), "--test -o tests && ./tests --test-threads=1")
            print(result.strip())
            print(" ".join(base + flags))
        subprocess.run(base + flags, cwd=tmp, check=True)
        objs = [ELFFile(BytesIO(path.read_bytes())) for path in sorted(out.glob("*.rcgu.o"))]
        obj, = [o for o in objs if o.get_section_by_name(".text." + symbol)]
        item = inspect_obj(obj, symbol)
        if name == "sweep":
            labels, = {x["symbol"] for x in item[1] if x["offset"] in (0x3b7, 0x427, 0x497)}
            rows = helper_references(objs, labels, 850,
                                     "2fbfa2ba93a9682955d363ae9c7159083797fc12a8f99f3dce49b1a3f75c2937")
            module = labels.split(".llvm.")[-1]
            expected = [(o, 9, "_rjem_sdallocx") for o in (0x167, 0x1a6, 0x300, 0x330)]
            for pos, idx in ((0x337, 2), (0x346, 4)):
                expected += [(pos, 2, f"anon.670388313e37208220f015d81f65c90b.{idx}.llvm.{module}"),
                             (pos + 6, 9, "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed")]
            require(rows == expected, "iterator helper references")
        return item


def helper_references(objects, label, size, digest):
    """Verify the actual defining section even if its linker name is unstable."""
    name = label.removeprefix(".text.")
    owner, = [o for o in objects if o.get_section_by_name(".text." + name)]
    sec = owner.get_section_by_name(".text." + name)
    table = owner.get_section_by_name(".symtab")
    sym, = table.get_symbol_by_name(name)
    require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
            sym["st_size"] == sec.data_size == size and sha(sec.data()) == digest and
            owner.get_section(sym["st_shndx"]).name == sec.name, "helper body")
    rel = owner.get_section_by_name(".rela" + sec.name)
    require(rel["sh_info"] == sym["st_shndx"], "helper RELA owner")
    result = []
    for r in rel.iter_relocations():
        off = r["r_offset"]
        require(r["r_addend"] == -4 and sec.data()[off:off + 4] == bytes(4), "helper field")
        result.append((off, r["r_info_type"], table.get_symbol(r["r_info_sym"]).name))
    return result


def check_boundaries(objs, fields, name):
    search, = helper_references(objs, fields[2]["symbol"], 5,
                                "e8ebd827d1f36d7cfa5e5220610aa6370284d1589989363f48ac40166362d449")
    expected = "_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$16binary_search_by"
    require(search[:2] == (1, 4) and re.fullmatch(re.escape(expected) + r"17h[0-9a-f]{16}E", search[2]),
            "user search target")
    rows = helper_references(objs, fields[8]["symbol"], 6,
                             "365ca74968b71c0e8eebac7dcaa4c31f2f2d100d636910526a14dcf73ecfe2eb")
    require(rows == [(2, 9, "remove_resting" if name == "cancel_ref" else "remove_copy")],
            "wrong unlink target")


def map_location(objects, symbol):
    # Follow the ThinLTO cross-object reference and the separate path relocation.
    name = ".data.rel.ro." + symbol
    obj, = [o for o in objects if o.get_section_by_name(name)]
    sec = obj.get_section_by_name(name)
    rel = obj.get_section_by_name(".rela" + name)
    entry, = rel.iter_relocations()
    require(entry["r_offset"] == entry["r_addend"] == 0 and entry["r_info_type"] == 1
            and obj.get_section(rel["sh_info"]).name == name, "Location path relocation")
    sym = obj.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"])
    path = obj.get_section(sym["st_shndx"]).data()[sym["st_value"]:][:sym["st_size"]]
    require(path.rstrip(b"\0") == b"/workspace/src/node115-risk-spot-hold-release/vendor/"
            b"indexmap-2.10.0/src/map.rs", "Location path")
    require(struct.unpack("<QQII", sec.data()) == (0, len(path.rstrip(b"\0")), 762, 26),
            "indexmap line and column")
    return sec.data()


def index_probe(objs, name):
    # The same dependency was independently compiled by the original-size
    # packet. Verify this exact helper is what both new callers reference.
    owner, = [o for o in objs if o.get_section_by_name(".text." + name)]
    section = owner.get_section_by_name(".text." + name)
    sym, = owner.get_section_by_name(".symtab").get_symbol_by_name(name)
    require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
            and sym["st_size"] == section.data_size == 244, "index probe")
    other = HERE.parent / "RE-006-i3915-orderbook-orig-size"
    prior = (other / "probe.bin").read_bytes()
    require(sha(prior) == "9b513b53586a48abd7850782e3686c1c3d9cff170dc4e47387a7cc28362c7ae6"
            and prior == section.data(), "index helper comparison")
    rela = owner.get_section_by_name(".rela.text." + name)
    fields = [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in rela.iter_relocations()]
    require(fields == [(o, t, -4) for o, t in [(0xae, 2), (0xb4, 9), (0xca, 2), (0xd0, 9),
                                                (0xd7, 2), (0xe3, 9), (0xea, 2), (0xf0, 9)]],
            "index helper fields")
    return dict(name=name, raw_sha256=sha(prior), fields=fields)


def build_recursive(test):
    with tempfile.TemporaryDirectory() as tmp:
        # A fixed source prefix keeps codegen and the diagnostic path independent
        # of checkout directory. The node has a different vendor prefix.
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS=f"--remap-path-prefix={ROOT}=/workspace")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cargo = ["cargo", "+1.95.0"]
        flags = ["--offline", "--locked", "--quiet", "--lib", "--manifest-path",
                 PACKET + "/Cargo.toml", "--jobs", "2"]
        if test:
            cmd = [*cargo, "test", *flags, "--", "--test-threads=1", "--format=pretty"]
            print("RUSTFLAGS=--remap-path-prefix=$PWD=/workspace CARGO_TARGET_DIR=<temporary>")
            print(" ".join(cmd))
            result = subprocess.check_output(cmd, text=True, env=env)
            require("3 passed" in result, "recursive tests")
            print(result.strip())
        cmd = [*cargo, "rustc", "--release", *flags, "--", "-Crelocation-model=pie", "-Csave-temps"]
        if test:
            print(" ".join(cmd))
        subprocess.run(cmd, env=env, check=True)
        objs = [ELFFile(BytesIO(path.read_bytes()))
                for path in sorted(Path(tmp).glob("release/deps/book_cancel_tree*.rcgu.o"))]
        result = {}
        for name in ("cancel_ref", "cancel_val"):
            obj, = [o for o in objs if o.get_section_by_name(".text." + name)]
            raw, fields, pools, frame = inspect_obj(obj, name)
            check_boundaries(objs, fields, name)
            location, = [r for r in fields if r["kind"] == 2]
            pools[location["offset"]] = map_location(objs, location["symbol"])
            result[name] = raw, fields, pools, frame
        probe = result["cancel_ref"][1][0]["symbol"]
        require(probe == result["cancel_val"][1][0]["symbol"], "shared index probe")
        return result, index_probe(objs, probe)


def place(start, raw, fields, spec):
    require(len(raw) == CASES[start][0] and len(fields) == len(spec), "extent or RELA count")
    placed = bytearray(raw)
    for r, (off, typ, fragment, dest) in zip(fields, spec, strict=True):
        require((r["offset"], r["kind"], r["addend"], r["width"]) == (off, typ, -4, 4)
                and fragment in r["symbol"] and raw[off:off + 4] == bytes(4), "RELA site")
        if typ == 9 and fragment == "memcmp" and start in (0x23cdb30, 0x23cdf70):
            # The user tree loop hoists a GOT load into R15 or R13.
            load, call_at, code = ((b"\x4c\x8b\x3d", 0x1a1, b"\x41\xff\xd7") if start == 0x23cdb30
                                   else (b"\x4c\x8b\x2d", 0x1c1, b"\x41\xff\xd5"))
            require(raw[off-3:off] == load and raw[call_at:call_at+3] == code, "GOT register call")
        elif typ == 9:
            require(raw[off-2:off] == b"\xff\x15", "GOT call")
        elif typ == 4:
            require(raw[off-1] == 0xe8, "direct call")
        else:
            require(typ == 2 and raw[off-1] & 0xc7 == 5, "RIP reference")
        struct.pack_into("<i", placed, off, dest + r["addend"] - start - off)
    return bytes(placed)


def must_fail(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("accepted corruption")


def flipped(data, i):
    result = bytearray(data)
    result[i] ^= 1
    return bytes(result)


def controls(start, raw, fields, spec, ref):
    clean = place(start, raw, fields, spec)
    require(clean == ref, "placed code")
    for i in range(len(raw)):
        require(clean != flipped(ref, i), "target byte mutation")
    for i, (off, kind, symbol, dest) in enumerate(spec):
        bad = spec.copy()
        bad[i] = (off, kind, symbol, dest + 8)
        require(place(start, raw, fields, bad) != ref, "wrong destination")
        must_fail(place, start, flipped(raw, off), fields, spec)
    for values in (dict(addend=0), dict(kind=0), dict(offset=1), dict(symbol="wrong")):
        must_fail(place, start, raw, [dict(fields[0], **values), *fields[1:]], spec)
    must_fail(place, start, raw[:-1], fields, spec)
    must_fail(place, start, raw, fields[:-1], spec)
    if start in (0x23cdb30, 0x23cdf70):
        other = {0x23cdb30: 0x23cdf70, 0x23cdf70: 0x23cdb30, 0x23ce3e0: 0x23d0600,
                 0x23d0600: 0x23ce3e0}
        changed = [(o, k, s, other.get(d, d)) for o, k, s, d in spec]
    elif start == 0x23e3680:
        changed = [(o, k, s, {0x22bb2f0: 0x22bf3b0, 0x22bf3b0: 0x22bb2f0}.get(d, d))
                   for o, k, s, d in spec]
    else:
        changed = midpoint(start != 0x23e3f40)
    require(place(start, raw, fields, changed) != ref, "sibling substitution")
    return dict(target_byte_flips=len(raw), wrong_destinations=len(spec),
                prefilled_fields=len(spec), invalid_metadata_or_truncation=6, swapped_pair=1)


class Node:
    def __init__(self):
        self.data = (ROOT / NODE).read_bytes()
        require(sha(self.data) == SHA, "target digest")
        self.elf = ELFFile(BytesIO(self.data))
        self.frames = {r["start"]: r for r in eh_frame_records(self.data)[1]}
        self.sections = {s.name: s for s in self.elf.iter_sections()}

    def read(self, va, size, section=".text"):
        s = self.sections[section]
        off = va - s["sh_addr"]
        require(0 <= off <= off + size <= s["sh_size"], "section " + section)
        pos = s["sh_offset"] + off
        return self.data[pos:pos + size]

    def body(self, va):
        return self.read(va, self.frames[va]["end"] - va)

    def check_edge(self, caller, site, dst):
        data = self.body(caller)
        ins, = [i for i in disasm(data, caller) if i.address == site]
        require(ins.mnemonic == "call" and ins.size == 5 and ins.bytes[0] == 0xe8
                and ins.operands[0].imm == dst, f"call at {site:#x}")
        return dict(caller=caller, site=site, code=ins.bytes.hex(), caller_sha256=sha(data))

    def dynamic(self):
        slots = {0x64e1890: 0x63efe40, 0x64df6a0: 0x1680c30, 0x64df4c0: 0x1680cab,
                 0x64efa28: 0x5cad7b0, 0x648b990: 0x434c18, 0x648c5f8: 0x44e0810,
                 0x648c610: 0x46ef6d0, 0x64dfb50: "memcmp", 0x64df508: "memcpy",
                 0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df620: 0x1680cbf,
                 0x64df498: 0x141e264, 0x644ac08: 0x449ca9, 0x649e918: 0x449ca9}
        dyn = self.sections[".rela.dyn"]
        symbols = self.elf.get_section(dyn["sh_link"])
        found = {}
        for r in dyn.iter_relocations():
            pos = r["r_offset"]
            if pos in slots:
                if isinstance(slots[pos], str):
                    require(r["r_info_type"] == 6, "GLOB_DAT")
                    found[pos] = symbols.get_symbol(r["r_info_sym"]).name
                else:
                    require(r["r_info_type"] == 8, "RELATIVE")
                    found[pos] = r["r_addend"]
        require(slots == found, "dynamic targets")
        for pos in (0x644ac08, 0x649e918):
            require(self.read(0x449ca9, 57, ".rodata").endswith(b"/indexmap/src/map.rs") and
                    struct.unpack("<QII", self.read(pos + 8, 16, ".data.rel.ro")) == (57, 762, 26),
                    "indexmap Location")
        for pos in (0x64e1890, 0x64df6a0, 0x64df4c0, 0x64dfb50, 0x64df508,
                    0x64df480, 0x64df4a0, 0x64df620, 0x64df498):
            self.read(pos, 8, ".got")
        require(self.read(0x434c18, 37, ".rodata") == b"l1/src/dex_registry/clearinghouses.rs" and
                struct.unpack("<QII", self.read(0x648b998, 16, ".data.rel.ro")) == (37, 11, 29), "Location")
        stub = self.read(0x63f0a50, 6, ".plt")
        slot = 0x63f0a56 + struct.unpack("<i", stub[2:])[0]
        plt = self.sections[".rela.plt"]
        r, = [r for r in plt.iter_relocations() if r["r_offset"] == slot]
        require(stub[:2] == b"\xff\x25" and r["r_info_type"] == 7 and slot == 0x64ee178
                and self.elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name
                == "_Unwind_Resume", "PLT")
        slots[slot] = "_Unwind_Resume"
        return slots

    def frames_match(self, va, metadata):
        cie, frame, exc = metadata
        row = self.frames[va]
        placed = bytearray(frame)
        struct.pack_into("<Ii", placed, 4, row["fde"] + 4 - row["cie"], va - row["fde"] - 8)
        struct.pack_into("<i", placed, 17, row["lsda"] - row["fde"] - 17)
        common = bytearray(cie)
        struct.pack_into("<i", common, 19, 0x64efa28 - row["cie"] - 19)
        require(common == self.read(row["cie"], 32, ".eh_frame"), "CIE")
        require(placed == self.read(row["fde"], 84, ".eh_frame"), "FDE")
        require(exc == self.read(row["lsda"], len(exc), ".gcc_except_table"), "LSDA")
        return dict(target=row, input_cie=cie.hex(), input_fde=frame.hex(),
                    placed_cie=common.hex(), placed_fde=placed.hex(), lsda=exc.hex())


def auxiliary(node):
    hashes = {}
    # Compare actual helper bodies and the two ordered call streams.
    # Differences are listed, not registered as more matched bytes.
    for lower, upper in ((0x24c68e0, 0x57fbf50), (0x26f5c10, 0x4ef4010),
                         (0x22f6370, 0x50eaf10), (0x2891f50, 0x5a01110),
                         (0x24c6ea0, 0x57f7bd0), (0x2444c50, 0x51e1590),
                         (0x2dcc500, 0x4ddf270), (0x243a2c0, 0x5957df0),
                         (0x22bb2f0, 0x5346be0), (0x22bf3b0, 0x5346040)):
        lo, hi = node.body(lower), node.body(upper)
        info = dict(lower=lower, upper=upper, lengths=[len(lo), len(hi)],
                    digests=[sha(lo), sha(hi)], lower_refs=references(lo, lower),
                    upper_refs=references(hi, upper))
        if len(lo) == len(hi):
            diff = [i for i in range(len(lo)) if lo[i] != hi[i]]
            info["raw_differences"] = diff
            require([x[0] for x in info["lower_refs"]] == [x[0] for x in info["upper_refs"]],
                    "different reference sites")
            require(set(diff) <= {o + j for o, _, _ in info["lower_refs"] for j in range(4)},
                    "unexpected helper difference")
        hashes[lower] = info
    require([r[1] for r in hashes[0x22f6370]["lower_refs"]] == [0x2389af0] * 2 and
            [r[1] for r in hashes[0x22f6370]["upper_refs"]] == [0x5138500] * 2, "pair calls")
    require(node.body(0x24c68e0) == node.body(0x57fbf50), "numeric waiting maps")
    for addr in (0x2891f50, 0x24c6ea0):
        h = hashes[addr]
        require([x[:2] for x in h["lower_refs"]] == [x[:2] for x in h["upper_refs"]], "helper bindings")
    require([x[1] for x in references(node.body(0x5913270), 0x5913270)] == [0x5346be0, 0x5346040],
            "upper selector")
    return hashes


def witnesses(node):
    # Independent parents for the same argument sources and removal roles.
    edges = [(0x23ebea0, 0x23edc8e, 0x23ce3e0), (0x23f0a80, 0x23f2d2a, 0x23d0600),
             (0x23ce3e0, 0x23ce497, 0x26f5c10), (0x23ce3e0, 0x23ce61a, 0x24c6ea0),
             (0x23ce3e0, 0x23ce701, 0x24c68e0), (0x23d0600, 0x23d06c9, 0x26f5c10),
             (0x23d0600, 0x23d084a, 0x24c6ea0), (0x23d0600, 0x23d0932, 0x24c68e0),
             (0x23e0a30, 0x23e0c01, 0x22bb2f0), (0x23e0c90, 0x23e0e61, 0x22bb2f0),
             (0x23fdb60, 0x23fdb90, 0x22f6370), (0x23ea310, 0x23ea5fa, 0x2891f50),
             (0x23ea310, 0x23ea90b, 0x23ebea0), (0x23ebea0, 0x23ec6bb, 0x2891f50)]
    result = [dict(node.check_edge(caller, site, dst), destination=dst) for caller, site, dst in edges]
    cues = [(0x23def70, 0x23defc5, "mov", "rsi, rbp"),
            (0x23df070, 0x23df0dc, "lea", "rsi, [rsp + 0x20]"),
            (0x23def70, 0x23defce, "mov", "r9d, 2"), (0x23df070, 0x23df0e7, "mov", "r9d, 2"),
            (0x23e4340, 0x23e47a3, "mov", "r9d, 0xb"), (0x23e47e0, 0x23e4c43, "mov", "r9d, 0xb"),
            (0x23e6570, 0x23e66b9, "mov", "edx, 1"), (0x23e6570, 0x23e66c6, "mov", "r9d, 0xe")]
    for caller, site, op, args in cues:
        ins, = [i for i in disasm(node.body(caller), caller) if i.address == site]
        require((ins.mnemonic, ins.op_str) == (op, args), "caller operand")
        result.append(dict(caller=caller, site=site, code=ins.bytes.hex(), instruction=op + " " + args))
    return result


def check_args(node):
    # Follow the two dwords entering the insert engine. The copies alone
    # cannot identify the optional payload type or its exact liveness.
    va = 0x23ebea0
    ins = {i.address - va: i for i in disasm(node.body(va), va)}
    require(ins[0x11].op_str == "dword ptr [rsp + 0x74], r8d" and
            ins[0x16].op_str == "dword ptr [rsp + 0xa8], ecx", "insert spills")
    record = {0x11: node.read(va + 0x11, 12).hex()}
    for pos, dst in ((0xddc, 0xbc8), (0x232f, 0x9a8), (0x2e8e, 0x9a8)):
        at = pos
        for operand in ("eax, dword ptr [rsp + 0xa8]", f"dword ptr [rsp + {dst:#x}], eax",
                        "eax, dword ptr [rsp + 0x74]", f"dword ptr [rsp + {dst+4:#x}], eax"):
            require((ins[at].mnemonic, ins[at].op_str) == ("mov", operand), "insert pair")
            at += ins[at].size
        record[pos] = node.read(va + pos, at - pos).hex()
    return record


def validate(node, start, item):
    size, symbol, peer, parents = CASES[start]
    ref = node.body(start)
    raw, fields, pools, frame = item
    spec = BINDINGS[start]
    require(len(ref) == size, "target FDE")
    raw_stats = compare(raw, ref, fields)
    require(raw_stats["relocation_qualified"], "unplaced differences")
    result = place(start, raw, fields, spec)
    rejected = controls(start, raw, fields, spec, ref)
    refs = references(ref, start)
    require([(o, d) for o, d, _ in refs] == [(o, d) for o, _, _, d in spec], "target operands")
    upper = node.body(peer)
    upper_refs = references(upper, peer)
    require([d for _, d, _ in upper_refs] == PEERS[peer], "peer destinations")
    calls = {}
    for off, typ, _, dest in spec:
        if typ == 4 and dest != 0x63f0a50:
            helper = node.body(dest)
            calls[dest] = dict(length=len(helper), sha256=sha(helper))
        elif typ == 2:
            blob = pools[off]
            if dest == 0x644ac08:
                require(blob[16:] == node.read(dest + 16, 8, ".data.rel.ro"), "indexmap panic site")
            elif off == 0x3b5:
                require(blob[8:24] == node.read(dest + 8, 16, ".data.rel.ro")
                        == struct.pack("<QQ", 112, 16), "vtable shape")
            elif off == 0x3bc:
                require(len(blob) == 24, "Location shape")
            else:
                require(blob == node.read(dest, len(blob), ".rodata"), "pool difference")
    edges = [node.check_edge(parent, site, start) for parent, site in parents]
    must_fail(node.check_edge, *parents[0], peer)
    unwind_info = node.frames_match(start, frame)
    for i, part in enumerate(frame):
        bad = list(frame)
        bad[i] = flipped(part, len(part) - 1)
        must_fail(node.frames_match, start, bad)
    rejected.update(wrong_incoming_edge=1, changed_unwind_records=3)
    info = dict(start=start, symbol=symbol, raw_comparison=raw_stats, unplaced_sha256=sha(raw),
                placed_sha256=sha(result), fields=fields, bindings=spec, target_references=refs,
                upper_peer=dict(start=peer, size=len(upper), digest=sha(upper), references=upper_refs),
                calls=calls, callers=edges, frames=unwind_info, rejected=rejected,
                compiler_constants={i: x.hex() for i, x in pools.items()})
    print(f"{start:#x}..{start+size:#x} raw {raw_stats['raw_equal_bytes']}/{size}",
          f"RELA {len(fields)} placed {len(result)}/{size} CIE/FDE/LSDA",
          "/".join(str(len(x)) for x in frame), "rejected", sum(rejected.values()), sha(result))
    return info, result


def symbol_spelling(blob):
    """Compare raw JSON everywhere except compiler IDs at these precise sites.

    This is applied only to the replay report, after the raw rebuilds,
    defining sections, every binding and the final bodies have passed.
    The original raw names are preserved by --write.
    """
    report = json.loads(blob)
    require(blob == (json.dumps(report, indent=2) + "\n").encode(), "raw report encoding")
    lookup = {row["start"]: {field["offset"]: field for field in row["fields"]}
              for row in report["records"]}
    seen = {}

    def bind(va, off, prefix, suffix=r"17h[0-9a-f]{16}E"):
        field = lookup[va][off]
        symbol = field["symbol"]
        require(re.fullmatch(re.escape(prefix) + suffix, symbol) and
                seen.setdefault(prefix, symbol) == symbol, "inconsistent compiler symbol")
        field["symbol"] = prefix

    probe = "_ZN8indexmap3map4core25IndexMapCore$LT$K$C$V$GT$12get_index_of"
    for va, idx, search, unlink, loc, variant in [
        (0x23cdb30, 0x93, 0x218, 0x3e7, 0x3ff, "10unlink_ref"),
        (0x23cdf70, 0x96, 0x238, 0x414, 0x42c, "12unlink_value"),
    ]:
        bind(va, idx, probe)
        bind(va, search, ".text._ZN16book_cancel_tree11binary_user")
        bind(va, unlink, ".text._ZN16book_cancel_tree" + variant)
        bind(va, loc, "anon.", r"[0-9a-f]{32}\.1\.llvm\.[0-9]{1,20}")
    require(report["index_probe"]["name"] == seen[probe], "probe symbol")
    report["index_probe"]["name"] = probe
    for off in (0x3b7, 0x427, 0x497):
        bind(0x23e3680, off, "_ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$"
             "10dying_next17hffd2297eb33f208fE.llvm.", r"[0-9]{1,20}")
    return json.dumps(report, indent=2), seen


def check_report(original, fresh):
    expected, old = symbol_spelling(original)
    actual, new = symbol_spelling(fresh)
    require(expected == actual, "records.json")
    changed = [label for label in old if old[label] != new[label]]
    for label in changed:
        print("replayed symbol", new[label])
    print("matched report with", len(changed), "distinct compiler symbol spellings changed")


def report_controls(blob):
    # Different compiler IDs are accepted only at the explicitly bound sites.
    # Disagreeing uses of one ID, a substituted name or target, or any other
    # changed record field must still fail the replay.
    for action in ("unlink", "probe", "module", "location", "shared", "destination", "digest", "pool"):
        doc = json.loads(blob)
        borrowed, copied, sweep, mid, _ = doc["records"]
        if action == "unlink":
            borrowed["fields"][8]["symbol"] = copied["fields"][8]["symbol"]
        elif action == "probe":
            doc["index_probe"]["name"] = "wrong"
        elif action == "module":
            for field in sweep["fields"]:
                if "dying_next" in field["symbol"]:
                    field["symbol"] += "x"
        elif action == "location":
            for row in (borrowed, copied):
                field = row["fields"][9]
                field["symbol"] = field["symbol"].replace(".1.llvm.", ".2.llvm.")
        elif action == "shared":
            field = borrowed["fields"][0]
            field["symbol"] = field["symbol"][:-17] + "0000000000000000E"
        elif action == "destination":
            sweep["bindings"][5][3] += 8
        elif action == "digest":
            mid["unplaced_sha256"] = "0" * 64
        else:
            mid["fields"][2]["symbol"] += "x"
        bad = (json.dumps(doc, indent=2) + "\n").encode()
        must_fail(check_report, blob, bad)
    print("rejected 8 additional report mutations")


def verify_prior(registry, candidates, report, raw):
    """Recheck earlier owners against this compiler output on post-merge trees."""
    prior = "research/work-items/RE-006-node115-book-links-exchange-copy"
    by_id = {w["id"]: w for w in registry["windows"]}
    if not any(w["id"] in by_id for w in candidates):
        print("registry predates the two recursive registrations")
        return
    base = json.loads((ROOT / prior / "records.json").read_bytes())
    require(base["target_sha256"] == SHA, "prior target")
    bodies = (ROOT / prior / "bodies.bin").read_bytes()
    for i, w in enumerate(candidates):
        current = by_id[w["id"]]
        old, new = base["models"][i], report["records"][i]
        at, size = w["source"]["offset"], w["source"]["length"]
        orig = old["source_offset"]
        require((int(old["address"], 16), int(old["end"], 16), old["bytes"]) ==
                (w["start"], w["end"], size) and old["target_body_sha256"] == w["target_body_sha256"],
                "prior extent")
        require(bodies[orig:orig + size] == raw[at:at + size] and
                old["body_sha256"] == new["unplaced_sha256"] and
                old["raw_equal"] == new["raw_comparison"]["raw_equal_bytes"], "prior compiler bytes")
        require(old["lsda"] == new["frames"]["lsda"] and old["augmentation"] == "zPLR" and
                old["cfi"] == bytes.fromhex(new["frames"]["input_fde"])[21:].rstrip(b"\0").hex(),
                "prior CFI and LSDA")
        for field, (offset, kind, _, dest) in zip(old["fields"], new["bindings"], strict=True):
            resolved = dest
            if kind == 9:
                require(field["slot"] == hex(dest), "prior GOT slot")
                resolved = report["dynamic"][dest]
            require((field["offset"], field["kind"], field["addend"], field["target"]) ==
                    (offset, kind, -4, hex(resolved) if isinstance(resolved, int) else resolved),
                    "prior binding")
        if current != w:
            require(current["source"]["path"] == prior + "/bodies.bin" and
                    current["source"]["offset"] == orig and current["source"]["length"] == size and
                    current["source"]["body_sha256"] == old["body_sha256"] and
                    current["relocations"] == dict(path=prior + "/records.json", pointer=["models", i, "fields"])
                    and current["target_body_sha256"] == old["target_body_sha256"] and
                    current["start"] == w["start"] and current["end"] == w["end"]
                    and current["target"] == "node115" and current["component"] == "orderbook", "prior owner")
    print("checked the prior recursive owners, 2207 compiler bytes, 28 bindings, CFI and LSDA")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(Path.cwd() == ROOT, "run from repository root")
    node = Node()
    print(HERE.name, SHA, "base", BASE)
    print("python", sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(COMPILER + ["-vV"], text=True).strip())
    report = dict(target=SHA, source_base=BASE, dynamic=node.dynamic(), helper_pairs=auxiliary(node),
                  insert_words=check_args(node), witnesses=witnesses(node), records=[])
    unplaced = placed = b""
    windows = []
    print(subprocess.check_output(["cargo", "+1.95.0", "-V"], text=True).strip())
    tree, probe = build_recursive(True)
    require((tree, probe) == build_recursive(False), "unstable recursive rebuild")
    report["index_probe"] = probe
    for start, (size, symbol, peer, parents) in CASES.items():
        flags = ["--cfg", "wide"] if start == 0x23e3f40 else []
        cfg = ("sweep", "2021") if start == 0x23e3680 else ("mid", "2024")
        if symbol in tree:
            item = tree[symbol]
        else:
            item = build(*cfg, flags, symbol, True)
            require(item == build(*cfg, flags, symbol, False), "unstable rebuild")
        record, linked = validate(node, start, item)
        report["records"].append(record)
        windows.append(dict(id=f"node115-i3915-cancelcalls-{start:x}", target="node115",
                            component="orderbook", start=start, end=start + size,
                            label=LABELS[start] + f" ({start:#x})", source_kind="first-party clean-room rebuild",
                            target_body_sha256=sha(node.body(start)), evidence=PACKET + "/records.json",
                            boundary_basis="Complete #115 .text FDE and Rust 1.95 STT_FUNC with verified RELA placement",
                            source=dict(path=PACKET + "/bodies.bin", encoding="binary", offset=len(placed),
                                        length=size, body_sha256=sha(linked)), relocations=None))
        unplaced += item[0]
        placed += linked
    registry = load_registry(ROOT)
    # These two ranges were independently registered while this packet was
    # being reviewed. Retain the raw work, preserving the existing IDs for
    # optional placement candidates and keeping them out of the new shard.
    candidates, additions = windows[:2], windows[2:]
    require([w["start"] for w in candidates] == [0x23cdb30, 0x23cdf70], "candidate order")
    for w in candidates:
        w["id"] = f"node115-node115-book-links-exchange-copy-{w['start']:x}"
    verify_prior(registry, candidates, report, unplaced)
    for w in windows:
        for other in registry["windows"]:
            if other["target"] != "node115" or other == w:
                continue
            if w in candidates and other["id"] == w["id"]:
                continue
            require(w["id"] != other["id"] and
                    (other["end"] <= w["start"] or other["start"] >= w["end"]), "registry overlap")
    # These target-side registry entries supply cross-checks. Some entries
    # cover only the non-RELA bytes, so this confers no extra helper credit.
    supporting = [0x26f5c10, 0x24c6ea0, 0x24c68e0, 0x22bb2f0, 0x22bf3b0, 0x2444c50, 0x2dcc500,
                  0x243a2c0, 0x22f6370, 0x2891f50, 0x44e0810, 0x6355830, 0x635de30, 0x63efe40,
                  0x141e264, 0x1680cbf, 0x1680c30, 0x1680cab, 0x5cad7b0]
    report["supporting_targets"] = supporting
    for peer, expected in PEERS.items():
        require([x[1] for x in references(node.body(peer), peer)] == expected, "peer destinations")
    for peer in [*PEERS, *supporting]:
        require(any(w["start"] == peer and w["end"] == node.frames[peer]["end"] and
                    w["target_body_sha256"] == sha(node.body(peer)) for w in registry["windows"]),
                f"registered target missing at {peer:#x}")
    print("checked", len(PEERS), "registered peers,", len(supporting), "helper targets,",
          len(report["witnesses"]), "additional calls or arguments and all indexed windows for overlap")
    shard = dict(schema_version=1, windows=additions)
    print("new shard", len(additions), "windows", sum(w["source"]["length"] for w in additions),
          "bytes, plus", len(candidates), "existing-ID candidates outside the shard")
    outputs = {
        HERE / "records.json": (json.dumps(report, indent=2) + "\n").encode(),
        HERE / "unplaced.bin": unplaced, HERE / "bodies.bin": placed,
        HERE / "replacement-candidates.json": (json.dumps(dict(schema_version=1, windows=candidates),
                                                         indent=2) + "\n").encode(),
        ROOT / SHARD: (json.dumps(shard, separators=(",", ":")) + "\n").encode(),
    }
    for path, blob in outputs.items():
        if args.write:
            path.write_bytes(blob)
        if path == HERE / "records.json":
            check_report(path.read_bytes(), blob)
            report_controls(blob)
        else:
            require(path.read_bytes() == blob, path.name)
    rows = report["records"]
    print("totals", len(windows), "windows", len(placed), "placed bytes",
          sum(row["raw_comparison"]["raw_equal_bytes"] for row in rows), "equal unplaced",
          sum(row["raw_comparison"]["equal_non_relocation_bytes"] for row in rows), "ordinary bytes",
          sum(len(row["fields"]) for row in rows), "RELAs", sum(len(row["callers"]) for row in rows),
          "incoming calls", sum(sum(row["rejected"].values()) for row in rows), "controls")


if __name__ == "__main__":
    main()
