"""Static #115 RE-004 tick comparison. No linking or target execution."""
import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

WINDOW_PREFIX = "node115-re004-tick-divisor-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["rustc", "+1.95.0", "-O", "--edition", "2021", "--crate-type", "lib",
         "-C", "overflow-checks=yes", "--emit", "obj",
         "--remap-path-prefix", "research/work-items/RE-004-node115-tick-divisors/l1=l1"]
# (slot, symbol fragment, resolved VA) or (Location, source, line, column)
UNWRAP = (0x64df830, "unwrap_failed", 0x1680c10)
SUB = (0x64df848, "panic_const_sub_overflow", 0x1681e40)
CASES = [
    ("perp_divisor", 0x2891f50, 507, 0x2891ee3,
     [(0x64768a8, "l1/src/perp_meta.rs", 163, 38), UNWRAP,
      (0x6478258, "l1/src/perp_meta.rs", 287, 28), SUB]),
    ("spot_divisor", 0x2892150, 672, 0x2891d93,
     [(0x64e6a78, "tick", 0x3d1a200),
      (0x64768d8, "l1/src/spot_meta.rs", 119, 33), UNWRAP,
      (0x6476678, "l1/src/spot_meta.rs", 590, 25),
      (0x64df620, "panic_bounds_check", 0x1680cbf),
      (0x6476a30, "l1/src/spot_meta.rs", 1055, 9), SUB]),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def rel32(raw, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", raw, offset)[0]


def frame_at(data, pos):
    return data[pos:pos + 4 + struct.unpack_from("<I", data, pos)[0]]


def destination(raw, start, off, expected):
    address = rel32(raw, start, off)
    check(address == expected, "redirected operand")
    return address


def boundaries(raw, start):
    # Decode only the two local guards and enumerate their finite input domains.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(raw, start)}
    check(sum(i.size for i in ins.values()) == len(raw), "instruction coverage")
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP):
            check(i.operands[0].imm in ins, "nonlocal branch")
    if start == 0x2891f50:
        cmp, branch = ins[0x28920df], ins[0x28920e2]
        check(cmp.mnemonic == "cmp" and cmp.op_str.startswith("eax, ")
              and branch.mnemonic == "jae" and branch.operands[0].imm == 0x289213e,
              "precision branch")
        rejected = [x for x in range(256) if x >= cmp.operands[1].imm]
        check(rejected == list(range(7, 256)), "precision domain")
        return {"precision_bytes": 256, "reject": len(rejected)}
    sub, branch = ins[0x2892310], ins[0x2892314]
    check(sub.mnemonic == "sub" and sub.op_str.startswith("dl, ")
          and sub.operands[1].size == 1 and sub.operands[1].mem.disp == 72
          and branch.mnemonic == "jb" and branch.operands[0].imm == 0x28923e3,
          "decimal borrow branch")
    borrow = sum(bool((quote - base) & 256) for base in range(256) for quote in range(256))
    check(borrow == 32640, "borrow domain")
    return {"decimal_pairs": 65536, "reject": borrow}


def analyze(data, obj):
    _, frames = eh_frame_records(data)
    fdes = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    rela = node.get_section_by_name(".rela.dyn").data()
    refs = {a: v for a, kind, v in struct.iter_unpack("<QQq", rela) if kind == 8}
    elf = ELFFile(BytesIO(obj))
    syms = elf.get_section_by_name(".symtab")
    unwind = elf.get_section_by_name(".eh_frame").data()
    cfi = elf.get_section_by_name(".rela.eh_frame")
    records = []
    blob = b""
    for name, va, size, call, expected in CASES:
        fde = fdes[va]
        check(fde["end"] == va + size and fde["lsda"] is None, "target extent/LSDA")
        caller, = [f for f in frames if f["start"] <= call < f["end"]]
        site = data[call-4096:call-4096+5]
        check(site[0] == 0xe8 and rel32(site, call, 1) == va, "incoming call")
        raw = data[va-4096:va-4096+size]
        sym, = syms.get_symbol_by_name(name)
        idx = sym["st_shndx"]
        sec = elf.get_section(idx)
        body = sec.data()
        check(sec.name == ".text." + name and sym["st_info"]["type"] == "STT_FUNC"
              and sym["st_value"] == 0 and len(body) == sym["st_size"] == size, "full symbol")
        frame_ref, = [r for r in cfi.iter_relocations()
                      if syms.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
        check(frame_ref["r_info_type"] == 2 and frame_ref["r_addend"] == 0, "CFI relocation")
        src_frame = frame_at(unwind, frame_ref["r_offset"] - 8)
        dst_frame = frame_at(data, fde["fde"])
        check(frame_at(unwind, 0) == frame_at(data, fde["cie"])
              and src_frame[12:].rstrip(b"\0") == dst_frame[12:].rstrip(b"\0"), "CFI program")
        table, = [s for s in elf.iter_sections()
                  if s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == idx]
        masks, edges = [], []
        for r, spec in zip(table.iter_relocations(), expected, strict=True):
            off, kind = r["r_offset"], r["r_info_type"]
            dest = destination(raw, va, off, spec[0])
            symbol = syms.get_symbol(r["r_info_sym"])
            check(r["r_addend"] == -4 and body[off:off+4] == bytes(4),
                  "operand destination/addend")
            if len(spec) == 3:
                check(kind == 9 and spec[1] in symbol.name and refs[dest] == spec[2]
                      and raw[off-2:off] == b"\xff\x15", "GOT call")
                source = symbol.name
            else:
                source = elf.get_section(symbol["st_shndx"]).name
                length, line, col = struct.unpack_from("<QII", data, dest-8192+8)
                path = data[refs[dest]:refs[dest]+length].decode()
                check(kind == 2 and source.startswith(".data.rel.ro")
                      and (path, line, col) == spec[1:], "panic Location")
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            edges.append(dict(operand=va+off, source=source, target=spec, relative=refs[dest]))
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"], "non-relocation difference")
        # Corrupt the entry opcode, truncate the symbol and redirect a GOT call.
        changed = bytes([body[0] ^ 1]) + body[1:]
        check(not compare(changed, raw, masks)["relocation_qualified"], "opcode control")
        try:
            compare(body[:-1], raw, masks)
        except ValueError:
            pass
        else:
            raise ValueError("short symbol accepted")
        pos = next(m["offset"] for m in masks if m["kind"] == 9)
        bad = bytearray(raw)
        bad[pos] ^= 1
        check(compare(body, bad, masks)["relocation_qualified"], "masked control")
        try:
            destination(bad, va, pos, rel32(raw, va, pos))
        except ValueError:
            pass
        else:
            raise ValueError("accepted redirected call")
        records.append(dict(**fde, name=name, caller=caller, call=call, call_hex=site.hex(),
                            target_frame=dst_frame.hex(), object_frame=src_frame.hex(),
                            source_offset=len(blob), source_body_sha256=sha(body),
                            target_body_sha256=sha(raw), relocations=masks, edges=edges,
                            redirected_operand=pos, guards=boundaries(raw, va), **metrics))
        blob += body
    return blob, records


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=f"{r['name']} five-digit scale and metadata cap ({r['start']:#x})",
                            component="assets", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "node #115 digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler")
    src = (HERE / "ticks.rs").relative_to(ROOT)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        objects = []
        for i in range(2):
            path = Path(tmp) / f"build{i}.o"
            subprocess.run([*FLAGS, src, "-o", path], cwd=ROOT, check=True)
            objects.append(path.read_bytes())
    check(objects[0] == objects[1], "nondeterministic object")
    blob, results = analyze(data, objects[0])
    doc = dict(target_sha256=DIGEST, flags=FLAGS, compiler=version, builds=2,
               object_sha256=sha(objects[0]), source_sha256=sha((ROOT/src).read_bytes()),
               records=results)
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-004 #115", DIGEST, "two identical objects", sha(objects[0]))
    for r in results:
        print(r["guards"])
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "relocations, non-relocation differences",
              r["non_relocation_difference_offsets"])
        print("opcode and short-body controls passed, masked redirect detected at", r["redirected_operand"])
