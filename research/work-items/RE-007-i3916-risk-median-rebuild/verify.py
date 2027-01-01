#!/usr/bin/env python3
"""RE-007: relocation-qualified rebuild of the #115 median 0x452aec0.

Default (no build): compares the committed rebuilt body (bodies.bin) with the complete #115
FDE through tools/byte_progress.compare and the relocation fields recorded in records.json,
checks that every GOT call of the target reads a slot the binary relocates, that the sort slot
0x64e91d0 holds driftsort_main 0x36eeba0, and runs negative controls that must be rejected.

    python3 verify.py             # committed evidence only (seconds)
    python3 verify.py --rebuild   # also rebuild src/node115-risk-median (rustc 1.95.0, offline,
                                  # --locked) and require the same bytes and relocations; then
                                  # compare driftsort_main 0x36eeba0 by instruction as a cross-check
    python3 verify.py --write     # rebuild and rewrite bodies.bin / records.json
"""
import hashlib
import json
import os
import pathlib
import re
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import capstone  # noqa: E402
from byte_progress import compare as reloc_compare  # noqa: E402
from x86_115 import load_image  # noqa: E402

CRATE = ROOT / "src" / "node115-risk-median"
TARGET_DIR = ROOT / "work" / "target-median-rebuild"
FLAGS = "-C symbol-mangling-version=v0 -C save-temps"
MEDIAN, SORT, SORT_SLOT = 0x452AEC0, 0x36EEBA0, 0x64E91D0
MEDIAN_SYM = "6median6median"
SORT_SYM = "3cmp3Ord3cmpE0INtNtB18_3vec3VecyEECs"
KINDS = {"PLT32": 4, "GOTPCREL": 9, "PC32": 2, "GOTPCRELX": 41, "REX_GOTPCRELX": 42}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
SHA = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731


def build():
    env = dict(os.environ, CARGO_TARGET_DIR=str(TARGET_DIR), RUSTFLAGS=FLAGS)
    subprocess.run(["cargo", "+1.95.0", "build", "-q", "--release", "--offline", "--locked",
                    "--bin", "recon"], cwd=CRATE, env=env, check=True)
    return TARGET_DIR / "release" / "recon"


def symbol_bytes(elf, needle):
    out = subprocess.run(["nm", "-S", "--defined-only", str(elf)], capture_output=True,
                         text=True, check=True).stdout
    rows = [l.split() for l in out.splitlines() if len(l.split()) == 4 and needle in l.split()[3]]
    assert len(rows) == 1, (needle, rows)
    addr, size = int(rows[0][0], 16), int(rows[0][1], 16)
    data = elf.read_bytes()
    shoff, = struct.unpack_from("<Q", data, 0x28)
    entsize, count = struct.unpack_from("<HH", data, 0x3A)
    for i in range(count):
        _, kind, _, sa, so, ss = struct.unpack_from("<IIQQQQ", data, shoff + i * entsize)
        if kind == 1 and sa <= addr < sa + ss:
            return rows[0][3], addr, data[so + addr - sa:so + addr - sa + size]
    raise ValueError(needle)


def object_relocations(symbol):
    """Relocations of `symbol` in the post-LTO object that defines it (offsets from its start)."""
    found = []
    for obj in sorted((TARGET_DIR / "release" / "deps").glob("recon-*.rcgu.o")):
        dump = subprocess.run(["objdump", "-dr", str(obj)], capture_output=True, text=True).stdout
        m = re.search(r"^([0-9a-f]+) <%s>:\n(.*?)(?:\n\n|\Z)" % re.escape(symbol), dump, re.S | re.M)
        if not m:
            continue
        base = int(m.group(1), 16)
        for off, kind, sym, add in re.findall(r"^\s+([0-9a-f]+): R_X86_64_(\w+)\s+(\S+?)([-+]0x[0-9a-f]+)$",
                                              m.group(2), re.M):
            found.append({"offset": int(off, 16) - base, "width": 4, "kind": KINDS[kind],
                          "addend": int(add, 16), "symbol": sym})
        found.append(obj.name)
    assert found and isinstance(found[-1], str), symbol
    return found[:-1], found[-1]


def rows(code, base):
    ins = list(MD.disasm(code, base))
    index = {i.address: k for k, i in enumerate(ins)}
    out = []
    for i in ins:
        b = bytearray(i.bytes)
        kind = "plain"
        if i.mnemonic == "call":
            kind, b = "call", None
        elif i.group(capstone.CS_GRP_JUMP) and i.operands and i.operands[0].type == capstone.CS_OP_IMM:
            kind = "branch"
            b = (i.mnemonic, index.get(i.operands[0].imm, -1))
        elif "rip" in i.op_str and i.disp_size:
            b[i.disp_offset:i.disp_offset + i.disp_size] = bytes(i.disp_size)
        out.append((kind, bytes(b) if isinstance(b, bytearray) else b, i))
    return out


def insn_compare(target, mine, s, addr):
    a, b = rows(target, s), rows(mine, addr)
    diffs = [k for k, (x, y) in enumerate(zip(a, b)) if x[1] != y[1] or x[0] != y[0]]
    diffs += list(range(min(len(a), len(b)), max(len(a), len(b))))
    return len(a), len(b), diffs


def fde_bytes(image, start):
    s, e = image.exact_fde(start)
    off = image.offset(s)
    return s, bytes(image.blob[off:off + e - s])


def qualified(source, target, relocations):
    try:
        return reloc_compare(source, target, relocations)["relocation_qualified"]
    except Exception:  # unequal extents or invalid masks are rejections
        return False


def fde_or_none(image, va):
    try:
        return image.fde(va)
    except Exception:
        return None


def got_calls(code, base):
    """(offset of the disp32 field, slot) for every `call *disp(%rip)`."""
    return [(i.address - base + i.disp_offset, i.address + i.size + i.disp)
            for i in MD.disasm(code, base) if i.bytes[:2] == b"\xff\x15"]


def rebuild(write):
    image = load_image()
    s, target = fde_bytes(image, MEDIAN)
    elf = build()
    sym, addr, mine = symbol_bytes(elf, MEDIAN_SYM)
    relocs, obj = object_relocations(sym)
    lines = ["rebuilt %s: %d B at %#x in the linked binary; relocations from %s"
             % (sym, len(mine), addr, obj.split(".rcgu.o")[0].split(".", 1)[1])]
    if write:
        (HERE / "bodies.bin").write_bytes(mine)
        doc = json.loads((HERE / "records.json").read_text())
        rec = doc["records"][0]
        rec.update(built_bytes=len(mine), source_body_sha256=SHA(mine), relocations=relocs,
                   **{k: v for k, v in reloc_compare(mine, target, relocs).items()
                      if k not in ("raw_difference_offsets",)})
        (HERE / "records.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    rec = json.loads((HERE / "records.json").read_text())["records"][0]
    # The link address of the rebuild moves when other linked code changes, so only the
    # relocation fields (displacements of the linked rebuild) may differ from bodies.bin.
    committed = (HERE / "bodies.bin").read_bytes()
    fields = {r["offset"] + k for r in rec["relocations"] for k in range(r["width"])}
    moved = {i for i, (x, y) in enumerate(zip(mine, committed)) if x != y}
    ok = len(mine) == len(committed) and moved <= fields
    ok &= [{k: r[k] for k in ("offset", "width", "kind", "addend")} for r in relocs] == \
          [{k: r[k] for k in ("offset", "width", "kind", "addend")} for r in rec["relocations"]]
    lines.append("rebuild equals committed bodies.bin outside relocation fields (%d field bytes moved) "
                 "and has the same relocation records: %s" % (len(moved), ok))
    na, nb, diffs = insn_compare(target, mine, s, addr)
    lines.append("median %#x: %d/%d instructions, %d instruction differences" % (s, na, nb, len(diffs)))
    ok &= not diffs
    s2, t2 = fde_bytes(image, SORT)
    _, a2, m2 = symbol_bytes(elf, SORT_SYM)
    na, nb, diffs = insn_compare(t2, m2, s2, a2)
    lines.append("cross-check driftsort_main %#x (registered elsewhere): %d B vs %d B, %d/%d "
                 "instructions, %d instruction differences" % (s2, len(t2), len(m2), na, nb, len(diffs)))
    ok &= not diffs and len(t2) == len(m2)
    return ok, lines


def main():
    lines, ok = [], True
    if "--write" in sys.argv or "--rebuild" in sys.argv:
        ok, lines = rebuild("--write" in sys.argv)
    image = load_image()
    doc = json.loads((HERE / "records.json").read_text())
    rec = doc["records"][0]
    body = (HERE / "bodies.bin").read_bytes()
    s, target = fde_bytes(image, MEDIAN)
    ok &= (s, s + len(target)) == (rec["start"], rec["end"]) == (MEDIAN, MEDIAN + 340)
    ok &= SHA(target) == rec["target_body_sha256"] and SHA(body) == rec["source_body_sha256"]
    relocs = rec["relocations"]
    result = reloc_compare(body, target, relocs)
    ok &= result["relocation_qualified"] and result["non_relocation_difference_offsets"] == []
    lines.append("median %#x..%#x: %d B, raw-equal %d, relocation bytes %d, non-relocation %d/%d equal, "
                 "relocation-qualified %s" % (s, s + len(target), result["bytes"], result["raw_equal_bytes"],
                                              result["relocation_bytes"], result["equal_non_relocation_bytes"],
                                              result["non_relocation_bytes"], result["relocation_qualified"]))
    # Every GOT call field of the target is a recorded GOTPCREL field, and every slot is relocated.
    calls = got_calls(target, s)
    got_fields = sorted(r["offset"] for r in relocs if r["kind"] == 9)
    relative = image.relative()
    dyn = {slot for slot, _, _, _ in image.relocations()}
    slots_ok = [off for off, _ in calls] == got_fields and all(slot in dyn for _, slot in calls)
    sort_slot = [slot for _, slot in calls if relative.get(slot) == SORT]
    slots_ok &= sort_slot == [SORT_SLOT]
    ok &= slots_ok
    lines.append("target GOT calls %d = recorded GOTPCREL fields; slots relocated; sort slot %s -> %#x: %s"
                 % (len(calls), ",".join("%#x" % x for x in sort_slot), SORT, slots_ok))
    # Negative controls: each must be rejected.
    controls = []
    plain = [i for i in range(len(target)) if all(not (r["offset"] <= i < r["offset"] + 4) for r in relocs)]
    for at in (plain[0], plain[len(plain) // 2], plain[-1]):
        flipped = bytearray(body)
        flipped[at] ^= 0x01
        controls.append(("flipped rebuilt byte +%#x" % at, qualified(bytes(flipped), target, relocs)))
    controls.append(("one relocation record dropped", qualified(body, target, relocs[1:])))
    shifted = [dict(r, offset=r["offset"] + 1) if k == 0 else r for k, r in enumerate(relocs)]
    controls.append(("first relocation field shifted by one", qualified(body, target, shifted)))
    _, wrong = fde_bytes(image, SORT)
    controls.append(("body against driftsort_main 0x36eeba0", qualified(body, wrong, relocs)))
    nxt = next(image.fde(va) for va in range(MEDIAN + 340, MEDIAN + 400) if fde_or_none(image, va))
    controls.append(("body against the next FDE %#x" % nxt[0], qualified(body, fde_bytes(image, nxt[0])[1], relocs)))
    direct = bytearray(target)  # the binary-crate shape: direct e8 call instead of ff 15 (one byte shorter)
    at = next(off for off, slot in calls if slot == SORT_SLOT) - 2
    direct[at:at + 6] = b"\xe8\x00\x00\x00\x00"
    controls.append(("binary-crate shape (direct e8 sort call, 339 B)", qualified(bytes(direct), target, relocs)))
    rejected = sum(1 for _, q in controls if not q)
    for name, q in controls:
        lines.append("  control %s: %s" % (name, "accepted (FAIL)" if q else "rejected"))
    ok &= rejected == len(controls)
    lines.append("1/1 complete FDE relocation-qualified, %d target bytes, %d raw-equal bytes, "
                 "%d non-relocation differences, %d negative controls rejected"
                 % (len(target), result["raw_equal_bytes"], len(result["non_relocation_difference_offsets"]),
                    rejected))
    print("\n".join(lines))
    print("OK" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
