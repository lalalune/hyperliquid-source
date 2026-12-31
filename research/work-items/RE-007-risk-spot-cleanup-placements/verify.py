"""RE-007 #3916. Bind two existing Rust compilations to five distinct cleanup sites."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
import elftools

HERE = Path(__file__).resolve().parent
ROOT = Path("research/work-items")
HISTORY = ROOT / "RE-007-risk-settled-outcome-drop"
h = runpy.run_path(str(HISTORY / "verify.py"))
spot, v, need, elf, name = (h[k] for k in ("drop", "v", "need", "elf", "name"))
SPOT = h["BASE"]
OUTER = 0x1db5790
# History drop, parent, then four local helpers in order of the PLT32 fields.
GROUPS = {
    0x1d927d0: (OUTER, 0x1da63a0, 0x1da6080, 0x1d97ea0, 0x1da4d50),
    0x2a92e30: (0x2ac0ff0, 0x2aa8f40, 0x2aa8b00, 0x2a99730, 0x2aa6ea0),
    0x2c81cd0: (0x2ca4860, 0x2c92020, 0x2c91c50, 0x2c87390, 0x2c91350),
    0x2dd6f00: (0x2e011c0, 0x2dec110, 0x2debc40, 0x2ddb940, 0x2de94d0),
}
HLOCAL = [0x18943d0, 0x1893e40, 0x187ec50, 0x1890b10]
SLOCAL = {
    0x189e820: 0x1dabe80, 0x18796c0: 0x1d927d0, 0x187b8d0: 0x1d94a30,
    0x1881260: 0x1d9a110, 0x18ab380: 0x1db89d0, 0x187d530: 0x1d96650,
    0x187ea90: 0x1d97b90, 0x1888160: 0x1d9fc40, 0x1879b50: 0x1d92bb0,
    0x18a6950: 0x1db42c0,
}


def xrefs(t, md, start, end, expected):
    need(start + t.fde_extent(start) == end, "caller extent")
    raw = t.read(start, end-start)
    ins = list(md.disasm(raw, start))
    need(ins[-1].address + ins[-1].size == end, "caller decode")
    hits = [(i.address, i.mnemonic, i.operands[0].imm) for i in ins
            if i.mnemonic in ("jmp", "call") and i.op_str.startswith("0x")
            and i.operands[0].imm in {*GROUPS, OUTER}]
    need(hits == expected, "xref")
    if end-start == 3602:
        need([i.address-start for i in ins if i.mnemonic == "add" and
              i.op_str == "rbx, 0x3b8"] == [0xa50, 0xd61], "member offset")
    for address, op, dest in hits:
        print("xref", hex(start), hex(end), hex(address), op, hex(dest), t.read(address-24, 29).hex())


def helper_checks(t, md, funcs, bound, history):
    matches = shared = 0
    for key, (code, fields) in funcs.items():
        va = bound[key]
        raw = t.read(va, t.fde_extent(va))
        delta = None
        if len(code) == len(raw):
            delta = elf.bp.compare(code, raw, elf.strip(fields))["non_relocation_difference_offsets"]
        print("helper", hex(va), len(code), len(raw), elf.sha(code), elf.sha(raw), delta)
        if delta != []:
            continue
        matches += 1
        linked = bytearray(code)
        for f in fields:
            offset = f["offset"]
            target = va + offset - f["addend"] + struct.unpack_from("<i", raw, offset)[0]
            if name(f) in bound:
                need(bound[name(f)] == target, "shared binding")
                shared += 1
            elif history:
                need(va == 0x23257d0 and (offset, target) in
                     ((0x2c, 0x24722c0), (0x7d, 0x2304c50)), "additional edge")
            need(f["width"] == 4 and code[offset:offset+4] == bytes(4), "placeholder")
            struct.pack_into("<i", linked, offset, target + f["addend"] - va - offset)
        need(linked == raw, "helper bytes")
        if history:
            need(list(v["destinations"](md, raw, va)) ==
                 [int(x["resolved"], 16) for x in elf.resolve([dict(f) for f in fields], raw, va)],
                 "helper operands")
    print("matches", matches, len(funcs), "shared", shared)
    need((matches, len(funcs), shared) == ((6, 6, 28) if history else (11, 22, 49)), "helpers")


def check(t, frames, md, va, changes, sym, unit, again, helpers):
    history = va != OUTER
    packet, seed, place = ((HISTORY, 0x18796c0, h["place"]) if history
                           else (SPOT, 0x18a7e30, v["place"]))
    code, rel, path = unit
    prior = json.loads((packet / "records.json").read_bytes())[hex(seed)]
    need(code == (packet / f"{seed:x}.bin").read_bytes() and unit[:2] == again[:2], "source")
    old = [int(r["resolved"], 16) for r in prior["relocations"]]
    expected = [changes.get(a, a) for a in old]
    raw = t.read(va, t.fde_extent(va))
    need(set(changes) <= set(old) and expected == list(v["destinations"](md, raw, va)), "bindings")
    linked, bound = place(code, rel, va, expected)
    need(linked == raw and place(code, rel, va, old)[0] != raw, "placement")
    result = elf.bp.compare(code, raw, elf.strip(rel))
    need(result["relocation_qualified"], "masked")
    print(hex(va), "source", hex(seed), elf.sha(code), "target", raw.hex())
    print("bytes", result["raw_equal_bytes"], len(raw), "outside", result["equal_non_relocation_bytes"],
          "fields", len(rel), "changed", sum(a != b for a, b in zip(old, expected)))
    obj, dst = v["frame"](path, sym), frames.frame(va)
    need(obj == v["frame"](again[2], sym), "repeat frame")
    print("FDE", hex(dst["fde"]), "LSDA", hex(dst["lsda_va"]), len(dst["sites"]), "sites")
    for key in ("range", "cie", "personality", "cfa", "lsda", "sites", "types", "filters"):
        need(obj[key] == dst[key], key)
        print(key, dst[key].hex() if isinstance(dst[key], bytes) else dst[key])
    helper_checks(t, md, helpers, bound, history)
    for shift in (-1, 1):
        need(t.read(va+shift, len(raw)) != linked, "boundary")
    for i in range(len(code)):
        bad = bytearray(raw)
        bad[i] ^= 1
        need(bad != linked, "placed byte")
    spot["corrupt"](code, rel, expected, raw, va, place)
    if history:
        for other, group in GROUPS.items():
            mapping = dict(zip(HLOCAL, group[1:], strict=True))
            alternative = [mapping.get(a, a) for a in old]
            need((place(code, rel, va, alternative)[0] == raw) == (other == va), "cross binding")
    return dict(start=va, end=va+len(raw), sha256=elf.TARGET_SHA256, target="node115",
                symbol=sym, source_body_sha256=elf.sha(code), target_body_sha256=elf.sha(raw),
                relocations=elf.resolve([dict(r) for r in rel], raw, va), **result)


def main(outer, inner, write):
    t, frames = elf.Target(), v["uw"].load_target()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    print("node #115", elf.TARGET_SHA256, "python", sys.version.split()[0],
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    xrefs(t, md, 0x1eeeca0, 0x1ef2ffb, [(0x1ef06b8, "call", 0x1d927d0),
        (0x1ef0dea, "call", OUTER), (0x1ef2e18, "call", 0x1d927d0)])
    xrefs(t, md, 0x1f7e100, 0x1f82681, [(a, "call", OUTER) for a in (
        0x1f7ec5c, 0x1f7fd05, 0x1f803ef, 0x1f81351, 0x1f821de, 0x1f821f7, 0x1f82648)])
    sym, a, helpers, _ = spot["build"](outer / "a")
    symbol, b, repeat, _ = spot["build"](outer / "b")
    need(sym == symbol and helpers == repeat, "parent repeat")
    records = {hex(OUTER): check(t, frames, md, OUTER, SLOCAL, sym, a, b, helpers)}
    sym, a, helpers = h["build"](inner / "first")
    symbol, b, repeat = h["build"](inner / "second")
    need(sym == symbol and helpers == repeat, "history repeat")
    for va, (caller, *local) in GROUPS.items():
        size, jump, call = (1730, 0x4f8, 0x6af) if caller == OUTER else (3602, 0xa68, 0xd6b)
        xrefs(t, md, caller, caller+size, [(caller+jump, "jmp", va), (caller+call, "call", va)])
        records[hex(va)] = check(t, frames, md, va, dict(zip(HLOCAL, local, strict=True)),
                                 sym, a, b, helpers)
    data = (json.dumps(records, indent=2, sort_keys=True)+"\n").encode()
    file = HERE / "records.json"
    if write:
        file.write_bytes(data)
    need(v["stable"](file.read_bytes()) == v["stable"](data), "records")
    print("records.json", elf.sha(file.read_bytes()))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:] == ["--write"])
