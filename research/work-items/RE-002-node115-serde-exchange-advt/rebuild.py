"""Validate the missing Exchange advt constructor and retain its scheduling mismatch."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
VISITOR = "RE-002-node115-serde-exchange-byte-visitor"
PRIOR = "RE-002-node115-serde-exchange-expected"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CTOR, SLOT, DROP, PAIR = 0x3C31160, 0x64E27C8, 0x36D9560, 0x4513B0
PLT = 0x63F0A50


def digest(data):
    return sha256(data).hexdigest()


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def stores(blob, va, literal):
    """Interpret only the nine individual moves between the name byte store and the vector init."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    regs = {"rax": "allocated_name"}
    stack = {0: "empty_map_low", 16: "empty_map_high"}
    writes = {}
    offsets = []
    pair = None
    code = list(md.disasm(blob[54:101], va+54))
    check(len(code) == 9 and sum(i.size for i in code) == 47, "move block")
    for ins in code:
        check(ins.mnemonic in ("mov", "movups", "movaps"), "move instruction")
        dest, src = ins.operands
        check(dest.size == src.size, "width")
        if src.type == X86_OP_REG:
            value = regs[ins.reg_name(src.reg)]
        elif src.type == X86_OP_IMM:
            value = src.imm
        else:
            check(src.type == X86_OP_MEM and src.size == 16 and not src.mem.index, "load")
            base = ins.reg_name(src.mem.base)
            if base == "rsp":
                value = stack[src.mem.disp]
            else:
                check(base == "rip", "constant")
                pair = ins.address + ins.size + src.mem.disp
                value = list(struct.unpack("<dd", literal))
        if dest.type == X86_OP_REG:
            regs[ins.reg_name(dest.reg)] = value
        else:
            check(dest.type == X86_OP_MEM and ins.reg_name(dest.mem.base) == "rbx"
                  and not dest.mem.index and dest.mem.disp not in writes, "destination")
            offsets.append(dest.mem.disp)
            writes[dest.mem.disp] = [dest.size, value]
    expected = {0: [8, 2], 8: [8, "allocated_name"], 16: [8, 2], 24: [16, "empty_map_low"],
                40: [16, "empty_map_high"], 56: [16, [0.5, 0.99]]}
    check(writes == expected, "unexpected stores")
    return dict(order=offsets, effects=writes, literal_destination=pair)


def verify(root, previous, build):
    sys.path.insert(0, str(root/"tools"))
    from byte_progress import compare
    from fde_extents import fde_extents
    items = root/"research/work-items"
    api = runpy.run_path(str(items/"RE-001-node115-lock-name/rebuild.py"))
    tools = runpy.run_path(str(items/PRIOR/"rebuild.py"))
    img = (root/"artifacts/node/115/hl-node").read_bytes()
    check(digest(img) == TARGET, "target")
    dyn = api["PREV"]["relative_relocations"](img)
    imports = api["LIFE"]["dynamic_symbols"](img)
    frames = {r["start"]: r for r in fde_extents(img)[1] if r["section"] == ".text"}

    def read(va, size):
        return api["read_va"](img, va, size)

    def body(va):
        return read(va, frames[va]["end"] - va)

    old = tools["Objects"](api, previous/"direct")
    new = tools["Objects"](api, build/"direct")
    check(old.code == new.code == (items/VISITOR/"bodies.bin").read_bytes(), "parent")
    parents = json.loads((items/VISITOR/"records.json").read_text(encoding="utf-8"))["records"]
    sites = []
    check(dyn[SLOT] == CTOR, "constructor GOT")
    for row in parents:
        pc = row["start"]
        data = body(pc)
        check(digest(data) == row["target_body_sha256"], "caller")
        check(data[0x30A2:0x30A4] == b"\xff\x15"
              and tools["edge"](data, pc, 0x30A4) == SLOT, "default call")
        sites.append(pc+0x30A2)

    def constructor(objects):
        (ref,) = [ref for ref in objects.get(objects.parent)[1] if "no_advt" in ref[3]]
        check(ref[:3] == (0x30A4, 9, -4), "constructor reference")
        return ref[3]

    prior = old.get(constructor(old))[0]
    name = constructor(new)
    obj, sym = new.defs[name][0]
    code, refs = new.get(name)
    actual = body(CTOR)
    check(len(prior) == 172 and len(code) == len(actual) == 204, "sizes")
    rawrefs = sorted(obj.rels(sym[2]))
    constant = rawrefs[1][3]
    literal = obj.section(constant[2])[constant[3]:constant[3]+16]
    check(literal == read(PAIR, 16) == struct.pack("<dd", .5, .99), "quorum pair")
    check(code[52:54] == actual[52:54] == b"at", "name")
    source = stores(code, 0, literal)
    target = stores(actual, CTOR, read(PAIR, 16))
    check(target["literal_destination"] == PAIR and source["literal_destination"] == 97, "RIP")
    check(source["effects"] == target["effects"] and source["order"] != target["order"], "schedule")
    rejected = []
    for pos in (74, 83, 99):
        bad = bytearray(code)
        bad[pos] ^= 1
        try:
            stores(bad, 0, literal)
        except (ValueError, KeyError):
            rejected.append(pos)
    check(len(rejected) == 3, "controls")
    check(read(PLT, 2) == b"\xff\x25"
          and imports[tools["edge"](read(PLT, 6), PLT, 2)] == "_Unwind_Resume", "unwind")
    for slot, dest in [(0x64DF480, 0x6355830), (0x64DF498, 0x141E264),
                       (0x64DF4C0, 0x1680CAB), (0x64DF4A0, 0x635DE30)]:
        check(dyn[slot] == dest and dest in frames, "GOT")

    def place(blob, links, pc, bindings):
        check(len(links) == len(bindings), "edge count")
        placed = bytearray(blob)
        fields = []
        for (i, kind, add, symbol), (role, expected_kind, dest) in zip(links, bindings):
            check(kind == expected_kind and role in symbol and add == -4 and blob[i:i+4] == bytes(4),
                  ("field", i, role))
            struct.pack_into("<i", placed, i, dest-i-pc-4)
            fields.append(dict(offset=i, kind=kind, width=4, addend=add, role=role, target=dest))
        return placed, fields, compare(blob, body(pc), fields)

    bindings = [("_rjem_je_malloc", 9, 0x64DF480), (".LCPI", 2, PAIR), ("handle_error", 9, 0x64DF498),
                ("drop_in_place", 4, DROP), ("_Unwind_Resume", 4, PLT), ("panic_in_cleanup", 9, 0x64DF4C0)]
    linked, fields, comparison = place(code, refs, CTOR, bindings)
    diff = [i for i, (x, y) in enumerate(zip(linked, actual)) if x != y]
    check(not comparison["relocation_qualified"] and all(54 <= i < 101 for i in diff)
          and len(comparison["non_relocation_difference_offsets"]) == 39, "remaining gap")
    check(refs[1][0] == 93 and tools["edge"](actual, CTOR, 76) == PAIR, "different literal sites")
    lsda = obj.section(obj.by_name[".gcc_except_table."+name])
    check(read(frames[CTOR]["lsda"], len(lsda)) == lsda, "LSDA")
    cfi = api["LIFE"]["program_frames"](img, frames[CTOR], obj, sym)
    l, r = (bytes.fromhex(cfi[k]) for k in ("source_cie", "target_cie"))
    check(l == r[:19]+bytes(4)+r[23:], "CIE")
    cleanup = refs[3][3]
    check("5L1Map" in cleanup and "10AbciDigest" in cleanup and "14UniqueKeyState" in cleanup, "type")
    child, childrefs = new.get(cleanup)
    sd = ("sdallocx", 9, 0x64DF4A0)
    rows = ("drop_in_place", 4, 0x4532A90)
    duties = [("BTreeMap", 4, 0x3934410), rows, rows, sd, rows, sd, bindings[4], bindings[5]]
    moved, childfields, result = place(child, childrefs, DROP, duties)
    check(result["relocation_qualified"] and moved == body(DROP), "cleanup")
    for i in range(len(childfields)):
        check(not compare(child, moved, childfields[:i]+childfields[i+1:])["relocation_qualified"], "omission")
    proof = dict(target=TARGET, parents=sites, slot=SLOT, start=CTOR, end=frames[CTOR]["end"],
                 source_sha256=digest(code), native_sha256=digest(actual), comparison=comparison,
                 source_stores=source, target_stores=target, rejected=rejected, fields=fields,
                 lsda=lsda.hex(), unwind=cfi, placed_differences=diff, pair=literal.hex(),
                 control=dict(offset=len(code), length=len(prior), sha256=digest(prior)),
                 cleanup=dict(start=DROP, offset=len(code)+len(prior), length=len(child), fields=childfields,
                              comparison=result, source_sha256=digest(child), placed_sha256=digest(moved)))
    return code+prior+child, proof


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("previous", type=Path)
    p.add_argument("build", type=Path)
    p.add_argument("--root", type=Path, default=HERE.parents[2])
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    data, row = verify(args.root.resolve(), args.previous, args.build)
    for name, content in [("bodies.bin", data), ("records.json", (json.dumps(row, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, "drift in "+name)
        print(name, digest(content))
    print("node", TARGET, "LSDA", len(row["lsda"])//2, "rejected", row["rejected"])
    for item in (row, row["cleanup"]):
        m = item["comparison"]
        print(hex(item["start"]), m["raw_equal_bytes"], "/", m["bytes"], "raw",
              m["equal_non_relocation_bytes"], "/", m["non_relocation_bytes"], "outside fields")
    print("placed constructor differences", len(row["placed_differences"]))
