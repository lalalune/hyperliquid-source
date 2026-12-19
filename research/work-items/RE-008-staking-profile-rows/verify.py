"""RE-008 #3928. Follow both JSON profile paths into the row constructor."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
prev = HERE.parent/"RE-008-staking-json-validator-profiles"
model = runpy.run_path(str(prev/"verify.py"))
tree, state, shared, visitors, sha = (model[k] for k in ("tree", "state", "shared", "visitors", "sha"))
v = tree["v"]
ROOT = 0x2daddc0
IMPORTS = {0x64df508: "memcpy", 0x64df568: "memmove", 0x64dfb50: "memcmp"}
GOT = {
    **tree["prior"]["GOT"], 0x64df480: ("_rjem_malloc", 0x6355830),
    0x64df588: ("_rjem_realloc", 0x635a7a0), 0x64df490: ("handle_alloc_error", 0x141e251),
    0x64df498: ("handle_error", 0x141e264), 0x64df730: ("5panic", 0x1680e60),
    0x64e85f8: ("driftsort_main", 0x36e86b0), 0x64e53c8: ("driftsort_main", 0x36e2db0),
}


def register_calls(ops):
    """Trace register calls through ordinary predecessors, including the second memcpy."""
    pred = defaultdict(set)
    for pc, q in ops.items():
        if q.mnemonic.startswith("j"):
            target = int(q.op_str, 16) if q.op_str.startswith("0x") else None
            if target in ops:
                pred[target].add(pc)
            else:
                assert q.mnemonic == "jmp" and "rip" in q.op_str
        if q.mnemonic not in ("jmp", "ret", "ud2", "int3") and pc+q.size in ops:
            pred[pc+q.size].add(pc)
    result = {}
    for pc, q in ops.items():
        if q.mnemonic != "call" or q.bytes[0] == 232 or "rip" in q.op_str:
            continue
        work = [(pc, q.op_str)]
        seen, loads = set(), set()
        while work:
            at, reg = work.pop()
            if (at, reg) in seen:
                continue
            seen.add((at, reg))
            assert reg in ("rax", "rbx", "rbp", "r12", "r13", "r14", "r15")
            aliases = {reg+s for s in ("", "b", "w", "d")} if reg[-1].isdigit() else {
                reg, "e"+reg[1:], reg[1:], reg[1]+"h", reg[1]+"l", "bpl"}
            assert pred[at]
            for src in pred[at]:
                op = ops[src]
                if op.mnemonic == "nop" and not pred[src]:
                    continue
                assert reg != "rax" or op.mnemonic != "call"
                if aliases.isdisjoint(op.reg_name(r) for r in op.regs_access()[1]):
                    work.append((src, reg))
                elif src == 0x1cf8377:
                    assert op.mnemonic == "mov" and op.op_str == "rax, rbx" and reg == "rax"
                    work.append((src, "rbx"))
                else:
                    assert op.mnemonic == "mov" and op.op_str.startswith(reg+", qword ptr [rip")
                    loads.add((src, v.destination(op)))
        assert loads and len({slot for _, slot in loads}) == 1
        result[hex(pc)] = [[hex(src), hex(slot)] for src, slot in sorted(loads)]
    return result


def imports():
    with open("artifacts/node/115/hl-node", "rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".dynsym")
        slots = {}
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            a = r["r_offset"]
            if a in IMPORTS:
                assert r["r_info_type"] == 6 and r["r_addend"] == 0 and a not in slots
                slots[a] = symbols.get_symbol(r["r_info_sym"]).name
        assert slots == IMPORTS


def run(t, path):
    _, funcs, defs = model["p"]["load"](path)
    objects = list(dict.fromkeys(o for o, _ in funcs.values()))
    rows, callers, data, bindings = {}, {}, {}, {}
    old = json.loads((prev/"records.json").read_text())

    def define(o, s):
        if isinstance(s["st_shndx"], int):
            return o, s
        return defs[s.name]

    def function(o, s):
        o, s = define(o, s)
        sec = s["st_shndx"]
        name = s.name or o.sections[sec].name.removeprefix(".text.")
        f, = [f for f in o.funcs if f[3] == sec and f[0] == name]
        assert f[4] == s["st_value"] == 0
        return o, f

    def constant(o, s, dst):
        o, s = define(o, s)
        j, at, _ = o.referent(s, 0)
        raw = o.bytes(j)
        assert at == 0 and raw == t.read(dst, len(raw)) and raw
        result = dict(raw=raw.hex())
        if o.relocs.get(j):
            (x, (k, ref, add)), = o.relocs[j].items()
            assert (x, k, len(raw)) == (0, 1, 24)
            obj, sym = define(o, ref)
            b, i, _ = obj.referent(sym, add)
            size, line, col = struct.unpack_from("<QII", raw, 8)
            body = obj.bytes(b)[i:i+size]
            assert body == t.read(t.rel[dst], size) and body.endswith(b".rs")
            result.update(pointer=hex(t.rel[dst]), path=body.decode(), line=line, column=col)
        return result

    def visit(a, o, f):
        key = hex(a)
        n, code, fields, sec, pos = f
        assert 0x1400000 <= a < 0x2feb3b0 and a in t.fde and not pos
        assert bindings.setdefault((o, sec, n), a) == a
        label = [objects.index(o), sec, n]
        if key in rows and label in rows[key]["definitions"]:
            return
        mask = shared["helper"](t, a, f)
        native = t.read(a, t.fde[a]-a)
        row = dict(**mask, source=code.hex())
        if a == 0x22c8870:
            assert not mask["qualified"] and (len(code), len(native)) == (344, 345)
            rows[key] = dict(**row, definitions=[label])
            return
        assert mask["qualified"], (key, len(code), len(native))
        assert "17CValidatorProfile" in n, n
        ops = {q.address: q for q in tree["prior"]["base"]["MD"].disasm(native, a)}
        assert len(native) == sum(q.size for q in ops.values())
        refs = {v.field(q)-a: q for q in ops.values()
                if "rip" in q.op_str or (q.bytes[0] in (232, 233) and not a <= v.destination(q) < t.fde[a])}
        assert sorted(refs) == [x for x, *_ in fields]
        row.update(raw_equal=sum(i == j for i, j in zip(native, code)),
                   unwind=tree["frame"](t, a, o, sec), calls=register_calls(ops))
        for wrong in (native[:-1], t.read(a+1, len(native)), bytes([native[0]^1])+native[1:]):
            assert not visitors.matches(code, wrong, mask["fields"])
        placed = bytearray(code)
        for r, (x, k, s, add) in zip(row["fields"], fields, strict=True):
            dst = v.destination(refs[x])
            assert add == -4 and code[x:x+4] == bytes(4)
            struct.pack_into("<i", placed, x, dst-a-x-4)
            r.update(destination=hex(dst), instruction=refs[x].bytes.hex())
            if k == 4 and s.name != "_Unwind_Resume":
                child, fn = function(o, s)
                r.update(symbol=fn[0])
                visit(dst, child, fn)
            elif k == 4:
                assert dst == 0x63f0a50
                r.update(symbol=s.name)
            elif k == 9:
                if dst in IMPORTS:
                    assert s.name == IMPORTS[dst]
                else:
                    token, target = GOT[dst]
                    assert token in s.name and t.rel[dst] == target
                    r.update(pointee=hex(target))
                r.update(symbol=s.name)
            else:
                assert k == 2
                record = constant(o, s, dst)
                assert data.setdefault(hex(dst), record) == record
        assert placed == native
        for x, *_ in fields:
            placed[x] ^= 1
            assert placed != native and visitors.matches(code, placed, mask["fields"])
            placed[x] ^= 1
        row["placed_sha256"] = sha(placed)
        if key in rows:
            assert row == {k: val for k, val in rows[key].items() if k != "definitions"}
            rows[key]["definitions"].append(label)
        else:
            rows[key] = dict(**row, definitions=[label])

    for a, x in ((0x2793e30, 650), (0x28194a0, 598)):
        prior = old["bodies"][hex(a)]
        o, f = funcs[prior["symbol"]]
        assert prior["source"] == f[1].hex() and shared["helper"](t, a, f)["qualified"]
        s, = [s for y, k, s, d in f[2] if (y, k, d) == (x, 4, -4)]
        q = shared["instructions"](t, a)[a+x-1]
        assert q.bytes[0] == 232 and v.destination(q) == ROOT
        child, fn = function(o, s)
        assert "10CValidator" in fn[0] and "16from_unique_rows" in fn[0]
        callers[hex(a)] = [hex(q.address), q.bytes.hex(), fn[0]]
        visit(ROOT, child, fn)
    assert len(rows) == 14 and len(data) == 7
    sort = rows["0x26c8100"]["definitions"]
    assert len(sort) == 2 and sort[0][:2] == sort[1][:2] and sort[0][2] != sort[1][2]
    left, right = (rows[k] for k in ("0x242ded0", "0x2de0ab0"))
    assert left["source"] == right["source"] and left["target_sha256"] != right["target_sha256"]
    assert left["definitions"][0][0] != right["definitions"][0][0]
    assert left["definitions"][0][2] == right["definitions"][0][2]
    assert sum(len(row.get("calls", {})) for row in rows.values()) == 21
    assert rows["0x1cf7cc0"]["calls"]["0x1cf8393"] == [["0x1cf836e", "0x64df508"]]
    ops = shared["instructions"](t, ROOT)
    for pc, size, jump, dest in [(0x2dadde6, 2, "jae", 0x2dadf5e),
                                 (0x2dadf5e, 21, "jae", 0x2dadf7e),
                                 (0x2dadea0, 64, "jbe", 0x2dadefa)]:
        cmp = ops[pc]
        assert cmp.mnemonic == "cmp" and cmp.op_str.split(", ")[0] == "r12"
        assert int(cmp.op_str.split(", ")[1], 0) == size
        branch = ops[pc+cmp.size]
        assert branch.mnemonic == jump and int(branch.op_str, 16) == dest
    return dict(target_sha256=state.SHA, callers=callers, bodies=rows, data=data)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert args.builds[0].resolve() != args.builds[1].resolve()
    t = state.Target()
    imports()
    r = run(t, args.builds[0])
    assert r == run(t, args.builds[1])
    blob = (json.dumps(r, sort_keys=True, separators=(",", ":"))+"\n").encode()
    path = HERE/"records.json"
    if args.write:
        path.write_bytes(blob)
    assert path.read_bytes() == blob
    print("#115", state.SHA, "records.json", sha(blob))
    hits = [row for row in r["bodies"].values() if row["qualified"]]
    print("distinct", len(hits), "raw", sum(i["raw_equal"] for i in hits),
          "placed", sum(i["length"] for i in hits), "fields", sum(len(i["fields"]) for i in hits))
    print("CFI", sum(len(i["unwind"]["cfi"])//2 for i in hits),
          "LSDA", sum(len(i["unwind"]["table"])//2 for i in hits))
    for a, row in r["bodies"].items():
        if not row["qualified"]:
            print("unequal", a, row["length"], row["target_length"])
            continue
        print(a, row["length"], row["raw_equal"], len(row["fields"]), row["unwind"]["fde"])
