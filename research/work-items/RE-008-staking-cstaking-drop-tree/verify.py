"""RE-008 #3928. Follow the linked CStaking destruction path from serde_json."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import json
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
prior = runpy.run_path(str(ITEMS/"RE-008-staking-epoch-drop-paths/verify.py"))
profile, state, visitors, v, sha = (prior[k] for k in ("profile", "state", "visitors", "v", "sha"))
ROOT, CALLER = 0x1db02e0, 0x1e91e20


def frame(t, a, obj, sec):
    unwind = visitors.unwind(t, a, obj, sec)
    fde = int(unwind["fde"], 16)
    cie = fde+4-int.from_bytes(t.read(fde+4, 4), "little")
    eh, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    pc, = [x for x, (k, s, d) in obj.relocs[eh].items() if (k, s["st_shndx"], d) == (2, sec, 0)]
    data = obj.bytes(eh)
    ref = pc-4-struct.unpack_from("<I", data, pc-4)[0]
    size = 4+struct.unpack_from("<I", data, ref)[0]
    header = bytearray(data[ref:ref+size])
    refs = [(x-ref, k, s, d) for x, (k, s, d) in obj.relocs[eh].items() if ref <= x < ref+size]
    if unwind["lsda"]:
        assert cie == 0x103d604 and header[18] == 0x9b
        (field, k, s, d), = refs
        assert (field, k, s.name, d) == (19, 2, "DW.ref.rust_eh_personality", 0)
        slot = 0x64efa28
        section = s["st_shndx"]
        assert obj.bytes(section) == bytes(8) and t.rel[slot] == 0x5cad7b0
        (off, (k, s, d)), = obj.relocs[section].items()
        assert (off, k, s.name, d) == (0, 1, "rust_eh_personality", 0)
        struct.pack_into("<i", header, field, slot-cie-field)
    else:
        assert cie == 0xca6ed8 and not refs
    assert header == t.read(cie, size)
    size = 4+struct.unpack_from("<I", data, pc-8)[0]
    original = data[pc-8:pc-8+size]
    placed = bytearray(original)
    struct.pack_into("<Ii", placed, 4, fde+4-cie, a-fde-8)
    if unwind["lsda"]:
        struct.pack_into("<i", placed, 17, int(unwind["lsda"], 16)-fde-17)
    assert placed == t.read(fde, size)
    placed[8] ^= 1
    assert placed != t.read(fde, size)
    return dict(**unwind, cie=hex(cie), source_fde=original.hex())


def indirect_calls(native, a):
    # Follow ordinary intra-function predecessors, stopping at every register write.
    md = prior["base"]["MD"]
    ins = {q.address: q for q in md.disasm(native, a)}
    pred = defaultdict(set)
    calls = {}
    for pc, q in ins.items():
        if q.mnemonic.startswith("j"):
            dest = int(q.op_str, 16) if q.op_str.startswith("0x") else None
            if dest in ins:
                pred[dest].add(pc)
            else:
                assert q.mnemonic == "jmp" and (q.bytes[0] == 233 or "rip" in q.op_str)
        if q.mnemonic not in ("ret", "jmp", "ud2", "int3") and pc+q.size in ins:
            pred[pc+q.size].add(pc)
    for pc, q in ins.items():
        if q.mnemonic != "call" or q.bytes[0] == 232 or "rip" in q.op_str:
            continue
        reg = q.op_str
        if pc == 0x1daebc7:
            assert a == 0x1daeb80 and reg == "rax"
            assert ins[0x1daebbb].op_str == "rax, qword ptr [r12]"
            assert ins[0x1daebbf].op_str == "rax, rax" and ins[0x1daebc2].op_str == "0x1daebc9"
            calls[hex(pc)] = [reg, "runtime vtable slot 0"]
            continue
        assert reg in ("r12", "r13", "r14", "r15", "rbx", "rbp")
        aliases = {"rbx": {"rbx", "ebx", "bx", "bh", "bl"},
                   "rbp": {"rbp", "ebp", "bp", "bpl"}}.get(reg, {reg+s for s in ("", "b", "w", "d")})
        todo, seen, loads = [pc], set(), set()
        while todo:
            pos = todo.pop()
            if pos in seen:
                continue
            seen.add(pos)
            op = ins[pos]
            if aliases.intersection(op.reg_name(r) for r in op.regs_access()[1]):
                assert op.mnemonic == "mov" and op.op_str.startswith(reg+", qword ptr [rip")
                assert v.destination(op) == 0x64df4a0
                loads.add(pos-a)
            else:
                if op.mnemonic == "nop" and not pred[pos] and pos != a:
                    continue
                assert pred[pos] and pos != a, (hex(a), hex(pc), hex(pos), reg)
                todo.extend(pred[pos])
        assert loads
        calls[hex(pc)] = [reg, sorted(loads)]
    return calls


def run(t, folder):
    objects = [state.Obj(path) for path in state.objects(folder/"x86_64-unknown-linux-gnu/release/deps",
                                                         "alt_state_decode")]
    assert len(objects) == 11
    defs = {}
    duplicate = set()
    local = {}
    for obj in objects:
        for s in obj.st.iter_symbols():
            if s.name and isinstance(s["st_shndx"], int) and s["st_info"]["bind"] != "STB_LOCAL":
                if s.name in defs:
                    duplicate.add(s.name)
                defs[s.name] = obj, s
        for fn in obj.funcs:
            local[obj, fn[3], fn[0]] = fn

    def resolve(obj, s):
        if not isinstance(s["st_shndx"], int):
            assert s.name not in duplicate, s.name
            obj, s = defs[s.name]
        sec = s["st_shndx"]
        name = s.name or obj.sections[sec].name.removeprefix(".text.")
        f = local[obj, sec, name]
        assert s["st_value"] == f[4] == 0
        return obj, f

    (owner, parent), = [(o, fn) for o in objects for fn in o.funcs
                        if all(x in fn[0] for x in ("18deserialize_struct", "7StrRead", "8CStaking"))]
    assert profile["shared"]["helper"](t, CALLER, parent)["qualified"]
    assert t.fde[CALLER] == 0x1e93668
    q = profile["shared"]["instructions"](t, CALLER)[0x1e9228e]
    assert q.bytes[0] == 232 and visitors.rel(t, q.address+1) == ROOT
    symbol, = [s for x, k, s, d in parent[2] if (x, k, d) == (q.address-CALLER+1, 4, -4)]
    obj, first = resolve(owner, symbol)
    assert "8CStaking" in first[0] and "drop_in_placeNt" in first[0] and len(first[1]) == 1236
    assert 0x1e9228e-CALLER == 0x46e
    caller = dict(address=hex(CALLER), symbol=parent[0], site=hex(q.address), raw=q.bytes.hex(),
                  source=parent[1].hex(), unwind=frame(t, CALLER, owner, parent[3]),
                  **profile["shared"]["helper"](t, CALLER, parent))

    seen, bindings, records, locations = {}, {}, {}, {}
    names = defaultdict(list)

    def visit(a, obj, fn):
        name, code, fields, section, pos = fn
        key = (obj, section, name)
        assert bindings.setdefault(name, a) == a
        if key in seen:
            assert seen[key] == a
            return
        seen[key] = a
        assert 0x1400000 <= a < 0x2feb3b0 and pos == 0 and t.fde[a] == a+len(code)
        native = t.read(a, len(code))
        mask = profile["shared"]["helper"](t, a, fn)
        assert mask["qualified"], (hex(a), name)
        assert not visitors.matches(code, native[:-1], mask["fields"])
        assert not visitors.matches(code, t.read(a+1, len(code)), mask["fields"])
        ops = v.instructions(native, a)
        refs = {v.field(i)-a: i for i in ops.values()
                if "rip" in i.op_str or (i.mnemonic in ("jmp", "call") and i.bytes[0] in (232, 233)
                                          and not a <= v.destination(i) < t.fde[a])}
        assert sorted(refs) == [x for x, *_ in fields]
        row = dict(address=hex(a), calls=indirect_calls(native, a), source=code.hex(), unwind=frame(t, a, obj, section),
                   raw_equal=sum(i == j for i, j in zip(code, native)), **mask)
        assert len(code) == sum(i.size for i in ops.values())
        placed = bytearray(code)
        emitted = [objects.index(obj), name]
        names[hex(a)].append(emitted)
        for r, (x, k, s, add) in zip(row["fields"], fields, strict=True):
            dest = v.destination(refs[x])
            assert add == -4 and code[x:x+4] == bytes(4)
            struct.pack_into("<i", placed, x, dest+add-a-x)
            r.update(destination=hex(dest), instruction=refs[x].bytes.hex())
            if k == 4:
                if s.name == "_Unwind_Resume":
                    assert dest == 0x63f0a50
                else:
                    child, f = resolve(obj, s)
                    visit(dest, child, f)
            elif k == 9:
                token, pointee = prior["GOT"][dest]
                assert token in s.name and t.rel[dest] == pointee
                r.update(pointee=hex(pointee))
            else:
                assert k == 2
                assert s.name not in duplicate or isinstance(s["st_shndx"], int)
                location = prior["location"](t, obj, s, dest, defs)
                assert locations.setdefault(hex(dest), location) == location
        assert placed == native
        for x, *_ in fields:
            placed[x] ^= 1
            assert placed != native and visitors.matches(code, placed, row["fields"])
            placed[x] ^= 1
        assert not visitors.matches(code, bytes([native[0]^1])+native[1:], row["fields"])
        assert records.setdefault(hex(a), row) == row
        emitted.append([s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
                        for x, k, s, d in fields if k == 4])

    visit(ROOT, obj, first)
    assert len(records) == 75 and len(seen) == 82
    extra = [(x, s) for x, k, s, d in parent[2] if k == 4 and x in (0x1800, 0x1812, 0x1824, 0x1836)]
    assert len(extra) == 4
    for x, s in extra:
        o, f = resolve(owner, s)
        assert "6Result" in f[0] and "8CStaking" in f[0] and "10serde_json" in f[0]
        assert visitors.rel(t, CALLER+x) == 0x1d952e0 and t.read(CALLER+x-1, 1) == b"\xe8"
        visit(0x1d952e0, o, f)
    assert records["0x1d952e0"]["fields"][2]["destination"] == hex(ROOT)
    assert records["0x1d952e0"]["fields"][0]["destination"] == "0x1daeb80"
    assert records["0x1daeb80"]["calls"] == {"0x1daebc7": ["rax", "runtime vtable slot 0"]}
    assert len(bindings) == len(seen) == 84 and len(records) == 77
    assert {a: len(ns) for a, ns in names.items() if len(ns) > 1} == {
        "0x246e590": 3, "0x2447f90": 2, "0x246e3a0": 2, "0x2470ac0": 3, "0x2474870": 2}
    # Check every repeated call from the symbol assignment independently of field order.
    for a, row in records.items():
        calls = [r for r in row["fields"] if r["kind"] == 4]
        for unit, name, edges in names[a]:
            assert bindings[name] == int(a, 16)
            for edge, field in zip(edges, calls, strict=True):
                expected = 0x63f0a50 if edge == "_Unwind_Resume" else bindings[edge]
                assert expected == int(field["destination"], 16)
    assert t.read(0x63f0a50, 2) == b"\xff\x25" and visitors.rel(t, 0x63f0a52) == 0x64ee178
    with open("artifacts/node/115/hl-node", "rb") as stream:
        elf = ELFFile(stream)
        assert elf.get_section_by_name(".dynsym").get_symbol(6).name == "_Unwind_Resume"
        assert struct.pack("<QQq", 0x64ee178, 6 << 32 | 7, 0) in elf.get_section_by_name(".rela.plt").data()

    old, = [r for r in json.loads((ITEMS/"RE-008-staking-cstaking-drop/census.json").read_bytes())["records"]
            if r["start"] == ROOT]
    direct = {r["destination"] for r in records[hex(ROOT)]["fields"]
              if r["kind"] == 4 and r["destination"] != "0x63f0a50"}
    assert direct == old["helpers"].keys() and len(direct) == 25
    assert old["target_body_sha256"] == records[hex(ROOT)]["target_sha256"]
    repaired = {}
    for a, item in old["helpers"].items():
        assert item["target_sha256"] == records[a]["target_sha256"]
        if not item["masked_equal"]:
            repaired[a] = [item["compiled"], records[a]["length"]]
    assert len(repaired) == 14
    # Twins have identical object bytes. Routing the JSON path through the
    # other set destructor passes the mask but breaks symbol placement.
    twins = ("0x2428250", "0x246e3a0")
    assert records[twins[0]]["source"] == records[twins[1]]["source"]
    assert records[twins[0]]["target_sha256"] != records[twins[1]]["target_sha256"]
    addr = 0x1d9de50
    row = records[hex(addr)]
    field, = [f for f in row["fields"] if f["offset"] == 0x135]
    assert field["destination"] == twins[1]
    original = t.read(addr, row["length"])
    wrong = bytearray(original)
    struct.pack_into("<i", wrong, 0x135, int(twins[0], 16)-4-addr-0x135)
    assert visitors.matches(bytes.fromhex(row["source"]), wrong, row["fields"]) and wrong != original

    fields = Counter(f["kind"] for r in records.values() for f in r["fields"])
    metrics = dict(extents=len(records), source_symbols=len(seen),
                   distinct_sources=len({r["source"] for r in records.values()}),
                   size=sum(r["length"] for r in records.values()),
                   raw_equal=sum(r["raw_equal"] for r in records.values()),
                   fields={str(k): n for k, n in fields.items()},
                   register_calls=sum(len(r["calls"]) for r in records.values()),
                   cfi=sum(len(r["unwind"]["cfi"])//2 for r in records.values()),
                   lsda=sum(len(r["unwind"]["table"])//2 for r in records.values()))
    assert metrics["register_calls"] == 73 and metrics["size"] == 28764
    assert sum(len(names[a]) for a in records) == len(bindings)
    metrics["nonfield"] = metrics["size"]-4*sum(fields.values())
    return dict(target_sha256=state.SHA, root=hex(ROOT), caller=caller, records=records,
                symbols=names, locations=locations, recovered_direct=repaired, metrics=metrics)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert args.builds[0].resolve() != args.builds[1].resolve()
    target = state.Target()
    report = run(target, args.builds[0])
    assert report == run(target, args.builds[1])
    data = (json.dumps(report, sort_keys=True, separators=(",", ":"))+"\n").encode()
    path = HERE/"records.json"
    if args.write:
        path.write_bytes(data)
    assert path.read_bytes() == data
    print("RE-008 #3928 node #115 Linux x86-64", state.SHA)
    print("records.json", sha(data))
    print("0x1e91e20 +0x46e -> 0x1db02e0, direct helpers from 11 to 25 of 25 in the same build")
    print("Two matching builds. Tree excluding caller", report["metrics"])
    print("Complete placed bodies, CIE and FDE placement, LSDA, register, alias and corruption checks passed.")
