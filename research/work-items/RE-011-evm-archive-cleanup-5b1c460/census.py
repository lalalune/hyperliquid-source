"""RE-011 #3918 | Archive wire block body cleanup, #115. MIT."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(ROOT/"research/work-items/RE-011-evm-block-vectors-3da0cd0/census.py"))
elf, sha, rel, shared = (prior[k] for k in ("elf", "sha", "rel", "shared"))
WINDOW_PREFIX = "node115-evm-archive-cleanup-"
BODY, TX, HEADERS = 0x5b1c460, 0x5b1ccc0, 0x5b26350
EDGES = {
    0x5af7a60: [0x5af7b17, 0x5af7b37],
    0x5af7b60: [0x5af7e41, 0x5af7fa1],
    0x5af7fd0: [0x5af818d, 0x5af8292],
    0x5b1c3a0: [0x5b1c3dd],
}
NAMES = {BODY: "drop..BlockBodyWire", TX: "drop..SignedWire", HEADERS: "Vec$LT$drop..Header"}
TABLE, FREE, PANIC, RESUME = 0x93d720, 0x64df4a0, 0x64df4c0, 0x63f0a50
DESTS = {BODY: [TX, FREE, FREE, FREE, FREE, PANIC, TX, FREE, HEADERS, FREE, RESUME, PANIC, PANIC],
         TX: [TABLE]+[FREE]*7, HEADERS: [FREE, FREE, RESUME, PANIC]}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    src, ev = base + "/bodies.bin", base + "/census.json"
    r, = records
    w = dict(id=WINDOW_PREFIX+"5b1c460", component="evm", dependency="rust-core", target="node115",
             label="EVM BlockBodyWire drop_in_place (0x5b1c460)", start=BODY, end=r["end"],
             target_body_sha256=r["target_sha"], source_kind="Rust 1.95.0 core drop glue",
             source=dict(path=src, encoding="binary", offset=0, length=r["end"]-BODY,
                         body_sha256=r["source_body_sha256"]),
             evidence=ev, boundary_basis="Complete #115 FDE with seven calls, equal STT_FUNC, CFI and LSDA",
             relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, ev: census_sha})


def table(t, o, sec, symbol, starts):
    j = symbol["st_shndx"]
    assert symbol["st_value"] == 0 and o.bytes(j) == bytes(16)
    assert sorted(o.relocs[j]) == [0, 4, 8, 12]
    arms = []
    for x, (kind, target, add) in sorted(o.relocs[j].items()):
        assert kind == 2 and target["st_shndx"] == sec and target["st_value"] == 0
        dst = TX + add-x
        assert dst in starts and TABLE+struct.unpack("<i", t.read(TABLE+x, 4))[0] == dst
        arms.append(dict(offset=x, addend=add, target=dst))
    return dict(address=TABLE, arms=arms, target_hex=t.read(TABLE, 16).hex())


def select(objects, a):
    (o, f), = [(o, f) for o in objects for f in o.funcs if "drop_in_place" in f[0] and NAMES[a] in f[0]]
    return o, f


def measure(t, md, objects, a):
    o, (symbol, b, fields, sec, pos) = select(objects, a)
    assert pos == 0 and o.bytes(sec) == b and t.starts.count(a) == 1
    n = t.fde[a]-a
    raw = t.read(a, n)
    diff, mask = shared["compare"](b, raw, fields)
    ins = list(md.disasm(raw, a))
    assert sum(i.size for i in ins) == n
    ends = {i.address+i.size-a: i for i in ins}
    assert [rel(t, a+x) for x, *_ in fields] == DESTS[a]
    rels, data, refs = [], [], {}
    for (x, k, s, add), d in zip(fields, DESTS[a]):
        key = shared["old"]["symbol_key"](o, s)
        assert refs.setdefault(d, key) == key
        i = ends[x+4]
        if d in (TX, HEADERS, RESUME):
            assert k == 4 and i.mnemonic == "call" and i.operands[0].imm == d
            if d == RESUME:
                assert key == "_Unwind_Resume" and t.read(d, 2) == b"\xff\x25" and rel(t, d+2) == 0x64ee178
                assert shared["imported"](".rela.plt", 7, 0x64ee178, key)
            else:
                assert shared["old"]["fn_at"](objects, o, s) == select(objects, d)
        else:
            assert "rip" in i.op_str and i.disp_size == 4 and i.address+i.size+i.disp == d
            if d == TABLE:
                assert k == 2 and i.mnemonic == "lea"
                data.append(table(t, o, sec, s, {i.address for i in ins}))
            else:
                addr, suffix = prior["GOT"][d]
                assert k == 9 and key.endswith(suffix) and t.rel[d] == addr and addr in t.fde
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=key))
    assert len(refs) == len(set(refs.values()))
    frame = shared["frames"]["unwind"](t, a, o, sec)
    matches = shared["frames"]["matches"]
    for wrong in (b[:-1], b+b"\0", t.read(a+1, n)):
        assert not matches(wrong, raw, rels)
    for r in rels:
        assert not matches(b, raw, [other for other in rels if other != r])
    for x in set(range(n))-mask:
        assert not matches(b, raw[:x]+bytes([raw[x]^1])+raw[x+1:], rels)
    print(f"{a:#x} {symbol} raw={n-len(diff)}/{n} fields={len(fields)} outside={n-len(mask)} unequal=0")
    return b, dict(start=a, end=a+n, symbol=symbol, target_hex=raw.hex(), target_sha=sha(raw),
                   source_body_sha256=sha(b), relocations=rels, data=data, unwind=frame,
                   raw_unequal=diff, got={d: t.rel[d] for d in refs if d in (FREE, PANIC)})


def objects_at(path):
    return [elf.Obj(p) for p in sorted(path.glob("drop.drop.*.rcgu.o"))]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = elf.Target()
    print("node115", elf.SHA)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for parent, sites in EDGES.items():
        for site in sites:
            assert parent <= site <= target.fde[parent]-5
            ins = list(md.disasm(target.read(parent, site+5-parent), parent))
            assert ins[-1].address == site and ins[-1].mnemonic == "call" and ins[-1].operands[0].imm == BODY
    objects = objects_at(args.build/"normal")
    body, row = measure(target, md, objects, BODY)
    row.update(source_offset=0, callers=EDGES, controls=[])
    for addr in (TX, HEADERS):
        code, control = measure(target, md, objects, addr)
        control.update(object_hex=code.hex())
        row["controls"].append(control)
    _, wrong = select(objects_at(args.build/"reversed"), BODY)
    try:
        shared["compare"](wrong[1], target.read(BODY, len(body)), wrong[2])
    except ValueError as exc:
        print("reject reversed vectors", len(wrong[1]), sha(wrong[1]), exc)
    else:
        raise AssertionError("accepted reversed vectors")
    report = (json.dumps(dict(target_sha256=elf.SHA, records=[row]), indent=2, sort_keys=True)+"\n").encode()
    for file, content in [("bodies.bin", body), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted, every field omission and all unmasked byte flips")
