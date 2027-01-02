"""Node #115. Bind the EVM pool membership query, both helpers and the incoming call."""
from collections import Counter
import csv
import io
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
WORK = ROOT / "work/pool-lookup"
sys.path.insert(0, str(ITEMS / "RE-001-node115-evm-pool-count"))
import replay as pool
from replay import base, closure, compare, resolve, sha, v
from elftools.elf.elffile import ELFFile
from fde_extents import eh_frame_records
from ownership import Image
from vaults_registry_i3925 import load, upsert_windows

leaves = runpy.run_path(str(ITEMS / "RE-001-node115-abci-buffered-leaves/census.py"))
REV = "9cd220581064be136f754eadf4b715474dcfc08c"
LOOKUP, SEARCH, SELECT = 0x4210e00, 0x4551fd0, 0x3ef3bd0
PARENT, MEMCMP = 0x434daa0, 0x64dfb50
ID = "node115-evm-pool-lookup-4210e00"
SHARD = "research/byte-windows/fp-evm.json"


def unwind(obj, fn, image, row):
    # Plain zR frames, as in the buffered-leaf selector.
    assert row["lsda"] is None
    sec, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    frame = obj.bytes(sec)
    pos, = [x-8 for x, (k, s, d) in obj.relocs[sec].items()
            if k == 2 and s["st_shndx"] == fn[3] and s["st_value"]+d == fn[4]]

    def record(data, offset):
        return data[offset:offset+4+struct.unpack_from("<I", data, offset)[0]]

    source = record(frame, pos)
    target = record(image.data, image.offset(row["fde"]))
    cie = record(frame, pos+4-struct.unpack_from("<I", source, 4)[0])
    assert cie == record(image.data, image.offset(row["cie"]))
    assert source[:4]+source[12:] == target[:4]+target[12:]
    return dict(**row, source_fde=source.hex(), target_fde=target.hex(), cie_bytes=cie.hex())


def check(t, obj, fn, addr, bindings, frame):
    result = compare(t, addr, (obj, fn))
    assert result["result"] == "qualified" and addr+1 not in t.fde
    raw = t.read(addr, len(fn[1]))
    fields = base.rows_for(fn)
    assert [x["offset"] for x in fields] == [r[0] for r in bindings]
    for field, (_, name, dest) in zip(fields, bindings, strict=True):
        assert field["addend"] == -4 and field["type"] == {"memcmp": 9, "jump table": 2}.get(name, 4)
        field["symbol"] = name
        assert resolve(t, addr+field["offset"]) == int(dest, 16)
    accepted = leaves["accepted"]
    assert accepted(addr, fn[1], raw, bindings)
    assert not accepted(addr, fn[1], raw[:-1], bindings)
    assert not accepted(addr, fn[1], t.read(addr+1, len(raw)), bindings)
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert not accepted(addr, fn[1], bad, bindings)
    metrics = base.byte_progress.compare(fn[1], raw, fields)
    return dict(start=hex(addr), end=hex(t.fde[addr]), symbol=fn[0], source=fn[1].hex(),
                target=raw.hex(), relocations=fields, destinations=bindings,
                rejected_mutations=len(raw), frame=frame, **metrics)


def analyze(t):
    path = WORK / "first.o"
    binary = path.read_bytes()
    assert binary == (WORK / "second.o").read_bytes()
    obj = base.Obj(path)
    query, = [f for f in obj.funcs if f[0] == "contains"]
    ring, = [f for f in obj.funcs if "8position17h" in f[0]]
    selector, = [f for f in obj.funcs if "7resolve17h" in f[0]]
    assert [(x, k, s.name, s["st_shndx"], s["st_value"], d) for x,k,s,d in query[2]] == [
        (131,9,"memcmp","SHN_UNDEF",0,-4), (224,4,"",ring[3],0,-4), (325,4,"",selector[3],0,-4)]
    assert ring[4] == selector[4] == 0
    assert _strict_all(s.name == "memcmp" for _,_,s,_ in ring[2])
    target = ELFFile(io.BytesIO(t.raw))
    rel, = [r for r in target.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_offset"] == MEMCMP]
    assert rel["r_info_type"] == 6 and rel["r_addend"] == 0
    assert target.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == "memcmp"
    image = Image(t.raw)
    fdes = {r["start"]:r for r in eh_frame_records(t.raw)[1]}
    body, _, bindings, arms, frame = leaves["selector"](ELFFile(io.BytesIO(binary)), image, t.fde, fdes)
    assert body == selector[1]
    records = {}
    for addr, fn, roles in [
        (LOOKUP, query, [(131,"memcmp",hex(MEMCMP)), (224,ring[0],hex(SEARCH)), (325,selector[0],hex(SELECT))]),
        (SEARCH, ring, [(x,"memcmp",hex(MEMCMP)) for x in (68,232,282,408,462)]),
        (SELECT, selector, bindings),
    ]:
        records[hex(addr)] = check(t, obj, fn, addr, roles, unwind(obj, fn, image, fdes[addr]))
        print(hex(addr), records[hex(addr)]["raw_equal_bytes"], "raw of", len(fn[1]))
    assert frame["target_fde"] == records[hex(SELECT)]["frame"]["target_fde"]
    control = base.Obj(WORK / "control.o")
    larger, = [f for f in control.funcs if f[0] == "contains"]
    miss = compare(t, LOOKUP, (control, larger))
    assert miss["result"] == "extent mismatch" and len(larger[1]) == 935
    return dict(probe_sha256=sha((WORK / "probe.rs").read_bytes()), object_sha256=sha(binary),
                inline_control=miss, cases=records, selector_arms=arms), query[1]


def caller(t, g):
    assert g.referrers(LOOKUP) == {PARENT} and g.end[PARENT] == 0x434dc93
    assert g.referrers(SELECT) == {PARENT, LOOKUP, 0x4210fa0, 0x43087c0}
    assert g.referrers(0x4212270) == {PARENT, 0x42119d0}
    raw = t.read(PARENT, g.end[PARENT]-PARENT)
    code = v.instructions(raw, PARENT)
    for pc, dest in [(0x434daf3, SELECT), (0x434db7f, 0x4212270),
                     (0x434dc0e, 0x42119d0), (0x434dc20, LOOKUP)]:
        assert code[pc].mnemonic == "call" and v.destination(code[pc]) == dest
        assert (dest, "call", pc) in map(tuple, g.sites[PARENT])
        assert resolve(t, pc+1) == dest != resolve(t, pc+2)
    assert code[0x434dc25].op_str == "al, al"
    assert code[0x434dc27].op_str == "eax, 0x1a2"
    assert code[0x434dc2c].op_str == "ecx, 0x164"
    assert code[0x434dc31].mnemonic == "cmovne"
    return dict(start=hex(PARENT), end=hex(g.end[PARENT]), target=raw.hex(),
                instructions=[[hex(pc), op.mnemonic, op.op_str] for pc, op in code.items()],
                references={hex(a): sorted(map(hex, g.referrers(a))) for a in (LOOKUP, SELECT, SEARCH)})


def inventory(t, g):
    # Replay the existing seven-way graph join on the new frozen catalogue.
    # Only redirect its output into temporary storage, then apply our single delta.
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        pool.HERE, pool.REV = Path(tmp), REV
        sys.argv.append("--write")
        try:
            summary = pool.reconcile(t, g)
        finally:
            sys.argv.pop()
        with (Path(tmp) / "members.tsv").open() as f:
            table = list(csv.reader(f, delimiter="\t"))
    header, rows = table[0], table[1:]
    row, = [r for r in rows if r[0] == hex(LOOKUP)]
    assert row[1:4] == ["0x4210f91", "evm", "open"] and row[5] == "-"
    row[3:5] = ["reloc", ID]
    for r in rows:
        if r[0] == hex(pool.POOL):
            r[4] = "RE-001-node115-evm-pool-count/records.json#pool"
    assert len(rows) == len({r[0] for r in rows}) == 3614
    assert Counter(r[3] for r in rows) == dict(raw=996, reloc=2439, context=2, miss=7, open=170)
    for c, stats in summary["components"].items():
        stats["split"] = Counter(r[3] for r in rows if r[2] == c)
        assert sum(stats["split"].values()) == stats["count"]
    closure.HERE = HERE
    closure.emit("members.tsv", " ".join(header), rows, "--write" in sys.argv)
    summary["members_sha256"] = sha((HERE / "members.tsv").read_bytes())
    print("after lookup", len(rows), Counter(r[3] for r in rows))
    return summary


def main():
    if not __debug__:
        raise RuntimeError("requires assertions")
    t = base.Target()
    doc, body = analyze(t)
    g = closure.Graph(t.raw, "--cache" in sys.argv)
    doc.update(target_sha256=base.SHA, caller=caller(t, g), inventory=inventory(t, g))
    encoded = (json.dumps(doc, sort_keys=True, indent=1)+"\n").encode()
    evidence, source = HERE / "records.json", HERE / "body.bin"
    if "--write" in sys.argv:
        evidence.write_bytes(encoded)
        source.write_bytes(body)
    assert source.read_bytes() == body and evidence.read_bytes() == encoded
    rel = str(evidence.relative_to(ROOT))
    row = dict(id=ID, target="node115", component="evm", start=LOOKUP, end=t.fde[LOOKUP],
               label="EVM pool address and cached transaction hash membership (0x4210e00)",
               source_kind="Rust 1.95.0 layout probe",
               boundary_basis="Full FDE and STT_FUNC, CFI, caller at 0x434dc20 and both local callees",
               evidence=rel, target_body_sha256=sha(t.read(LOOKUP, len(body))),
               source=dict(path=str(source.relative_to(ROOT)), encoding="binary", offset=0,
                           length=len(body), body_sha256=sha(body)),
               relocations=dict(path=rel, pointer=["cases", hex(LOOKUP), "relocations"]))
    pins = {str(path.relative_to(ROOT)):sha(path.read_bytes()) for path in (source, evidence)}
    registry = load()
    hits = [w for w in registry["windows"] if w["target"] == "node115"
            and w["start"] < row["end"] and LOOKUP < w["end"]]
    assert hits == [row] or (not hits and ("--register" in sys.argv or "--write" in sys.argv))
    if "--register" in sys.argv:
        upsert_windows([row], shard=SHARD, evidence=pins)
    elif "--write" not in sys.argv:
        assert pins.items() <= registry["evidence_sha256"].items()
        assert row in json.loads((ROOT / SHARD).read_bytes())["windows"]


if __name__ == "__main__":
    main()
