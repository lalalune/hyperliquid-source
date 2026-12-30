"""RE-001 #3929. Distinguish Display from Debug for the jailed-until argument."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/"research/work-items"
sys.path[:0] = [str(ROOT/"tools"), str(ITEMS/"RE-002-node115-json-l1map-pair-seq")]
from byte_progress import compare
from compare import Target, SHA, require
import unwind_compare_115 as u

WINDOW_PREFIX = "node115-pattern-cleanup-"
DROP, NONE, ITEMS_VA = 0x4746830, 0x4747130, 0x474df40
ENC, ERR = 0x6495038, 0x6495008
FREE, RESUME = 0x64df4a0, 0x63f0a50
SLOTS = {
    ENC: {0: DROP, 24: 0x4739f20, 32: 0x473a100},
}
SLOTS[ERR] = dict(zip(range(0, 48, 8), (0x474a790, 0x4747120, 0x4747140, 0x4747160, 0x474a8d0, NONE)))


def sha(data):
    return sha256(data).hexdigest()


def dest(raw, va, q):
    return va+q+4+struct.unpack_from("<i", raw, q)[0]


def units(first, second):
    functions, tables = {}, {}
    paths = sorted(first.glob("pattern.log4rs-*.rcgu.o")) + sorted(first.glob("pattern.pattern.*.rcgu.o"))
    for p in paths+[first/"probe.o"]:
        other = second/p.name
        o = u.Object(p.read_bytes())
        require(not p.samefile(other) and other.read_bytes() == o.data, "duplicate build "+p.name)
        for names, sc, off, n in o.functions():
            for s in names:
                functions.setdefault(s, []).append((o, sc, off, n))
        for sc in o.rela:
            if "data.rel.ro" not in o.section_name(sc):
                continue
            rr = o.relocations(sc)
            names = {q: o.symbol(i) for q, (_, i, _) in rr.items()}
            if "PatternEncoder" in names.get(0, ""):
                va = ENC
            elif "no_backtrace" in names.get(40, ""):
                va = ERR
            else:
                continue
            require(va not in tables and names.keys() == SLOTS[va].keys()
                    and all(k == 1 and a == 0 for k, _, a in rr.values()), "absolute pointers")
            blob = o.section(sc)
            require(blob == (struct.pack("<5Q", 0, 48, 8, 0, 0) if va == ENC else bytes(48)), "table layout")
            tables[va] = names
    return functions, tables


def code_for(functions, name):
    (o, sc, off, n), = functions[name]
    require(off == 0 and len(o.section(sc)) == n, "whole compiler function")
    code, fields = o.body(sc, off, n)
    return o, sc, code, fields


def context(t, im, functions, tables):
    require(t.read(ENC+8, 16) == struct.pack("<QQ", 48, 8), "size and alignment")
    sites = []
    for root, ins, opcode, dest_va in [
            (0x47473c0, 0x4747507, "488d05", ENC),
            (0x473a100, 0x473a100+60, "e8", 0x4739920),
            (0x473a100, 0x473a100+104, "e9", 0x4747350),
            (0x4747350, 0x4747350+62, "e8", 0x47472b0),
            (0x47472b0, 0x47472b5, "488d05", ERR)]:
        op = bytes.fromhex(opcode)
        data = t.read(ins, len(op)+4)
        require(root <= ins and ins+len(data) <= t.fde[root] and data.startswith(op)
                and dest(data, ins, len(op)) == dest_va, "xref "+hex(ins))
        sites.append(dict(caller=hex(root), site=hex(ins), raw=data.hex(), destination=hex(dest_va)))
    require(t.read(0x47474c8, 5) == bytes.fromhex("bf30000000") and
            t.read(0x474751d, 8) == bytes.fromhex("4c897b1848894320"), "boxed encoder")
    slots = []
    for va, refs in SLOTS.items():
        for q, a in refs.items():
            require(t.rela[va+q] == (8, 0, a), "target RELATIVE")
            sym = tables[va][q]
            o, sc, code, fields = code_for(functions, sym)
            n = t.fde[a]-a
            raw = t.read(a, n)
            match = u.same_code(code, fields, raw)
            if a in (DROP, 0x474a790, 0x474a8d0):
                require((len(code), n) == {DROP:(242,151), 0x474a790:(101,170), 0x474a8d0:(72,141)}[a]
                        and not match, "stock negative")
            else:
                require(match and u.cause(o.frame(sc, 0), im.frame(a)) == "equal", "sibling "+hex(a))
            slots.append(dict(slot=hex(va+q), target=hex(a), symbol=sym, compiler_size=len(code),
                              target_size=n, equal_outside_fields=match, source_sha256=sha(code),
                              target_sha256=sha(raw), fields=fields))
            print(hex(va+q), hex(a), len(code), n, match, flush=True)
    require("no_backtrace" in tables[ERR][40] and "object_downcast" in tables[ERR][24]
            and "PatternEncoder" in tables[ENC][24] and "PatternEncoder" in tables[ENC][32], "method names")
    require(t.rela[0x6495000] == (8, 0, NONE), "second no_backtrace address")
    return dict(xrefs=sites, slots=slots, box=t.read(0x47474c8, 93).hex())


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/"+HERE.name+"/"
    ev, src = prefix+"census.json", prefix+"bodies.bin"
    windows = []
    for index, (r, (a, size, dep, label)) in enumerate(zip(records, [
            (DROP, 151, "rust-core", "core drop_in_place for log4rs PatternEncoder layout model"),
            (NONE, 3, "vendored-crates", "anyhow::error::no_backtrace in log4rs error table")], strict=True)):
        require(r["start"] == a and r["end"] == a+size and r["comparison"]["relocation_qualified"], "delta")
        w = dict(id=WINDOW_PREFIX+f"{a:x}", component="foundation", dependency=dep, target="node115",
                 start=a, end=a+size, label=label, evidence=ev, target_body_sha256=r["target_body_sha256"],
                 source=dict(path=src, encoding="binary", offset=r["source_offset"], length=size,
                             body_sha256=r["source_body_sha256"]),
                 source_kind="rustc 1.95.0 "+("stream cleanup layout model" if a == DROP else "ThinLTO anyhow 1.0.86"),
                 boundary_basis="Complete FDE and STT_FUNC with matching unwind and table xrefs")
        if r["relocations"]:
            w["relocations"] = dict(path=ev, pointer=["records", index, "relocations"])
        windows.append(w)
    return dict(windows=windows, evidence_sha256={ev:census_sha, src:bodies_sha})


def main(first, second, write):
    t = Target()
    im = u.Image(t.b, u.TARGET_NAMES)
    print("RE-001 #3929 node115", SHA, flush=True)
    functions, tables = units(first, second)
    evidence = context(t, im, functions, tables)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        rows = {r[0]: r[1:] for r in csv.reader(f, delimiter="\t")}
    require(rows[hex(DROP)] == ["0x47468c7", "151", "0x34c660", "88729", ""] and
            rows[hex(NONE)] == ["0x4747133", "3", "", "88745", ""], "S3")
    model, = [s for s in functions if "drop_in_place" in s and "probe..Model" in s]
    require(t.rela[FREE] == (8, 0, 0x635de30), "allocator")
    records, bodies = [], b""
    for a, name in [(DROP, model), (NONE, tables[ERR][40])]:
        o, sc, code, spans = code_for(functions, name)
        n = len(code)
        require(t.fde[a] == a+n, "extent")
        frame = im.frame(a)
        require(u.cause(o.frame(sc, 0), frame) == "equal", "unwind")
        raw = t.read(a, n)
        masks, links = [], []
        plan = [(20, ITEMS_VA), (43, FREE), (69, FREE), (103, RESUME),
                (118, FREE), (139, FREE), (147, RESUME)] if a == DROP else []
        for (q, width), (pos, target) in zip(spans, plan, strict=True):
            k, idx, add = o.relocations(sc)[q]
            sym = o.symbol(idx)
            require((q,width,k,add) == (pos,4,9 if target == FREE else 4,-4)
                    and dest(raw, a, q) == target, "operand")
            if target == ITEMS_VA:
                child, section, loop, fields = code_for(functions, sym)
                require("5items" in sym and len(loop) == t.fde[target]-target == 164 and
                        u.same_code(loop, fields, t.read(target,164)) and
                        u.cause(child.frame(section, 0), im.frame(target)) == "equal", "entry loop")
                evidence["loop"] = dict(symbol=sym, source_hex=loop.hex(), fields=fields,
                                        target_hex=t.read(target,164).hex())
            else:
                require(sym == ("_rjem_sdallocx" if target == FREE else "_Unwind_Resume"), "callee")
            masks.append(dict(offset=q, width=4, kind=k, addend=add))
            links.append(dict(symbol=sym, target=hex(target)))
        stats = compare(code, raw, masks)
        require(stats["relocation_qualified"], "stable")
        require(not compare(code, t.read(a+1, n), masks)["relocation_qualified"], "shift")
        for i in range(n):
            bad = bytearray(raw)
            bad[i] ^= 1
            ok = compare(code, bad, masks)["relocation_qualified"]
            q = next((p for p,w in spans if p <= i < p+w), None)
            require(not ok if q is None else ok and dest(bad,a,q) != dest(raw,a,q), "flip")
        records.append(dict(start=a, end=a+n, symbol=name, object_sha256=sha(o.data),
                            source_offset=len(bodies), source_body_sha256=sha(code), target_hex=raw.hex(),
                            target_body_sha256=sha(raw), comparison=stats, relocations=masks, links=links,
                            cfa=frame["cfa"].hex(), cie=frame["cie"].hex(), sites=frame["sites"]))
        bodies += code
        print(hex(a), n, stats["raw_equal_bytes"], "raw", stats["equal_non_relocation_bytes"], "stable", flush=True)
    doc = dict(target_sha256=SHA, records=records, context=evidence)
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(sha(data), path.name, flush=True)


if __name__ == "__main__":
    require(sys.argv[3:] in ([], ["--write"]), "usage: census.py FIRST SECOND [--write]")
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:] == ["--write"])
