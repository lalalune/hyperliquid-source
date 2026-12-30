"""RE-001 #3929. Separate Debug for Box and reference receivers."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-debug-indirect-"
sys.path[:0] = [str(ROOT/"tools"), str(ITEMS/"RE-002-node115-json-l1map-pair-seq")]
import unwind_compare_115 as unwind
from compare import Target, SHA, require
from byte_progress import compare

# Formatter, descriptor, optional destructor, (parent, instruction) pairs.
CASES = {
    0x3d194d0: (0x43be0a0, 0x6487c18, 0x4357a20, [(0x43c9a00, 0x43c9e01)]),
    0x41c68d0: (0x41c9810, None, None, [(0x3d39150, 0x3d39225), (0x3d39150, 0x3d392f5)]),
    0x43508f0: (0x43be0a0, 0x64786e8, None, [(0x3d1e920, 0x3d1e96b)]),
    0x4e01260: (0x4fb1330, 0x64ab6a8, 0x56407d0, [(0x566e010, 0x566e411)]),
}


def sha(data):
    return sha256(data).hexdigest()


def objects(root):
    return {p.name:p.read_bytes() for p in sorted(root.glob("debug.debug*.rcgu.o"))}


def ref(obj, index):
    p, _, sc, _, _ = obj.syms[index]
    return obj.text(p) or obj.section_name(sc).removeprefix(".text.")


def analyze(files):
    t = Target()
    im = unwind.Image(t.b, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        rows = {int(r[0],16):r for r in csv.reader(f, delimiter="\t") if r[0].startswith("0x")}
    parsed = [unwind.Object(data) for data in files.values()]
    functions = {name:(o, sc, pos, size) for o in parsed
                 for names, sc, pos, size in o.functions() for name in names}
    header = struct.pack("<4Q", 0, 8, 8, 0)
    tables = {}
    for o in parsed:
        for sc in o.rela:
            if o.section_name(sc).startswith(".data.rel.ro") and o.section(sc) == header:
                fields = o.relocations(sc)
                require(set(fields) in ({0,24}, {24}), "table shape")
                require(all((k,a)==(1,0) for k,_,a in fields.values()), "absolute fields")
                methods = {q:ref(o,s) for q,(_,s,_) in fields.items()}
                require((0 in methods) not in tables, "unique layout")
                tables[0 in methods] = methods
    require("alloc..boxed..Box" in tables[True][24] and "256_usize" in tables[True][0]
            and "$RF$T" in tables[False][24], "receiver types")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def caller(a, site, address, direct):
        end = t.fde[a]
        ins = {v:(n,m,op) for v,n,m,op in md.disasm_lite(t.read(a,end-a), a)}
        require(sum(n for n,_,_ in ins.values()) == end-a, "parent decode")
        n, m, op = ins[site]
        require((n,m) == ((5,"call") if direct else (7,"lea")), "ref instruction")
        raw = t.read(site,n)
        require(site+n+struct.unpack_from("<i",raw,n-4)[0] == address, "parent xref")
        return dict(parent=hex(a), end=hex(end), site=hex(site), instruction=m+" "+op, raw=raw.hex())

    def function(name, va):
        o, sc, pos, size = functions[name]
        require(size == t.fde[va]-va and not pos, "extent")
        code, spans = o.body(sc,pos,size)
        raw = t.read(va,size)
        masks, links = [], []
        for q, (k, idx, add) in sorted(o.relocations(sc).items()):
            require(k in (2,4,9) and add == -4, "unexpected operand")
            masks.append(dict(offset=q, width=4, kind=k, addend=add))
            dest = va+q+4+struct.unpack_from("<i",raw,q)[0]
            links.append(dict(name=ref(o,idx), destination=hex(dest)))
        require(spans == tuple((r["offset"],4) for r in masks), "spans")
        metrics = compare(code,raw,masks)
        require(metrics["relocation_qualified"], "comparison")
        f, target = o.frame(sc,pos), im.frame(va)
        result = unwind.cause(f,target)
        require(result in ("equal","padding") and target["lsda"] is None, "CFI")
        require(unwind.cause(dict(f,range=size-1),target) == "range", "range control")
        return dict(start=va,end=va+size,symbol=name,source_hex=code.hex(),target_hex=raw.hex(),
                    source_body_sha256=sha(code),target_body_sha256=sha(raw),relocations=masks,
                    links=links,comparison=metrics,unwind=result,cie=f["cie"].hex(),
                    source_cfa=f["cfa"].hex(),target_cfa=target["cfa"].hex())

    records, support, bodies = [], {}, set()
    for a,(dst,table,drop,xrefs) in CASES.items():
        require(rows[a][1:4] == [hex(a+8),"8",""] and not rows[a][-1], "residual")
        if table:
            require(t.read(table,32) == header and t.rela[table+24] == (8,0,a)
                    and all(table+i not in t.rela for i in (8,16)), "target table")
            methods = tables[bool(drop)]
            name = methods[24]
            if drop:
                require(t.rela[table] == (8,0,drop), "drop slot")
                d = function(methods[0],drop)
                require(d["links"] == [dict(name="_rjem_sdallocx", destination="0x64df4a0")]
                        and t.rela[0x64df4a0] == (8,0,0x635de30), "deallocator")
                support[hex(drop)] = d
            else:
                require(table not in t.rela, "no drop")
            require(bool(drop) != (0 in tables[not bool(drop)]), "wrong table control")
        else:
            name, = [s for s in functions if "$RF$T" in s and "Debug" in s and
                     functions[s][-1] == 8 and s != tables[False][24]]
        r = function(name,a)
        link, = r["links"]
        require(link["destination"] == hex(dst) and
                ("range..Range" if not table else "ruint3fmt") in link["name"], "formatter")
        support[hex(dst)] = function(link["name"],dst)
        require(r["relocations"] == [dict(offset=4,width=4,kind=4,addend=-4)], "jump mask")
        code = bytes.fromhex(r["source_hex"])
        bodies.add(code)
        for i in range(8):
            bad = bytearray.fromhex(r["target_hex"])
            bad[i] ^= 1
            passes = compare(code,bad,r["relocations"])["relocation_qualified"]
            require(not passes if i < 4 else passes and
                    a+8+struct.unpack_from("<i",bad,4)[0] != dst, "bit control")
        r.update(source_offset=0, descriptor=table, drop=drop,
                 refs=[caller(p,s,table or a,not table) for p,s in xrefs])
        records.append(r)
    body, = bodies
    return body, dict(target_sha256=SHA, objects={k:sha(v) for k,v in files.items()},
                      header=header.hex(),tables=list(tables.values()),records=records,support=support)


def build_delta(records,bodies_sha,census_sha):
    path = "research/work-items/" + HERE.name + "/"
    ev, src = path+"census.json", path+"bodies.bin"
    windows = []
    for i,r in enumerate(records):
        a = r["start"]
        role = "Box<U256>" if r["drop"] else ("&U256" if r["descriptor"] else "&Range<usize>")
        require(r["comparison"]["relocation_qualified"] and r["source_body_sha256"] == bodies_sha, "body")
        windows.append(dict(id=WINDOW_PREFIX+format(a,"x"), component="foundation",
            dependency="rust-alloc" if r["drop"] else "rust-core", target="node115",
            start=a,end=r["end"],label=f"Debug for {role} layout ({a:#x})",
            target_body_sha256=r["target_body_sha256"], evidence=ev,
            source=dict(path=src,encoding="binary",offset=0,length=8,body_sha256=bodies_sha),
            source_kind="Rust 1.95.0 Debug monomorphization, shared unlinked bytes",
            boundary_basis="Complete FDE and STT_FUNC, decoded incoming reference and matched callee",
            relocations=dict(path=ev,pointer=["records",i,"relocations"])))
    return dict(windows=windows, evidence_sha256={ev:census_sha,src:bodies_sha})


if __name__ == "__main__":
    first, second = map(Path, sys.argv[1:3])
    files = objects(first)
    require(not first.samefile(second) and files and files == objects(second), "repeat")
    body, doc = analyze(files)
    print("node115", SHA, len(files), "identical objects", flush=True)
    for name, payload in [("bodies.bin",body),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE/name
        if sys.argv[3:] == ["--write"]:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name)
        print(sha(payload), name, flush=True)
    for r in doc["records"] + list(doc["support"].values()):
        m = r["comparison"]
        print(hex(r["start"]), m["bytes"], m["raw_equal_bytes"], "raw",
              m["equal_non_relocation_bytes"], "stable", r["unwind"], flush=True)
