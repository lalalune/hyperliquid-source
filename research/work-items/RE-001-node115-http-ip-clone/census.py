"""RE-001. One http AnyClone::clone_box and its two IpAddr tables."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"research/work-items/RE-002-node115-json-l1map-pair-seq")]
from compare import Target, Object, SHA, require, digest as sha
from byte_progress import compare
import unwind_compare_115 as unwind

WINDOW_PREFIX = "node115-http-ip-clone-"
A = 0x25ebd70
TABLES = {
    0x6433038: (0x6433018, [0x25e7530, A, 0x25ebd50, 0x25ebd40, 0x25ebd60]),
    0x6443ed8: (0x6443d08, [0x29aee00, A, 0x29b07c0, 0x29b07b0, 0x29b07d0]),
}
HEADER = struct.pack("<3Q", 0, 17, 1)
METHODS = ["7type_id", "9clone_box", "6as_any", "10as_any_mut", "8into_any"]


def section(obj, i):
    at, size = obj.sh[i][4:6]
    return obj.b[at:at+size]


def capture(path):
    found = []
    for file in path.glob("ext.ext.*.rcgu.o"):
        obj = Object(file.read_bytes())
        for name, typ, sec, value, size in obj.syms:
            if typ != 2 or "http..extensions..AnyClone$GT$9clone_box" not in name:
                continue
            require(value == 0 and size == len(section(obj,sec)) == 58, "function extent")
            rel = obj.rela[sec]
            require([(o,k,b) for o,k,b,s in rel] == [(11,9,-4),(36,2,-4),(54,9,-4)], "fields")
            names = [obj.syms[s][0] for o,k,b,s in rel]
            require(names[0] == "_rjem_malloc" and "handle_alloc_error" in names[2], "allocator")
            table = obj.syms[rel[1][3]][2]
            require(section(obj,table) == HEADER + bytes(40), "compiled table")
            slots, nameslots = [], []
            for i, ((off,kind,b,sym), want) in enumerate(zip(obj.rela[table],METHODS,strict=True)):
                n, _, idx, v, _ = obj.syms[sym]
                require((off,kind,b,v) == (24+8*i,1,0,0) and want+"17h" in n, want)
                slots.append(idx)
                nameslots.append(n.removeprefix(".text."))
            require(slots[1] == sec, "clone table")
            peers = []
            for i in (0,2,3,4):
                (o,k,b,s), = obj.rela[slots[i]]
                require((o,k,b) == (6,2,-4), "peer PC32")
                dest = obj.syms[s][2]
                if i == 0:
                    type_id = section(obj,dest)
                    require(len(type_id) == 16, "type id")
                else:
                    (o,k,b,f), = obj.rela[dest]
                    require(section(obj,dest) == HEADER+bytes(8)
                            and (o,k,b,obj.syms[f][2]) == (24,1,0,slots[0]), "Any table")
                peers.append(section(obj,slots[i]))
            masks = [dict(offset=o,width=4,kind=k,addend=b) for o,k,b,_ in rel]
            found.append((section(obj,sec),masks,nameslots,peers,type_id,unwind.Object(obj.b).frame(sec,0)))
    item, = found
    return item


def dest(a, data, o):
    return a+o+4+struct.unpack_from("<i", data, o)[0]


def check(t, compiled):
    code, masks, symbols, peers, type_id, frame = compiled
    raw = t.read(A,t.fde[A]-A)
    result = compare(code,raw,masks)
    require(len(raw) == len(code) and result["relocation_qualified"], "clone")
    targets = {11:0x64df480,36:0x6433038,54:0x64df490}
    require(all(dest(A,raw,o) == d for o,d in targets.items())
            and t.rela[targets[11]] == (8,0,0x6355830)
            and t.rela[targets[54]] == (8,0,0x141e251), "destinations")
    require(sorted(a for a,r in t.rela.items() if r == (8,0,A)) == [a+32 for a in TABLES], "inputs")
    tables = []
    for table, (plain, slots) in TABLES.items():
        require(t.read(table,64) == HEADER + bytes(40) and t.read(plain,32) == HEADER + bytes(8)
                and t.rela[plain+24] == (8,0,slots[0])
                and [t.rela[table+24+i*8] for i in range(5)] == [(8,0,x) for x in slots], "table")
        others = []
        for a, body, d in zip([slots[0],*slots[2:]],peers,[0x456060,plain,plain,plain],strict=True):
            data = t.read(a,t.fde[a]-a)
            require(len(body) == len(data) and data[:6]+data[10:] == body[:6]+body[10:]
                    and dest(a,data,6) == d, "sibling")
            others.append(dict(start=a, raw=data.hex(), source=body.hex(), pc32=d))
        require(t.read(0x456060,16) == type_id, "IpAddr")
        tables.append(dict(table=table, any_table=plain, slots=slots, other_methods=others))
    target = unwind.Image(t.b, unwind.TARGET_NAMES).frame(A)
    require(unwind.cause(frame,target) == "padding" and frame["cfa"] == target["cfa"] + bytes(4) and target["lsda"] is None
            and unwind.cause(dict(frame,range=59),target) == "range", "CFI")
    for i in range(len(code)):
        bad = bytearray(raw)
        bad[i] ^= 1
        passed = compare(code,bad,masks)["relocation_qualified"]
        field = next((o for o in targets if o <= i < o+4),None)
        if field is None:
            require(not passed, "stable flip")
        else:
            require(passed and dest(A,bad,field) != targets[field], "operand flip")
    return dict(start=A,end=t.fde[A],source_offset=0,source_symbol=symbols[1],source_body_sha256=sha(code),
                target_body_sha256=sha(raw), target_hex=raw.hex(), comparison=result,
                relocations=masks, destinations=targets, methods=symbols, type_id=type_id.hex(),
                tables=tables, source_cfa=frame["cfa"].hex(), cie=target["cie"].hex(), cfa=target["cfa"].hex())


def build_delta(records, bodies_sha, census_sha):
    r, = records
    src = (HERE/"bodies.bin").relative_to(ROOT).as_posix()
    ev = (HERE/"census.json").relative_to(ROOT).as_posix()
    require(r["start"] == A and r["comparison"]["relocation_qualified"], "record")
    if r["end"] <= A:
        raise ValueError("reversed interval")
    w = dict(id=WINDOW_PREFIX+f"{A:x}", target="node115", component="foundation",
             dependency="vendored-crates", source_kind="published-crate rebuild",
             label=f"http 1.3.1 AnyClone for IpAddr {r['source_symbol']} ({A:#x})",
             boundary_basis="Complete FDE, STT_FUNC, CFI, both AnyClone tables and IpAddr TypeId",
             start=A,end=r["end"],target_body_sha256=r["target_body_sha256"],evidence=ev,
             source=dict(path=src,encoding="binary",offset=0,length=r["end"]-A,body_sha256=bodies_sha),
             relocations=dict(path=ev,pointer=["records",0,"relocations"]))
    return dict(windows=[w],evidence_sha256={src:bodies_sha,ev:census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "separate builds")
    compiled = capture(args.first)
    require(compiled == capture(args.second), "build disagreement")
    row = check(Target(),compiled)
    doc = dict(target_sha256=SHA,records=[row])
    print("node115",SHA,hex(A),row["source_symbol"])
    print(row["target_hex"],compiled[0].hex(),row["comparison"])
    for name,data in [("bodies.bin",compiled[0]),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data,name)
        print(name,sha(data))
