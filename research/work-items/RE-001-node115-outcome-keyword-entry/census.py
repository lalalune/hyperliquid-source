"""RE-001 #3929 static comparison of the two outcome keyword newtype routes."""
from hashlib import sha256
from pathlib import Path
import csv
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-outcome-keyword-entry-"
sys.path[:0] = [str(ROOT/"tools"), str(ITEMS/"RE-002-node115-json-l1map-pair-seq")]
import unwind_compare_115 as unwind
from compare import Target, SHA, require
from byte_progress import compare

KEY = b"UnvalidatedKeywordToValue"
LITERAL = 0x7d2ce4
CASES = {
    0x44bead0: (0x3aa6830, 0x3b54280, {0x39e82c0:0x39e8cf5, 0x39ffd60:0x3a00a68}),
    0x44beaf0: (0x3aa01c0, 0x3b54110, {0x39aa2a0:0x39ab076, 0x39c4e30:0x39c5856}),
}


def sha(data):
    return sha256(data).hexdigest()


def read_objects(root):
    return {p.name:p.read_bytes() for p in sorted((root/"release/deps").glob("requests-*.deps_requests-*.rcgu.o"))}


def analyze(files):
    t = Target()
    im = unwind.Image(t.b, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        rows = {int(row[0],16):row for row in csv.reader(f, delimiter="\t") if row[0].startswith("0x")}
    require(t.read(LITERAL,25) == KEY, "newtype literal")
    funcs, callers = {}, {}
    for data in files.values():
        obj = unwind.Object(data)
        for names, sc, off, n in obj.functions():
            for name in names:
                funcs[name] = (obj, sc, off, n)
                if "ContentDeserializer" in name and "deserialize_struct" in name:
                    for q, (k, idx, a) in obj.relocations(sc).items():
                        sym = obj.text(obj.syms[idx][0])
                        if "UnvalidatedKeywordToValue" in sym and "11deserialize17" in sym:
                            require((k,a) == (4,-4), "caller PLT32")
                            callers.setdefault(sym,[]).append((name,q))

    def compare_one(name, va):
        obj, sc, off, n = funcs[name]
        require(off == 0 and n == t.fde[va]-va, "extent "+hex(va))
        code, spans = obj.body(sc,off,n)
        raw = t.read(va,n)
        masks, links = [], {}
        for q, (k, idx, a) in sorted(obj.relocations(sc).items()):
            require(k in (2,4,9), "relocation type")
            dest = va+q+4+struct.unpack_from("<i",raw,q)[0]
            p, _, j, pos, _ = obj.syms[idx]
            sym = obj.text(p) or obj.section_name(j).removeprefix(".text.")
            if va in CASES and q == 3:
                require(j and obj.section(j)[pos:pos+25] == KEY, "object literal")
            links[q] = dict(destination=dest,symbol=sym)
            masks.append(dict(offset=q,width=4,kind=k,addend=a))
        require(spans == tuple((m["offset"],4) for m in masks), "mask bounds")
        metrics = compare(code,raw,masks)
        f = obj.frame(sc,off)
        cause = unwind.cause(f,im.frame(va))
        print(hex(va), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"],
              "stable", metrics["relocation_qualified"], cause, flush=True)
        return dict(start=va,end=va+n,symbol=name,source_body_sha256=sha(code),target_body_sha256=sha(raw),
                    relocations=masks,links=links,comparison=metrics,unwind=cause),code,raw

    records, support, bodies = [], [], set()
    for va,(child,visitor,sites) in CASES.items():
        require(rows[va][1:4] == [hex(va+17),"17",""] and not rows[va][-1], "residual")
        expected = sorted((t.fde[p]-p, s+1-p) for p,s in sites.items())
        sym, = [s for s,c in callers.items() if sorted((funcs[k][3],q) for k,q in c)==expected]
        r, code, raw = compare_one(sym,va)
        require(r["comparison"]["relocation_qualified"] and r["unwind"] == "equal", "wrapper")
        require(r["relocations"] == [dict(offset=3,width=4,kind=2,addend=-4),
                dict(offset=13,width=4,kind=4,addend=-4)], "wrapper fields")
        require(raw[:3] == bytes.fromhex("488d15") and raw[7:13] == bytes.fromhex("b919000000e9")
                and r["links"][3]["destination"] == LITERAL and r["links"][13]["destination"] == child,
                "name, length and tail")
        for i in range(17):
            bad = bytearray(raw)
            bad[i] ^= 1
            passes = compare(code,bad,r["relocations"])["relocation_qualified"]
            q = next((q for q in (3,13) if q <= i < q+4), None)
            if q is None:
                require(not passes,"stable control")
            else:
                require(passes and va+q+4+struct.unpack_from("<i",bad,q)[0] != r["links"][q]["destination"],
                        "displacement control")
        frame = im.frame(va)
        require(unwind.cause(dict(frame,range=16),frame)=="range","short frame")
        r.update(source_offset=0,target_hex=raw.hex(),cie=frame["cie"].hex(),cfa=frame["cfa"].hex(),
                 sites=[hex(x) for x in sites.values()],visitor=hex(visitor))
        for p,s in sites.items():
            caller, = [k for k,q in callers[sym] if (funcs[k][3],q) == (t.fde[p]-p,s+1-p)]
            parent, _, parent_raw = compare_one(caller,p)
            require(parent_raw[s-p]==0xe8 and parent["links"][s+1-p] == dict(destination=va,symbol=sym),
                    "incoming edge")
            support.append(parent)
        inner, _, _ = compare_one(r["links"][13]["symbol"],child)
        require(inner["comparison"]["relocation_qualified"] and "deserialize_newtype_struct" in inner["symbol"],
                "child")
        a, b = (inner["links"][q] for q in (44,70))
        require(a == b and a["destination"] == visitor and "UnvalidatedKeywordToValue" in a["symbol"], "visitor")
        require(all(inner["links"][q]["destination"] == 0x64df4a0 for q in (60,100))
                and t.rela[0x64df4a0] == (8,0,0x635de30)
                and inner["links"][108]["destination"] == 0x63f0a50, "child cleanup")
        v, _, _ = compare_one(a["symbol"],visitor)
        require(all(t.fde[other]-other != funcs[a["symbol"]][3] for _,other,_ in CASES.values()
                    if other!=visitor), "swapped visitor")
        support.extend([inner,v])
        records.append(r)
        bodies.add(code)
    require(all(r["comparison"]["relocation_qualified"] and r["unwind"] == "equal" for r in support),
            "support comparison")
    body, = bodies
    return body,dict(target_sha256=SHA,objects={k:sha(v) for k,v in files.items()},
                     literal=KEY.decode(),records=records,support=support)


def build_delta(records,bodies_sha,census_sha):
    path = "research/work-items/" + HERE.name + "/"
    ev, src = path+"census.json", path+"bodies.bin"
    windows = []
    for i,r in enumerate(records):
        a = r["start"]
        require(r["comparison"]["relocation_qualified"] and r["source_body_sha256"] == bodies_sha, "body")
        windows.append(dict(id=WINDOW_PREFIX+format(a,"x"),component="action-wire",
            target="node115",start=a,end=r["end"],label=f"UnvalidatedKeywordToValue Deserialize entry ({a:#x})",
            target_body_sha256=r["target_body_sha256"], evidence=ev,
            source=dict(path=src,encoding="binary",offset=0,length=17,body_sha256=bodies_sha),
            source_kind="Rust 1.95.0 RE-002-node115-deps-wave-deployments, shared unlinked entry",
            boundary_basis="Complete FDE and STT_FUNC with matched callers, name literal and visitor route",
            relocations=dict(path=ev,pointer=["records",i,"relocations"])))
    return dict(windows=windows,evidence_sha256={ev:census_sha,src:bodies_sha})


if __name__ == "__main__":
    first, second = map(Path, sys.argv[1:3])
    files = read_objects(first)
    require(not first.samefile(second) and files and files == read_objects(second), "repeat")
    print("node115", SHA, len(files), "identical objects", flush=True)
    body, doc = analyze(files)
    for name, payload in [("bodies.bin",body),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE/name
        if sys.argv[3:] == ["--write"]:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name)
        print(sha(payload), name, flush=True)
