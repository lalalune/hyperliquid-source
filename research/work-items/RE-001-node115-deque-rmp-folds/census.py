"""#3929, static node 115 VecDeque MessagePack folds."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/" + HERE.name
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-deque-rmp-folds-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind



def build(path, units):
    import os
    require(not path.exists(), "use a fresh target directory")
    env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "-j2", "--release",
                    "--manifest-path", str(HERE / "probe/Cargo.toml"), "--", f"-Ccodegen-units={units}"],
                   env=env, check=True)


def frame(data, name, target):
    obj = unwind.Object(data)
    f, = [obj.frame(sc, off) for names,sc,off,_ in obj.functions() if name in names]
    require(unwind.cause(f, target) == "equal" and target["lsda"] is None, "unwind")
    require(unwind.cause(dict(f, range=f["range"]-1), target) == "range", "range control")
    return dict(cfa=f["cfa"].hex(), cie=f["cie"].hex())


def fields(rels):
    return [dict(offset=q, width=4, kind=k, addend=a) for q,k,a,_ in rels]


VEC = "alloc::vec::Vec<u8>"
BUF = "&mut deque_probe::Buffer"
LOC, GOT = 0x64a46c8, 0x64df520
# End VA, element, writer, direct and buffered callees, inbound call sites.
ROWS = {
    0x4ff1c10: (0x4ff1e7e, "deque_probe::Transfer", BUF, 0x5af7240, 0x5af6ea0, [0x52aca95]),
    0x4ff1e80: (0x4ff20d5, "u64", VEC, 0x57cfd20, 0x57cfd20, [0x52bd89f, 0x52f90d3]),
    0x4ff20e0: (0x4ff2335, "u64", BUF, 0x57d00b0, 0x57cfd20,
                [0x5292f9f, 0x52dcbbf, 0x52ea9ef, 0x52fd073]),
    0x4ff2340: (0x4ff259e, "deque_probe::PriorityDequeEntry", VEC, 0x5191730, 0x5191730, [0x52bc851]),
    0x4ff25a0: (0x4ff27fe, "deque_probe::PriorityDequeEntry", BUF, 0x5191920, 0x5191730, [0x52bca51]),
}


def incoming(t):
    import bisect
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    starts = sorted(t.fde)
    refs = {}
    for dest, (*_, sites) in ROWS.items():
        refs[dest] = []
        for site in sites:
            base = starts[bisect.bisect_right(starts, site)-1]
            end = t.fde[base]
            ops = list(md.disasm_lite(t.read(base, end-base), base))
            require(ops[-1][0]+ops[-1][1] == end and
                    (site, 5, "call", hex(dest)) in ops, "caller FDE")
            refs[dest].append(dict(start=hex(base), end=hex(end), site=hex(site),
                                   instruction=t.read(site, 5).hex()))
    return refs


def read_build(path):
    obs = [reader.Object(p.read_bytes()) for p in
           sorted((path/"release/deps").glob("deque_probe-*.deque_probe.*.rcgu.o"))]
    funcs = {s: (b, r, o) for o in obs for s, b, r in o.functions()}
    dem = reader.demangle(set(funcs) | {v for b,r,o in funcs.values() for *_,v in r})
    folds = {}
    for start, (_, elem, writer, *_) in ROWS.items():
        s, = [s for s in funcs if dem[s].startswith(
            f"<alloc::collections::vec_deque::iter::Iter<{elem}> as core::iter::traits::iterator::Iterator>::try_fold")
            and f"Serializer<{writer}> as serde_core::ser::Serializer>::collect_seq" in dem[s]]
        folds[start] = s
    require(len(set(folds.values())) == 5, "distinct monomorphizations")
    return funcs, dem, folds, obs


def callee(elem, writer):
    if elem == "u64":
        return f"rmp::encode::uint::write_uint::<{writer}>"
    return f"<{elem} as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<{writer}>>"


def check(t, image, path, control):
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r[0],16): r for r in csv.reader(f,delimiter="\t") if r[0].startswith("0x")}
    funcs, dem, folds, obs = read_build(path)
    refs = incoming(t)
    blob, rows, helpers, bindings = b"", [], {}, {}
    for start, (end, elem, writer, direct, buffered, _) in ROWS.items():
        row = ledger[start]
        require(row[1:4] == [hex(end),str(end-start),""] and not row[-1] and
                t.fde[start] == end, "ledger and FDE")
        sym = folds[start]
        code, ops, obj = funcs[sym]
        target = t.read(start, end-start)
        require(len(code) == len(target) != control[start], "extent and 16-unit control")
        masks = fields(ops)
        stats = compare(code, target, masks)
        require(stats["relocation_qualified"], "stable bytes")
        seq, = [s for s, (_,rs,_) in funcs.items() if "::collect_seq" in dem[s]
                and any(v == sym for *_,v in rs)]
        links = []
        destinations = [direct]*3 + [buffered,direct,buffered,LOC,GOT]
        for i, ((q,k,a,s),dest) in enumerate(zip(ops,destinations,strict=True)):
            def resolve(b):
                return start+q+4+struct.unpack_from("<i",b,q)[0]
            require(a == -4 and resolve(target) == dest, "target reference")
            require(code[q:q+4] == bytes(4), "unplaced")
            bad = bytearray(target)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and resolve(bad)!=dest, "field control")
            link = dict(dest=hex(dest), operand=target[q:q+4].hex())
            if i < 6:
                role = callee(elem, VEC if i in (3,5) else writer)
                require(dem[s] == role and k == 4 and code[q-1] == 232, "element call")
                require(bindings.setdefault(role,dest) == dest, "symbol destination")
                link["symbol"] = role
                body, rels, _ = funcs[s]
                n = t.fde[dest]-dest
                helpers[hex(dest)] = dict(symbol=role, source_length=len(body),
                    source_sha256=sha(body), target_length=n, target_sha256=sha(t.read(dest,n)))
            elif i == 6:
                loc, = [x for o in obs if (x := o.location(s))]
                actual = t.location(dest)
                require(k == 2 and loc[0].endswith("rmp-serde-1.3.0/src/encode.rs")
                        and actual[0].endswith("/rmp-serde/src/encode.rs")
                        and actual[1:] == loc[1:] == [525,17], "element count Location")
                link.update(source_suffix="rmp-serde-1.3.0/src/encode.rs", target_suffix="rmp-serde/src/encode.rs",
                            line=525, column=17, target_path_sha256=sha(actual[0].encode()))
            else:
                require(k == 9 and code[q-2:q] == bytes.fromhex("ff15")
                        and dem[s] == "core::panicking::panic_const::panic_const_add_overflow"
                        and t.rela[dest] == (8,0,0x1681da0) and 0x1681da0 in t.fde, "panic GOT")
                link.update(symbol=dem[s], implementation="0x1681da0")
            links.append(link)
        masked = {q+i for q,_,_,_ in ops for i in range(4)}
        for i in set(range(len(target))) - masked:
            bad = bytearray(target)
            bad[i] ^= 1
            require(not compare(code,bad,masks)["relocation_qualified"], "stable byte control")
        rows.append(dict(start=start,end=end,symbol=dem[sym],source_offset=len(blob),
                         source_body_sha256=sha(code),target_body_sha256=sha(target),
                         target_hex=target.hex(),comparison=stats,relocations=masks,
                         bindings=links,frame=frame(obj.b,sym,image.frame(start)),
                         source_caller=dem[seq],source_caller_length=len(funcs[seq][0]),
                         callers=refs[start],control_length=control[start]))
        blob += code
    for x,y in [(1,2),(3,4)]:
        a,b = rows[x],rows[y]
        require(a["source_body_sha256"] == b["source_body_sha256"] and
                a["relocations"] == b["relocations"] and a["symbol"] != b["symbol"], "twin bytes")
        for left,right in [(a,b),(b,a)]:
            mismatch = [i for i,(l,r) in enumerate(zip(left["bindings"],right["bindings"]))
                        if l.get("symbol") != r.get("symbol")]
            require(mismatch == [0,1,2,4] == [i for i,(l,r) in enumerate(
                zip(left["bindings"],right["bindings"])) if l["dest"] != r["dest"]], "writer swap")
    return blob, dict(work_item="RE-001",target_sha256=reader.SHA,records=rows,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        if va not in ROWS:
            raise ValueError('unknown fold site')
        _, elem, writer, *_ = ROWS[va]
        mode = "owned" if writer == VEC else "borrowed"
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="foundation",
            dependency="rust-alloc",start=va,end=end,
            label=f"alloc VecDeque<{elem.split('::')[-1]}>::Iter::try_fold, MessagePack {mode} writer (layout probe)",
            source_kind="Rust 1.95.0 alloc, ThinLTO, rmp-serde 1.3.0",
            boundary_basis="Complete .text FDE, direct caller and six element calls, equal unwind",
            target_body_sha256=r["target_body_sha256"],evidence=ev,
            source=dict(path=src,encoding="binary",offset=r["source_offset"],length=end-va,
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev,pointer=["records",i,"relocations"])))
    return dict(windows=windows,evidence_sha256={ev:census_sha,src:bodies_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build_root", type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = args.build_root
    if args.build:
        for label, units in (("a",2), ("b",2), ("control",16)):
            build(root/label, units)
    funcs, _, folds, _ = read_build(root/"control")
    control = {a:len(funcs[s][0]) for a,s in folds.items()}
    t = reader.Target()
    image = unwind.Image(t.b,unwind.TARGET_NAMES)
    code, doc = check(t,image,root/"a",control)
    require((code, doc) == check(t,image,root/"b",control), "repeat comparison")
    for name, data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(sha(data), name)
    for r in doc["records"]:
        print(hex(r["start"]),r["comparison"]["raw_equal_bytes"],r["comparison"]["equal_non_relocation_bytes"])
