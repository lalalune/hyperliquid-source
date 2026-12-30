"""RE-001 #3929. Compare route formatting and three drop paths with node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"research/work-items/RE-002-node115-json-l1map-pair-seq")]
from compare import Target, Object, SHA, require, digest as sha
from byte_progress import compare
import unwind_compare_115 as unwind

WINDOW_PREFIX = "node115-receiver-tz-connect-"
ROUTE = 0x1466380
RX, TZ, TCP = 0x161b4b0, 0x162afe0, 0x16f4ef0
SITES = {
    ROUTE: ("path.path", "core..fmt..Display", [(22, 9, "9Formatter3pad", 0x64df720)]),
    RX: ("channel.channel", "std..sync..mpmc..Receiver", [
        (12, 4, "7release17h", 0x1619880), (21, 4, "7release17h", 0x1619700),
        (26, 4, "7release17h", 0x1619790)]),
    TZ: ("time.chrono", "drop_in_place$LT$chrono..offset..local..tz_info..Error", [
        (10, 4, "drop_in_place$LT$std..io..error..Error", 0x162af10)]),
    TCP: ("socket.socket", "drop_in_place$LT$tokio..net..tcp..stream..TcpStream..connect_mio", [
        (13, 4, "drop_in_place$LT$tokio..net..tcp..stream..TcpStream$GT$", 0x16f3e80),
        (23, 9, "close", 0x64dfe78)])
}
CALLS = {RX: [(0x1616e90, 0x1617fa7), (0x1618070, 0x1619255)],
         TCP: [(0x16f5e80, 0x16f6234)]}
HELPERS = {0x167fa70: "9Formatter3pad", 0x141e3a0: "format_inner", 0x1466330: "Display",
           0x1616e90: "MultiPoint", 0x1618070: "MultiPoint", 0x16f5e80: "TcpSocket7connect",
           0x162bc50: "tz_info..Error", 0x162af10: "io..error..Error", 0x16f3e80: "TcpStream",
           **{a: "Receiver$LT$C$GT$7release" for _, _, _, a in SITES[RX][2]}}


def evidence(t):
    index = ROOT/"research/byte-windows.json"
    results = {}
    for path in [index] + json.loads(index.read_bytes())["shards"]:
        for w in json.loads((ROOT/path).read_bytes())["windows"]:
            a = w["start"]
            if a not in HELPERS or w["target"] != "node115":
                continue
            src, ref = w["source"], w["relocations"]
            raw = t.read(a, t.fde[a]-a)
            code = (ROOT/src["path"]).read_bytes()[src["offset"]:][:len(raw)]
            rel = []
            if ref:
                rel = json.loads((ROOT/ref["path"]).read_bytes())
                for k in ref["pointer"]:
                    rel = rel[k]
            result = compare(code, raw, rel)
            require(w["end"] == t.fde[a] and HELPERS[a] in w["label"]
                    and sha(code) == src["body_sha256"] and sha(raw) == w["target_body_sha256"]
                    and result["relocation_qualified"] and a not in results, hex(a))
            results[a] = dict(start=a, end=t.fde[a], label=w["label"], target_sha256=sha(raw),
                              source_sha256=sha(code), raw_equal_bytes=result["raw_equal_bytes"])
    require(results.keys() == HELPERS.keys(), "missing helper")
    return [results[a] for a in sorted(results)]


def read_object(directory, entry):
    prefix, needle, expected = SITES[entry]
    found, twin, join = [], [], []
    for p in directory.glob(prefix+"*.rcgu.o"):
        obj = Object(p.read_bytes())
        for name, code, rel in obj.functions():
            if entry == ROUTE:
                if name == "join":
                    join.append(rel)
                if len(code) != 26:
                    continue
            if entry == RX and "drop_in_place$LT$std..sync..mpsc..Receiver" in name:
                twin.append((name, code, rel))
            if needle not in name or (entry == RX and "4drop17h" not in name):
                continue
            sec, = [i for nm, typ, i, v, size in obj.syms if nm == name and typ == 2
                    and v == 0 and size == len(code) == obj.sh[i][5]]
            require(len(rel) == len(set(r[3] for r in rel)), "distinct targets")
            for (o, k, add, symbol), (off, kind, part, _) in zip(rel, expected, strict=True):
                require((o,k,add) == (off,kind,-4) and part in symbol, symbol)
                if entry == RX:
                    require("mpmc7counter17Receiver" in symbol, symbol)
            if entry == TZ:
                tables = []
                for i, refs in obj.rela.items():
                    if not obj.names[i].startswith(".data.rel.ro") or len(refs) != 2:
                        continue
                    (o,k,b,s), (q,h,c,r) = refs
                    if obj.syms[s][2] != sec:
                        continue
                    at, size = obj.sh[i][4:6]
                    require((o,k,b,q,h,c,size) == (0,1,0,24,1,0,32)
                            and obj.b[at:at+size] == struct.pack("<4Q",0,24,8,0)
                            and "tz_info..Error" in obj.syms[r][0] and "Debug" in obj.syms[r][0],
                            "compiled vtable")
                    tables.append(obj.syms[r][0])
                require(len(tables) == 1, "vtable count")
            found.append((name, code, rel, unwind.Object(obj.b).frame(sec,0)))
    item, = found
    if entry == ROUTE:
        slots, = join
        require(slots[2][0:3] == (88,2,-4) and slots[2][3] != item[0]
                and slots[3] == (110,2,-4,item[0]) and "format_inner" in slots[5][3],
                "route is argument two")
    if entry == RX:
        alias, = twin
        require(alias[1:] == item[1:3], "mpsc and mpmc twin")
    return (*item, twin[0][0] if twin else None)


def dest(a, data, offset):
    return a+offset+4+struct.unpack_from("<i", data, offset)[0]


def check(t, image, a, item, offset):
    name, code, rel, frame, alias = item
    raw = t.read(a, t.fde[a]-a)
    require(len(raw) == len(code), "FDE extent")
    masks = [dict(offset=o, width=4, kind=k, addend=b) for o,k,b,s in rel]
    targets = {o: address for o,k,part,address in SITES[a][2]}
    m = compare(code, raw, masks)
    require(m["relocation_qualified"] and all(dest(a,raw,o)==addr for o,addr in targets.items()), "body")
    calls = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for caller, site in CALLS.get(a, []):
        ops = {i.address:i for i in md.disasm(t.read(caller,t.fde[caller]-caller),caller)}
        ins = ops[site]
        require(ins.mnemonic == "call" and ins.bytes[0] == 0xe8 and dest(site,ins.bytes,1) == a, "call")
        calls.append(dict(caller=caller, site=site, raw=ins.bytes.hex()))
    if a == ROUTE:
        start = 0x14664c0
        ops = {i.address:i for i in md.disasm(t.read(start,t.fde[start]-start),start)}
        refs = []
        for site, addr in [(0x1466734,0x45ba6d), (0x146676d,0x1466330),
                           (0x1466783,a), (0x146678f,0x433517), (0x146679e,0x64df6e8)]:
            ins = ops[site]
            require(ins.mnemonic == ("call" if site == 0x146679e else "lea")
                    and dest(site,ins.bytes,ins.size-4) == addr, "route setup")
            refs.append(dict(site=site, raw=ins.bytes.hex(), target=addr))
        require(t.read(0x45ba6d,33) == b"/*__private__axum_nest_tail_param"
                and t.read(0x433517,3).hex() == "c0c000"
                and t.rela[0x64df6e8] == (8,0,0x141e3a0)
                and t.rela[targets[22]] == (8,0,0x167fa70), "route data")
        calls.append(dict(caller=start, refs=refs))
    if a == TZ:
        table = 0x6405938
        require(t.read(table,32) == struct.pack("<4Q",0,24,8,0)
                and t.rela[table] == (8,0,a) and t.rela[table+24] == (8,0,0x162bc50), "vtable")
        calls.append(dict(table=table, debug=0x162bc50, size=24, alignment=8))
    if a == TCP:
        kind, sym, add = t.rela[targets[23]]
        require((kind, t.dyn(sym), add) == (6, "close", 0), "close slot")
    target = image.frame(a)
    require(unwind.cause(frame,target) == ("padding" if a in (RX, ROUTE) else "equal")
            and frame["cfa"] == bytes(8 if a in (RX, ROUTE) else 4) and target["cfa"] == bytes(4) and target["lsda"] is None
            and unwind.cause(dict(frame,range=len(code)+1),target) == "range", "CFI")
    for i in range(len(code)):
        bad = bytearray(raw)
        bad[i] ^= 1
        passed = compare(code,bad,masks)["relocation_qualified"]
        field = next((o for o in targets if o <= i < o+4), None)
        if field is None:
            require(not passed, "stable byte")
        else:
            require(passed and dest(a,bad,field) != targets[field], "operand byte")
    return dict(start=a, end=t.fde[a], target_hex=raw.hex(), target_body_sha256=sha(raw),
                source_offset=offset, source_symbol=name, alternate=alias, source_body_sha256=sha(code),
                relocations=masks, destinations=[dict(symbol=s, target=targets[o]) for o,k,b,s in rel],
                comparison=m, incoming=calls, cie=target["cie"].hex(), cfa=target["cfa"].hex(),
                source_cfa=frame["cfa"].hex())


# Compared here as a control. node115-blst-mpsc-receiver-drop-161b4b0 holds this window.
REGISTERED_ELSEWHERE = {0x1466380, 0x161b4b0, 0x16f4ef0}


def build_delta(records, bodies_sha, census_sha):
    windows = []
    src = (HERE/"bodies.bin").relative_to(ROOT).as_posix()
    ev = (HERE/"census.json").relative_to(ROOT).as_posix()
    for i, (a, r) in enumerate(zip(SITES, records, strict=True)):
        require(r["start"] == a and r["comparison"]["relocation_qualified"], "record")
        if a in REGISTERED_ELSEWHERE:
            continue
        windows.append(dict(id=WINDOW_PREFIX+f"{a:x}", target="node115", component="foundation",
            dependency="rust-std" if a == RX else "rust-core", source_kind="sysroot-crate rebuild",
            label=f"{r['source_symbol']} ({a:#x})",
            boundary_basis="Full target .text FDE and object STT_FUNC with CFI, caller or vtable and tail destinations",
            start=a, end=r["end"], target_body_sha256=r["target_body_sha256"], evidence=ev,
            source=dict(path=src, encoding="binary", offset=r["source_offset"], length=r["end"]-a,
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "independent builds")
    t = Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    body, records = b"", []
    print("node115", SHA, flush=True)
    for a in SITES:
        obj = read_object(args.first, a)
        require(obj == read_object(args.second, a), "build disagreement")
        row = check(t, image, a, obj, len(body))
        records.append(row)
        body += obj[1]
        print(hex(a), row["target_hex"], obj[1].hex(), row["comparison"], flush=True)
    doc = dict(target_sha256=SHA, records=records, references=evidence(t))
    for name, data in [("bodies.bin",body), ("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, sha(data), flush=True)
