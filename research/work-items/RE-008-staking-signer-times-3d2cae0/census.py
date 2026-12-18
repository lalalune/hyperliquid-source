"""RE-008 #3928. CStaking signer-map dispatch and RawValue sequence rejection."""
import io
import json
from pathlib import Path
import re
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-008-staking-state-json-3c38550")
base = runpy.run_path(str(BASE/"census.py"))
read, check, sha, NODE, Node, fields, follow, cfi, place, eh_frame_records, data = (
    base[k] for k in "read check sha NODE Node fields follow cfi place eh_frame_records data".split())
ROOT, TIMES, ERROR, RING, ENTRY = 0x3c38550, 0x3d2cae0, 0x46f39b0, 0x4561da0, 0x465af00
SLOTS = {0x64e0b08:0x5c54800, 0x64df480:0x6355830, 0x64e14f0:0x5c53f00,
         0x64df498:0x141e264, 0x64df730:0x1680e60}
PLAN = {
    TIMES: [(ENTRY,"serialize_entry"), (0x455fd0,".LCPI"), (0x4536b0,".LCPI"),
            (RING,"ring_iter"), (ERROR,"6reject"), (0x64e0b08,"6syntax")],
    ERROR: [(0x64df480,"_rjem_malloc"), (0x7de6fb,"anon."),
            (0x64e14f0,"make_error"), (0x64df498,"handle_error")],
    RING: [],
    ENTRY: [(0x4713ba0,"serialize_key"), (0x4613e30,"collect_seq"), (0x7db8e6,"anon."),
            (0x6493ad0,"anon."), (0x64df730,"5panic"), (0x43bd910,"do_reserve")],
}
TOKEN = b"$serde_json::private::RawValue"
TEXT = {0x455fd0:TOKEN[14:], 0x4536b0:TOKEN[:16], 0x7de6fb:b"expected RawValue",
        0x7db8e6:b"internal error: entered unreachable code"}
WINDOW_PREFIX = "node115-staking-signer-time-json-"


def build_delta(records, bodies_sha, census_sha):
    check([r["start"] for r in records] == [TIMES,ERROR], "records")
    path = "research/work-items/" + HERE.name
    doc, body = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        check(r["target_sha256"] == r["placed_sha256"], "placement")
        label = ("CStaking signer time map field dispatcher" if i == 0
                 else "RawValue expected string error from signer time map")
        windows.append(dict(id=WINDOW_PREFIX+f"{a:x}", component="staking", target="node115",
            dependency="vendored-crates", label=f"serde_json 1.0.154 {label} ({hex(a)})",
            start=a, end=r["end"], target_body_sha256=r["target_sha256"], evidence=doc,
            source_kind="Rust 1.95.0 ThinLTO with outlined serde_json RawValue rejection",
            source=dict(path=body, offset=r["source_offset"], encoding="binary",
                        length=r["end"]-a, body_sha256=r["source_body_sha256"]),
            boundary_basis="FDE, STT_FUNC, CFI and signer-time dispatch from 0x3c38550",
            relocations=dict(path=doc, pointer=["records",i,"relocations"])))
    return dict(windows=windows, evidence_sha256={doc:census_sha, body:bodies_sha})


def compare(node, frames, fs, fn, a, source_offset=0):
    raw, rows, frame = fn[3].data(), fields(fn), frames[a]
    n = frame["end"]-a
    check(fn[2]["st_value"] == 0 and fn[2]["st_size"] == len(raw) == n, "extent")
    target = node.read(a,n)
    dests = []
    for r, (dst,name) in zip(rows, PLAN[a], strict=True):
        dests.append(dst)
        p = r["offset"]
        r["destination"] = hex(dst)
        kind = 9 if dst in SLOTS else 2 if dst in TEXT or dst == 0x6493ad0 else 4
        check(name in r["symbol"] and r["kind"] == kind, "binding")
        if kind == 4:
            op = 0xe9 if a == TIMES and dst in (ERROR,ENTRY) else 0xe8
            check(raw[p-1] == op and dst in frames, "branch")
        elif kind == 2:
            if name == ".LCPI":
                sym, = fn[1].get_symbol_by_name(r["symbol"])
                off = sym["st_value"]
                buf = fn[0].get_section(sym["st_shndx"]).data()[off:off+16]
            else:
                buf = data(fs,fn,r["symbol"])
            r["source_data"] = buf.hex()
            if dst in TEXT:
                check(node.read(dst,len(buf)) == buf == TEXT[dst], "literal")
            else:
                loc = node.read(dst,24)
                _, length, line, col = struct.unpack("<QQII",loc)
                path = node.read(node.relative(dst),length)
                check(path.endswith(b"/serde_json/src/ser.rs") and (line,col) == (664,42), "location")
                r.update(target_location=loc.hex(), target_path=path.decode())
    linked = place(raw,a,n,rows,dests)
    check(linked == target and node.read(a+1,n) != linked, "target")
    for i in range(len(dests)):
        wrong = dests.copy()
        wrong[i] += 1
        check(place(raw,a,n,rows,wrong) != target, "edge")
    mask = {i for r in rows for i in range(r["offset"],r["offset"]+4)}
    for i in range(n):
        bad = bytearray(raw)
        bad[i] ^= 1
        try:
            changed = place(bad,a,n,rows,dests)
        except ValueError as exc:
            check(str(exc) == "field" and i in mask, "operand")
        else:
            check(changed != target, "mutation")
    try:
        place(raw[:-1],a,n,rows,dests)
    except ValueError as exc:
        check(str(exc) == "extent", "truncation")
    else:
        raise ValueError("short body accepted")
    peers = [k for k,f in frames.items() if f["end"]-k == n]
    hits = [k for k in peers if all(i in mask or x == y for i,(x,y) in enumerate(
        zip(raw,node.read(k,n),strict=True)))]
    check(a in hits, "self")
    placed_hits = [k for k in hits if place(raw,k,n,rows,dests) == node.read(k,n)]
    check(placed_hits == [a], "all destinations")
    return dict(**frame, placed_hits=placed_hits, source_offset=source_offset, symbol=fn[2].name, raw=raw.hex(),
                placed=linked.hex(), source_body_sha256=sha(raw), target_sha256=sha(target),
                placed_sha256=sha(linked), raw_equal=sum(x == y for x,y in zip(raw,target,strict=True)),
                same_size=len(peers), masked_hits=hits, relocations=rows, unwind=cfi(node,frame,fn))


def parent(node, frames, fs):
    root, = fs["state"]
    saved, = json.loads((BASE/"census.json").read_bytes())["records"]
    rows = fields(root)
    plan = [int(r["destination"],16) for r in saved["relocations"]]
    check(root[3].data() == bytes.fromhex(saved["raw"]) and
          place(root[3].data(), ROOT,1199,rows,plan) == node.read(ROOT,1199), "caller")
    unwind = cfi(node,frames[ROOT],root)
    obj = root[0].get_section_by_name(".eh_frame").data()
    fde = bytes.fromhex(unwind["fde"])
    cie = bytes.fromhex(unwind["cie"])
    offset = obj.index(fde)+4-struct.unpack_from("<I",fde,4)[0]
    check(offset >= 0 and obj[offset:offset+len(cie)] == cie, "caller CIE link")
    check(unwind["fde"][16:] == saved["unwind"]["fde"][16:], "caller CFI")
    left,right = [r for r,d in zip(rows,plan,strict=True) if d == TIMES]
    check(left["symbol"] == right["symbol"] and "5times" in left["symbol"] and
          (left["offset"],right["offset"]) == (507,543), "time map sites")
    return follow(fs,root,left)


def gap(fn):
    return dict(raw=fn[3].data().hex(), symbol=fn[2].name, fields=fields(fn))


def main():
    node = Node()
    check(sha(node.data) == NODE, "node #115")
    frames = {f["start"]:f for f in eh_frame_records(node.data)[1]}
    for slot, dst in SLOTS.items():
        check(node.relative(slot) == dst, "slot")
    text = ELFFile(io.BytesIO(node.data)).get_section_by_name(".text")
    raw = text.data()
    refs = {TIMES:[],ERROR:[]}
    for m in re.finditer(b"[\xe8\xe9]",raw[:-4]):
        site = text["sh_addr"]+m.start()
        dst = site+5+struct.unpack_from("<i",raw,m.start()+1)[0]
        if dst in refs:
            refs[dst].append(site)
    check(refs == {TIMES:[0x3c3874a,0x3c3876e], ERROR:[0x3d2cb38,0x46f751d]}, "xrefs")
    out = Path(sys.argv[1])
    fs = read(out/"outlined")
    t = parent(node,frames,fs)
    r = fields(t)
    times = compare(node,frames,fs,t,TIMES)
    error = compare(node,frames,fs,follow(fs,t,r[4]),ERROR,len(t[3].data()))
    ring = compare(node,frames,fs,follow(fs,t,r[3]),RING)
    miss_entry = gap(follow(fs,t,r[0]))
    inline = read(out/"inline")
    other = parent(node,frames,inline)
    call, = [r for r in fields(other) if "serialize_entry" in r["symbol"]]
    entry = compare(node,frames,inline,follow(inline,other,call),ENTRY)
    check(len(other[3].data()) == 89 and len(miss_entry["raw"]) == 2*295, "controls")
    doc = dict(target_sha256=NODE, records=[times,error], caller=ROOT, xrefs=refs,
               slots={hex(k):hex(v) for k,v in SLOTS.items()}, outlined_ring=ring,
               outlined_entry_gap=miss_entry, inline_entry=entry, inline_time_gap=gap(other))
    bodies = bytes.fromhex(times["raw"]+error["raw"])
    for path, content in [("bodies.bin",bodies),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if sys.argv[2:] == ["--write"]:
            (HERE/path).write_bytes(content)
        check((HERE/path).read_bytes() == content,path)
    print("Linux #115",NODE)
    print("CStaking in both builds 1199 placed at 50 fields")
    for rec in (times,error,ring,entry):
        print(hex(rec["start"]), "raw",rec["raw_equal"], "placed",len(rec["placed"])//2,
              "fields",len(rec["relocations"]), "hits",len(rec["masked_hits"]),"of",rec["same_size"])
    print("Outlined entry 295 vs 344, inline dispatcher 89 vs 122")


if __name__ == "__main__":
    main()
