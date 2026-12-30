"""RE-008 #3928. Clone of the 88-byte owner upstream of the filtered map."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent/"RE-008-staking-row208-3bcbc80"/"census.py"))
check, sha, build, fields, place, follow = (
    base[k] for k in ("check", "sha", "build", "fields", "place", "follow"))
START, END, RING = 0x39161e0, 0x3916353, 0x45838b0
LOC, FAIL, FREE, RESUME, PANIC = 0x646f278, 0x64df830, 0x64df4a0, 0x63f0a50, 0x64df4c0
SLOTS = {FAIL:0x1680c10, FREE:0x635de30, PANIC:0x1680cab, 0x64df480:0x6355830, 0x64df498:0x141e264}
PLANS = {
    START: [0x3924af0,0x4587ff0,0x392a5e0,RING,LOC,FAIL,LOC,FAIL,FREE,0x392f8e0,RESUME,PANIC],
    RING: [0x64df498,0x64df480,0x43bd910,0x64df568,0x64df508,0x450d2b0,0x450a040,
           0x450a040,0x64df498,0x452f090,RESUME,0x452f090,RESUME],
}
NAMES = {
    START: ["BTreeMap","VecDeque","BTreeMap","VecDeque","anon.","unwrap_failed","anon.",
            "unwrap_failed","_rjem_sdallocx","BTreeMap","_Unwind_Resume","panic_in_cleanup"],
    RING: ["handle_error","_rjem_malloc","do_reserve_and_handle","memmove","memcpy",
           "vec_deque..iter","vec_deque..iter","vec_deque..iter","handle_error","drop_in_place",
           "_Unwind_Resume","drop_in_place","_Unwind_Resume"],
}
FLAGS = base["THIN"] + ["-Cllvm-args=-inline-threshold=150"]
WINDOW_PREFIX = "node115-orderbook-row-clone-39161e0"


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check(r["start"] == START and r["end"] == END and r["source_body_sha256"] == bodies_sha
          and r["placed_sha256"] == r["target_sha256"], "window")
    path = "research/work-items/" + HERE.name
    doc, body = path + "/census.json", path + "/bodies.bin"
    row = dict(id=WINDOW_PREFIX, component="orderbook", target="node115",
               label="Copy owner before filtered 208-byte row expansion (0x39161e0)",
               start=START, end=END, target_body_sha256=r["target_sha256"], evidence=doc,
               source_kind="Rust 1.95.0 ThinLTO fieldwise clone with layout-equivalent members",
               source=dict(path=body, offset=0, encoding="binary", length=371, body_sha256=bodies_sha),
               boundary_basis="FDE, STT_FUNC, CFI, LSDA and caller 0x4193100",
               relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={doc:census_sha, body:bodies_sha})


def location(node,fs,name):
    seen = set()
    for group in fs.values():
        for obj, tab, _, _ in group:
            if id(obj) in seen:
                continue
            seen.add(id(obj))
            for sym in tab.get_symbol_by_name(name) or []:
                if sym["st_shndx"] == "SHN_UNDEF":
                    continue
                sec = obj.get_section(sym["st_shndx"])
                check(sec.data() == node.read(LOC,24) == struct.pack("<QQII",0,90,306,46), "Location")
                r, = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
                check((r["r_info_type"],r["r_offset"]) == (1,0), "pointer")
                ptr = tab.get_symbol(r["r_info_sym"])
                off = ptr["st_value"] + r["r_addend"]
                text = obj.get_section(ptr["st_shndx"]).data()[off:off+90]
                check(node.relative(LOC) == 0x4449e9 and text == node.read(0x4449e9,90)
                      and text.endswith(b"/alloc/src/collections/btree/map.rs"), "path")
                return dict(path=text.decode(), bytes=sec.data().hex(), address=LOC, file=0x4449e9)
    raise ValueError("missing Location")


def compare(node, frames, fn, start):
    raw, refs = fn[3].data(), fields(fn)
    size = frames[start]["end"]-start
    target = node.read(start,size)
    plan = PLANS[start]
    for r, dest, name in zip(refs, plan, NAMES[start], strict=True):
        p = r["offset"]
        kind = 2 if dest == LOC else 9 if dest in SLOTS or dest in (0x64df568,0x64df508) else 4
        check(r["kind"] == kind and name in r["symbol"], "binding")
        op = {2:b"\x48\x8d\x3d",4:b"\xe8",9:b"\xff\x15"}[kind]
        check(raw[p-len(op):p] == op, f"instruction {p}")
        r["destination"] = hex(dest)
    linked = place(raw,start,size,refs,plan)
    check(linked == target and node.read(start+1,size) != linked, "placement")
    for i in range(size):
        bad = bytearray(raw)
        bad[i] ^= 1
        try:
            result = place(bad,start,size,refs,plan)
        except ValueError as exc:
            check(str(exc) == "field" and any(r["offset"] <= i < r["offset"]+4 for r in refs), "field")
        else:
            check(result != target, "mutation")
    for i in range(len(plan)):
        wrong = plan.copy()
        wrong[i] += 1
        check(place(raw,start,size,refs,wrong) != target, "shifted destination")
    hits = [pos for pos,f in frames.items() if f["end"]-pos == size
            and place(raw,pos,size,refs,plan) == node.read(pos,size)]
    check(start in hits, "scan")
    return dict(**frames[start], source_offset=0, raw=raw.hex(), placed=linked.hex(), hits=hits,
                raw_equal=sum(x == y for x,y in zip(raw,target,strict=True)),
                source_body_sha256=sha(raw), placed_sha256=sha(linked), target_sha256=sha(target),
                relocations=refs, symbol=fn[2].name, unwind=base["cfi"](node,frames[start],fn))


def root(fs):
    entry, = fs["duplicate"]
    r, = fields(entry)
    check("copy_owner" in r["symbol"], "root")
    return follow(fs,entry,r)


def measure(node, frames, src):
    fs = build(src,FLAGS)
    fn = root(fs)
    row = compare(node,frames,fn,START)
    refs = row["relocations"]
    check(refs[4]["symbol"] == refs[6]["symbol"], "shared location")
    loc = location(node,fs,refs[4]["symbol"])
    ring = compare(node,frames,follow(fs,fn,refs[3]),RING)
    misses = {hex(PLANS[START][i]):base["gaps"](node,frames,PLANS[START][i],follow(fs,fn,refs[i]))
              for i in (0,1,2,9)}
    return row,ring,misses,loc


def main():
    node = base["Node"]()
    check(sha(node.data) == base["NODE"], "node")
    frames = {r["start"]:r for r in base["eh_frame_records"](node.data)[1]}
    check(frames[START]["end"] == END, "FDE")
    for slot,dst in SLOTS.items():
        check(node.relative(slot) == dst, "slot")
    elf = base["ELFFile"](base["io"].BytesIO(node.data))
    dyn = elf.get_section_by_name(".dynsym")
    check({r["r_offset"]:dyn.get_symbol(r["r_info_sym"]).name
           for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_offset"] in (0x64df508,0x64df568) and r["r_info_type"] == 6}
          == {0x64df508:"memcpy",0x64df568:"memmove"}, "copy slots")
    sites = [(0x4192d80,0x4193100,START),(0x4192d80,0x4193115,0x38774d0),
             (0x38cf3b0,0x38cf3cd,START),(0x38cf3b0,0x38cf3da,0x38774d0)]
    for owner,p,dst in sites:
        check(owner <= p < frames[owner]["end"]-4 and dst in frames and
              node.read(p,5) == b"\xe8"+struct.pack("<i",dst-p-5), "xref")
    src = (HERE/"probe.rs").read_text(encoding="utf-8")
    text = "use std::collections::{BTreeMap,VecDeque};\n" + src[src.index("#[derive(Clone)]"):]
    with tempfile.TemporaryDirectory(dir="work") as d:
        (Path(d)/"test.rs").write_text(text+(HERE/"check.rs").read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(["rustc","+1.95.0","--edition=2024","--test","-O","-Coverflow-checks=yes",
                        "test.rs","-o","bounds"], cwd=d, check=True)
        check("1 passed; 0 failed" in subprocess.check_output(["./bounds"], cwd=d,text=True), "bounds")
    row,ring,gaps,loc = measure(node,frames,src)
    check((row,ring,gaps,loc) == measure(node,frames,src), "two builds")
    alt = src[:src.index("fn copy_owner")]+"fn copy_owner(x: &Input) -> Input { x.clone() }\n"
    control = base["gaps"](node,frames,START,root(build(alt,FLAGS)))
    doc = dict(target_sha256=base["NODE"],source_sha256=sha(src.encode()),flags=base["FLAGS"]+FLAGS,
               sites=sites,records=[row],ring=ring,helpers=gaps,location=loc,derive=control)
    for name,data in [("bodies.bin",bytes.fromhex(row["raw"])),
                      ("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data,name)
    print("Linux #115",base["NODE"])
    for r in (row,ring):
        print(hex(r["start"]),"raw",r["raw_equal"],"placed",r["end"]-r["start"],"fields",
              len(r["relocations"]),"LSDA",len(r["unwind"]["lsda"])//2,"padding",
              r["unwind"]["extra_nops"],"hits",list(map(hex,r["hits"])))
    print("Two builds, 12 clone cases, byte and edge controls passed. Derived length",len(control["raw"])//2)
    for k,g in gaps.items():
        print(k,"unmatched",len(g["raw"])//2,"vs",len(g["target"])//2)


if __name__ == "__main__":
    main()
