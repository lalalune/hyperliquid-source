"""RE-009 #3923. The three-vector return through the ABCI block worker."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items").resolve()
PROBE = ITEMS / "RE-009-node115-abci-round-outcome-map/probe"
MAPS = ITEMS / "RE-009-node115-abci-round-map-cleanup/pair.rs"
spec = importlib.util.spec_from_file_location("writer", ITEMS / "RE-009-node115-abci-writer-replacement/verify.py")
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)
p, d, require = writer.pending, writer.d, writer.require
FLAGS = ["--edition=2024", "-Awarnings", "-O", "-Coverflow-checks=yes", "--emit=obj",
         "-Ccodegen-units=1", "-Clto=off"]
RETURN, PAIR, VEC, ROW, SIDE = 0x230c150, 0x230c350, 0x22ffff0, 0x230f410, 0x22fc4b0
TABLE = 0x5ea650
HEAD = ("outcomes..Head$u20$as", 4, 0x2309b80)
FREE = ("sdallocx", 9, 0x64df4a0)
OUTCOME = ("drop_in_place$LT$core..result..Result$LT$outcomes..Row", 4, ROW)
TAIL = ("Vec$LT$outcomes..Side$GT$", 4, VEC)
ENTRY = ("drop_in_place$LT$outcomes..Side$GT$", 4, SIDE)
p.EXTENTS.update({RETURN:253, PAIR:60, VEC:172, ROW:381, SIDE:248,
                  0x22ed900:2125, 0x2c71eb0:11193})
p.FIELDS[RETURN] = [HEAD, OUTCOME, FREE, TAIL, TAIL, OUTCOME, ("outcomes..Pair$GT$",4,PAIR),
                    FREE, TAIL, TAIL, p.RESUME, p.CLEAN, p.CLEAN]
p.FIELDS[PAIR] = [HEAD, OUTCOME, OUTCOME, p.RESUME]
p.FIELDS[VEC] = [ENTRY, FREE, ENTRY, FREE, p.RESUME, p.CLEAN]
p.FIELDS[ROW] = [(".rodata._ZN4core", 2, TABLE)] + [FREE]*4
p.stream.SLOTS = {0x64df4a0:0x635de30, 0x64df4c0:0x1680cab}


def operands(code):
    """Include E9 tail calls and distinguish RIP-relative LEA from GOT calls."""
    fields = {}
    for ins in d.decode(code, 0).values():
        if ins.bytes[0] in (0xe8, 0xe9):
            if ins.bytes[0] == 0xe9 and ins.bytes[1:] != bytes(4):
                continue
            fields[ins.address+1] = 4
        elif "rip" in ins.op_str:
            fields[ins.address+ins.size-4] = 2 if ins.mnemonic == "lea" else 9
    return fields


p.stream.operands = operands


def source():
    base = (PROBE/"outcomes.rs").read_text().replace('include!("alloc.rs");', (PROBE/"alloc.rs").read_text())
    maps = MAPS.read_text()
    maps = maps[maps.index("#[path"):].replace("../../../src", str(Path("src").resolve()))
    maps = maps.replace("Pair","Side").replace("fn main()", "fn side()")
    maps = maps.replace(" as drop"," as destroy").replace("drop::<","destroy::<")
    return base.replace("fn main() {", maps + (HERE/"returned.rs").read_text() +
                        "\nfn main() { side(); std::hint::black_box(glue::<Returned> as unsafe fn(_));")


def build(src):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp)/"outcomes.rs").write_text(src)
        subprocess.run(["rustc","+1.95.0",*FLAGS,"outcomes.rs"], cwd=tmp, check=True)
        obj = d.Object((Path(tmp)/"outcomes.o").read_bytes())
    funcs = {f[0]:f for f in obj.functions}
    name, = [n for n in funcs if "drop_in_place$LT$outcomes..Returned$GT$" in n]
    records = {RETURN:p.extract(obj,*funcs[name])}
    for va,parent,index in [(PAIR,RETURN,6),(VEC,RETURN,3),(ROW,RETURN,1),(SIDE,VEC,0)]:
        symbol = records[parent]["relocations"][index]["symbol"]
        fn = funcs[symbol.removeprefix(".text.")]
        if va in (PAIR,VEC):
            records[va] = p.extract(obj,*fn)
            continue
        section = obj.sections[fn[1]]["name"]
        code = obj.data[section]
        require(section==symbol and fn[2:]==(0,len(code)), "whole helper")
        refs = [dict(offset=at,width=4,kind=k,symbol=s,addend=a)
                for at,k,s,a in obj.relocations(section)]
        records[va] = dict(symbol=fn[0],body=code.hex(),relocations=refs)
        if va==ROW:
            tab = refs[0]["symbol"]
            require(obj.data[tab]==bytes(52), "table storage")
            records[va]["entries"] = list(obj.relocations(tab))
    return records


def jump_table(node, rec):
    src = bytes.fromhex(rec["body"])
    target = p.native(node,ROW)
    p.stream.START, p.stream.END, p.stream.FIELDS = ROW, ROW+len(target), p.FIELDS[ROW]
    metric = p.stream.compare(src,rec,target)
    labels = d.decode(src,0)
    placed = bytearray(52)
    for j,(at,k,s,a) in enumerate(rec["entries"]):
        require((at,k,s)==(4*j,2,".text."+rec["symbol"]) and a-at in labels, "jump entry")
        struct.pack_into("<i",placed,at,ROW+a-TABLE-at)
    pos = node.offset(TABLE)
    actual = node.blob[pos:pos+52]
    require(len(rec["entries"])==13 and placed==actual,"placed jump table")
    print(hex(ROW),metric["raw_equal_bytes"],"raw",metric["non_relocation_bytes"],
          "outside RELA, 13 jump entries placed")
    return dict(start=ROW,comparison=metric,table=actual.hex(),target_body_sha256=d.digest(target),
                destinations=[f[2] for f in p.FIELDS[ROW]],**rec)


def call_sites(node):
    p.stream.START = 0x22ed900
    frame = p.stream.native_frame(node)
    addr = frame+17+struct.unpack_from("<i",node.blob,node.offset(frame)+17)[0]
    pos = node.offset(addr)
    data = node.blob[pos:pos+77]
    require(addr==0x20c0e4 and data[:5]==bytes.fromhex("ff9b4d0148"),"LSDA header")
    it = iter(data[5:])

    def uleb():
        value = shift = 0
        while True:
            b = next(it)
            value |= (b & 127)<<shift
            if b<128:
                return value
            shift += 7

    rows = []
    for _ in range(12):
        start,size,pad,action = uleb(),uleb(),uleb(),uleb()
        rows.append([0x22ed900+start,0x22ed900+start+size,0x22ed900+pad if pad else 0,action])
    require(next(it,None) is None,"call table length")
    for pc,expected in [(0x22ede0b,0x22ee0b1),(0x22ede51,0x22ee099),(0x22edf68,0x22ee073),
                        (0x22ee028,0x22ee099),(0x22ee068,0x22ee073)]:
        hits = [(landing,action) for a,b,landing,action in rows if a<=pc<b]
        require(hits==[(expected,0)],"landing pad")
    return dict(frame=hex(frame),address=hex(addr),raw=data.hex(),rows=rows)


def callers(node):
    # Whole FDE decodes, with exact anchors for the return stores and unwind handoffs.
    blocks = {
        0x2c71eb0: [(0x2c71ecc,0x2c71ed4),(0x2c7447e,0x2c744c7)],
        0x22ed900: [(0x22ed915,0x22ed918),(0x22ede03,0x22ede10),(0x22edf95,0x22edfd6),
                    (0x22ee073,0x22ee0ba)],
        0x2d23610: [(0x2d242ed,0x2d24302),(0x2d24f19,0x2d24f84),(0x2d255b2,0x2d255bf)]}
    rows = {}
    for start,ranges in blocks.items():
        raw = p.native(node,start)
        instructions = d.decode(raw,start)
        for pc,end in ranges:
            while pc<end:
                ins = instructions[pc]
                rows[hex(pc)] = [ins.bytes.hex(),ins.mnemonic+" "+ins.op_str]
                pc += ins.size
            require(pc==end,"anchor extent")
    for pc,text in [(0x2c71ecc,"mov qword ptr [rsp + 0x1f0], rdi"),
                    (0x2c744c3,"mov qword ptr [rax + 0x40], rcx"),
                    (0x22ede03,"lea rdi, [rsp + 0x68]"),(0x22ede0b,"call 0x2c71eb0"),
                    (0x22edf9d,"mov qword ptr [r12 + 0x40], rax"),
                    (0x22ee085,"jle 0x22ee0a0"),(0x22ee0a0,"lea rdi, [rsp + 0x68]"),
                    (0x22ee0a5,"call 0x230c150"),(0x22ee0b8,"jmp 0x22ee0f9"),
                    (0x2d242ed,"lea rdi, [rsp + 0x1a0]"),(0x2d242fd,"call 0x22ed900"),
                    (0x2d24f80,"mov qword ptr [rax + 0x70], rcx"),(0x2d255ba,"call 0x2dfa610")]:
        require(rows[hex(pc)][1]==text,hex(pc))
    return rows


def controls(src, records, node):
    cases = {}
    for label,changed,va in [
            ("executed360",src.replace("Pair(Head, Outcome)","Pair(Head, Outcome, [u64; 7])")
                              .replace("Pair>() == 304","Pair>() == 360"),RETURN),
            ("side112",src.replace("A, B, [u64; 4]","A, B, [u64; 5]")
                          .replace("Side>() == 104","Side>() == 112"),VEC)]:
        wrong = build(changed)
        parent = wrong[RETURN]["body"]==records[RETURN]["body"]
        require(parent==(va==VEC),"negative parent")
        rec = wrong[va]
        code = bytes.fromhex(rec["body"])
        native = p.native(node,va)
        metric = d.compare(code,native,rec["relocations"]) if len(code)==len(native) else None
        require(metric is None or not metric["relocation_qualified"],"stride control")
        cases[label] = dict(parent_unchanged=parent,checked=hex(va),length=len(code),
                            sha256=d.digest(code),comparison=metric)
        print(label,"parent unchanged",parent,hex(va),len(code),"B rejected",
              metric["equal_non_relocation_bytes"] if metric else "extent")
    return cases


def verify(args):
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 Linux x86-64 node #115",d.SHA)
    print("rustc +1.95.0",*FLAGS,"outcomes.rs")
    src = source()
    raw = build(src)
    require(raw==build(src),"repeat build")
    rows = [p.verify_body(node,va,raw[va],1) for va in (RETURN,PAIR,VEC)]
    rows[0]["source_offset"] = 0
    census = writer.census(node,rows[0])
    require(list(census["hits"])==[hex(RETURN)],"ambiguous")
    rows.append(jump_table(node,raw[ROW]))
    names = {}
    for rec in rows:
        for ref,dest in zip(rec["relocations"],rec["destinations"],strict=True):
            symbol = ref["symbol"].removeprefix(".text.")
            require(names.setdefault(dest,symbol)==symbol,"symbol drift")
            if dest in raw:
                require(raw[dest]["symbol"]==symbol,"symbol mismatch")
    side = raw[SIDE]
    require(len(bytes.fromhex(side["body"]))==411 and len(p.native(node,SIDE))==248,"side profile")
    print("Joint build",hex(SIDE),"411 vs 248 B, unmatched")
    calls = callers(node)
    pads = call_sites(node)
    print(len(calls),"instruction anchors,",len(pads["rows"]),"LSDA ranges, five landing paths")
    neg = controls(src,raw,node)
    print("Repeat builds agree. Three opcode and 23 field mutations rejected.")
    doc = dict(target_sha256=d.SHA,records=rows,census=census,side_miss=side,anchors=calls,
               caller_lsda=pads,controls=neg,resume_plt=writer.bindings(node)["plt_slot"],
               sources={f.name:d.digest(f.read_bytes()) for f in
                        [PROBE/"outcomes.rs",PROBE/"alloc.rs",MAPS,HERE/"returned.rs",
                         Path("src/node115-base/src/l1_map.rs")]})
    for filename,data in [("compiled.json",(json.dumps(doc,indent=2, sort_keys=True)+"\n").encode()),
                          ("body.bin",bytes.fromhex(rows[0]["body"]))]:
        path = HERE/filename
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes()==data,"drift "+filename)


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target",type=Path,default=d.NODE)
    parser.add_argument("--write",action="store_true")
    verify(parser.parse_args())
