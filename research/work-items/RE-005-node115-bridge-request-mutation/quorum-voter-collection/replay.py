"""RE-005 #3917, static placement only. Run from project root."""
import hashlib
import struct
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, "tools")
from elf_index import sections

if not __debug__:
    raise SystemExit("assertions required")
root = Path("research/work-items")
harness = root / "RE-002-node115-sysroot-residual-census/harnesses/rsc5_nearfix_t3"
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()


def sha(buf):
    return hashlib.sha256(buf).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True)


def unique(rows, part):
    row, = [x for x in rows if part in x]
    return row


digest = sha(image)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, sys.version, run("rustc", "+1.95.0", "-Vv"), run("readelf", "-v").splitlines()[0])
inputs = {str(p):sha(p.read_bytes()) for p in sorted(harness.rglob("*")) if p.is_file()
          and p.suffix in (".rs",".toml",".lock")}
for p in sorted(Path(__file__).parent.glob("*")):
    if p.name != "rings.rs" and p.suffix in (".rs",".sh"):
        inputs[str(p.relative_to(Path.cwd()))]=sha(p.read_bytes())
print(inputs)
source_sha = sha(json.dumps(inputs,sort_keys=True).encode())
secs = sections(image)


def at(va, n):
    s, = [s for s in secs if s["name"] in (".rodata",".data.rel.ro",".text",".plt")
          and s["address"] <= va and va+n <= s["address"]+s["size"]]
    pos = va-s["address"]+s["offset"]
    return image[pos:pos+n]


frames = run("readelf","-wf",node).splitlines()
for a,b in [(0x36872c0,0x36874d1),(0x451d640,0x451d7e7),(0x3dd9f10,0x3dda220),
            (0x354faf0,0x3550397),(0x4376e80,0x4376f81),(0x36e3320,0x36e342a)]:
    print(unique(frames,f"pc={a:016x}..{b:016x}"))
del frames
for site,dest in [(0x3687391,0x451d640),(0x36873a0,0x36c7f70),
                  (0x451d68a,0x3dd9f10),(0x451d71f,0x354faf0),(0x451d789,0x4376e80),
                  (0x3dd9f6f,0x37c9490),(0x3dda103,0x37c9490),(0x3dda17d,0x43bd910)]:
    call=at(site,5)
    assert call[0]==232 and site+5+int.from_bytes(call[1:],"little",signed=True)==dest
    print(hex(site),call.hex(),hex(dest))
dynamic = run("readelf","-Wr",node).splitlines()
for slot,dest in [(0x64df498,0x141e264),(0x64e4e18,0x36e3320),
                   (0x64df480,0x6355830),(0x64df4a0,0x635de30),(0x64df490,0x141e251)]:
    row = unique(dynamic,f"{slot:016x}  ")
    print(row)
    assert row.split()[2:]==["R_X86_64_RELATIVE",f"{dest:x}"]

for slot,name in [(0x64dfb50,"memcmp@GLIBC_2.2.5"),(0x64ee178,"_Unwind_Resume@GCC_3.0")]:
    row = unique(dynamic,f"{slot:016x}  ")
    assert name in row
    print(row)
plt = at(0x63f0a50,6)
assert plt[:2]==b"\xff\x25" and 0x63f0a56+int.from_bytes(plt[2:],"little",signed=True)==0x64ee178
print("PLT",plt.hex())
del dynamic
registry = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))
for va in (0x4376e80,0x36e3320,0x43bd910):
    r, = [r for r in registry["windows"] if r["start"]==va]
    src = r["source"]
    i,n = src["offset"],src["length"]
    code = Path(src["path"]).read_bytes()[i:i+n]
    assert len(code)==n and sha(code)==src["body_sha256"] and code==at(va,n)
    print(r["id"],hex(va),n,sha(code))
del registry
plans = [("12FromIterator",0x451d640,423,"rust-alloc")]
got = {"_rjem_malloc":0x64df480,"_rjem_sdallocx":0x64df4a0,"handle_alloc_error":0x64df490,
       "12handle_error":0x64df498,"driftsort_main":0x64e4e18}
calls = {"14spec_from_iter":0x3dd9f10, "bulk_push":0x354faf0,
         "insertion_sort_shift_left":0x4376e80,"_Unwind_Resume":0x63f0a50}

def build(directory):
    objects = {}
    for p in sorted(directory.glob("*.collect.*.rcgu.o.rcgu.o")):
        data = p.read_bytes()
        syms = [line.split() for line in run("readelf","-Ws",p).splitlines() if len(line.split())==8]
        rels = {}
        symbols = {int(s[0][:-1]):s[7] for s in syms if s[0].endswith(":") and s[0][:-1].isdigit()}
        kinds = {1:"64",2:"PC32",4:"PLT32",9:"GOTPCREL"}
        for sec in sections(data):
            if sec["type"] != 4:
                continue
            name = sec["name"].removeprefix(".rela")
            rows = []
            for at_off in range(sec["offset"],sec["offset"]+sec["size"],24):
                pos,info,add = struct.unpack_from("<QQq",data,at_off)
                rows.append((pos,"R_X86_64_"+kinds[info & 0xffffffff],symbols[info >> 32],add))
            rels[name] = rows
        objects[p] = (data, sections(data), syms, rels)
    inner, = [s for _,_,syms,_ in objects.values() for s in syms
              if s[3]=="FUNC" and "12SpecFromIter" in s[7] and s[6].isdigit()]
    print("unmatched Vec helper",inner[7],inner[2],"vs",0x3dda220-0x3dd9f10)
    assert int(inner[2]) == 1093
    found = []
    for token,va,n,_ in plans:
        (obj,sym), = [(o,s) for o,(_,_,syms,_) in objects.items() for s in syms
                   if s[3]=="FUNC" and s[2]==str(n) and token in s[7]]
        found.append((obj,sym))
    bodies = []
    for (obj,sym),(token,va,n,dependency) in zip(found,plans):
        data,table,syms,rels = objects[obj]

        def section(sec):
            return data[sec["offset"]:sec["offset"]+sec["size"]]

        def resolve(name):
            entry, = [s for s in syms if s[7]==name and s[6].isdigit()]
            assert int(entry[1],16)==0
            sec = table[int(entry[6])]
            assert int(entry[2]) in (0,sec["size"])
            return sec

        sec = resolve(sym[7])
        assert sec["name"]==".text."+sym[7] and n==sec["size"]
        print(sym[7],hex(va),unique(run("readelf","-wf",obj).splitlines(),f"pc=0000000000000000..{n:016x}"))
        raw = section(sec)
        placed = bytearray(raw)
        target = at(va,n)
        refs = []

        for fields in rels.get(sec["name"],[]):
            pos,kind,name,add = fields
            assert add==-4 and placed[pos:pos+4]==bytes(4)
            if kind=="R_X86_64_GOTPCREL":
                dst, = [v for k,v in got.items() if k in name]
            elif kind=="R_X86_64_PLT32":
                dst, = [v for k,v in calls.items() if k in name]
            else:
                raise AssertionError(kind)
            placed[pos:pos+4] = (dst-4-va-pos).to_bytes(4,"little",signed=True)
            refs.append(dict(offset=pos,kind=kind,symbol=name,destination=dst,addend=-4))
            print(hex(pos),kind,name,hex(dst))

        print(hex(va),n,sha(raw),sha(placed),sha(target))
        assert placed == target
        for i in range(n):
            corrupt = placed.copy()
            corrupt[i] ^= 1
            assert corrupt != target
        bodies.append(dict(label=sym[7],start=va,end=va+n,size=n,offset=0,dependency=dependency,
                           source_sha256=source_sha,raw_hex=raw.hex(),placed_hex=placed.hex(),
                           raw_sha256=sha(raw),placed_sha256=sha(placed),target_body_sha256=sha(target),
                           raw_equal=sum(x==y for x,y in zip(raw,target)),placed_equal=n,
                           corruptions_rejected=n,relocations=refs))
    return bodies


a,b = map(Path,sys.argv[1:])
assert a.resolve()!=b.resolve()
bodies = build(a)
assert bodies==build(b)
print([(v["raw_equal"],v["placed_equal"]) for v in bodies])
result = dict(target_sha256=digest,inputs=inputs,bodies=bodies)
print("one-bit negatives",sum(v["corruptions_rejected"] for v in bodies))
out = Path(__file__).with_name("bodies.json")
if not out.exists(): out.write_text(json.dumps(result,indent=2)+"\n", encoding="utf-8")
assert json.loads(out.read_text(encoding="utf-8")) == result
print(sha(out.read_bytes()),out.name)
