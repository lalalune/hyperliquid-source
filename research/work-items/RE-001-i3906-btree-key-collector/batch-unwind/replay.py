# SPDX-License-Identifier: MIT
"""RE-001 #3906. Static two-build and landing-pad comparison."""
from pathlib import Path
import hashlib
import json
import runpy
import struct
import subprocess as sp
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from byte_progress import compare
from elf_index import sections

if not __debug__:
    raise RuntimeError("Run with assertions")
here = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not (sha(image) == digest):
    raise AssertionError()
sec = {s["name"]:s for s in sections(image)}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
extract = runpy.run_path("research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py")["obj_functions"]
source = (here.parent/"probe.rs").read_text().split("use std::collections")[0]
source += (here.parent/"selection-order/selection.rs").read_text() + (here/"batch.rs").read_text()
flags = "rustc +1.95.0 --edition=2021 --crate-type cdylib --emit=obj -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 -Clto=thin -Cllvm-args=-inline-threshold=225 -Csave-temps row.rs".split()


def build(code):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root/"row.rs").write_text(code)
        sp.run(flags, cwd=root, check=True)
        obj, = root.glob("row.row.*.rcgu.o")
        symbols = extract(obj, "^project$|3row4fill|drop_in_place.*(linked_list..IntoIter|btree..set..BTreeSet)")
        data = obj.read_bytes()
        tables = {s["name"].removeprefix(".gcc_except_table."):data[s["offset"]:s["offset"]+s["size"]]
                  for s in sections(data) if s["name"].startswith(".gcc_except_table.")}
        out = {}
        for key,part in [("project","project"),("fill","3row4fill"),("rest","linked_list"),("set","btree..set")]:
            name, = [k for k in symbols if part in k]
            out[key] = (*symbols[name], tables.get(name,b""))
        return out


def read(va,n,section=".text"):
    s = sec[section]
    if not (s["address"] <= va and va+n <= s["address"]+s["size"]):
        raise AssertionError()
    i = va-s["address"]+s["offset"]
    return image[i:i+n]


def sites(data):
    # Only the LPStart-omitted / ULEB128 call-site tables in this packet.
    pos = 0
    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0,35,7):
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("oversize")
    if not (data[0] == 255 and data[1] in (155,255)):
        raise AssertionError()
    pos = 2
    if data[1] == 155:
        distance = uleb()
        if not (pos + distance <= len(data) and not any(data[pos+distance:])):
            raise AssertionError()
    if not (data[pos] == 1):
        raise AssertionError()
    pos += 1
    size = uleb()
    end = pos + size
    rows = []
    while pos < end:
        rows.append(tuple(uleb() for _ in range(4)))
    if not (pos == end):
        raise AssertionError()
    return rows


def covered(rows, offset):
    row, = [r for r in rows if r[0] <= offset < r[0]+r[1]]
    return row[2:]


def decode(data,base):
    ops = {i.address:i for i in decoder.disasm(data,base)}
    if not (sum(i.size for i in ops.values()) == len(data)):
        raise AssertionError()
    return ops


built = build(source)
if not (built == build(source)):
    raise AssertionError()
bounds = {"project":(0x457c740,0x457c918), "fill":(0x3d3a190,0x3d3a231),
          "rest":(0x4591b90,0x4591c2d), "set":(0x392ffe0,0x3930331),
          "producer":(0x457d950,0x457da7a), "caller":(0x44dcd90,0x44dcf71)}
lsdas = {"project":(0x340ca4,40), "fill":(0x304944,12), "producer":(0x340e34,24)}
lines = sp.check_output(["readelf","-wf",node],text=True).splitlines()
raw = {}
tables = {}
ops = {}
records = {}
for name,(start,end) in bounds.items():
    k, = [j for j,l in enumerate(lines) if " FDE " in l and f"pc={start:016x}..{end:016x}" in l]
    raw[name] = read(start,end-start)
    ops.update(decode(raw[name],start))
    record = dict(frame=lines[k],target_hex=raw[name].hex())
    if name in lsdas:
        address,size = lsdas[name]
        fde = sec[".eh_frame"]["address"]+int(lines[k].split()[0],16)
        if not ("cie=0039672c" in lines[k]):
            raise AssertionError()
        disp = read(fde+16,5,".eh_frame")
        if not (disp[0]==4 and disp[1:]==bytes.fromhex(lines[k+1].split(":")[1])):
            raise AssertionError()
        if not (fde+17+int.from_bytes(disp[1:],"little",signed=True)==address):
            raise AssertionError()
        data = read(address,size,".gcc_except_table")
        tables[name] = sites(data)
        record.update(lsda=hex(address),augmentation=disp.hex(),table=data.hex(),sites=tables[name])
    if name in built:
        body,rel,table = built[name]
        record.update(source_hex=body.hex(),relocations=rel,source_table=table.hex(),
                      source_size=len(body),target_size=end-start)
        if len(body)==end-start:
            record["comparison"] = compare(body,raw[name],rel)
    records[name] = record

if not (ops[0x44dcef1].op_str=="0x457c740"):
    raise AssertionError()
for addr,dest in [(0x457c7b3,0x457d950),(0x457c85b,0x3d3a190),(0x457c8fb,0x4591b90),
                  (0x457c905,0x392ffe0),(0x457c90d,0x63f0a50),(0x3d3a1da,0x3900ef0),
                  (0x457d9e6,0x3ebd810),(0x457da4f,0x4534c70)]:
    if not (ops[addr].mnemonic=="call" and ops[addr].op_str==hex(dest)):
        raise AssertionError()
for addr,slot in [(0x457c7e8,0x64df4a0),(0x4591baf,0x64df4a0),(0x3d3a223,0x64df4a0),
                  (0x457da66,0x64df4a0),(0x457c912,0x64df4c0)]:
    i = ops[addr]
    if not ("rip" in i.op_str and addr+i.size+struct.unpack("<i",i.bytes[-4:])[0]==slot):
        raise AssertionError()
dyn = sp.check_output(["readelf","-rW",node],text=True).splitlines()
bindings = [l for l in dyn if l.split()[:1] in [["00000000064df4a0"],["00000000064df4c0"]]]
if not ({int(l.split()[0],16):tuple(l.split()[-2:]) for l in bindings} == {
    0x64df4a0:("R_X86_64_RELATIVE","635de30"),0x64df4c0:("R_X86_64_RELATIVE","1680cab")}):
    raise AssertionError()
for name,pairs in {"project":[(0x73,0x19d,0),(0x11b,0x1a2,0),(0x1c5,0x1d2,1)],
                   "producer":[(0x96,0xf7,0),(0xff,0x124,1)],"fill":[(0x4a,0x7e,0)]}.items():
    for off,pad,action in pairs:
        if not (covered(tables[name],off)==(pad,action)):
            raise AssertionError()
        if not (ops[bounds[name][0]+off].mnemonic=="call" and bounds[name][0]+pad in ops):
            raise AssertionError()

# Compare roles with all differing offsets retained. Only the linked-list
# destructor has full relocation-qualified code identity in this build.
for name,expected in {"project":[("5drive",0x1ad,0),("4fill",0x1b2,0),("btree..set",0x1e2,1)],
                      "fill":[("3add",0x8b,0)]}.items():
    body,rel,table = built[name]
    rows = sites(table)
    records[name]["source_sites"] = rows
    if not (len(rows)==len(tables[name])):
        raise AssertionError()
    for symbol,pad,action in expected:
        r, = [r for r in rel if symbol in r["symbol"]]
        if not (body[r["offset"]-1]==232):
            raise AssertionError()
        if not (covered(rows,r["offset"]-1)==(pad,action)):
            raise AssertionError()
    if not ([(bool(r[2]),r[3]) for r in rows]==[(bool(r[2]),r[3]) for r in tables[name]]):
        raise AssertionError()

# Start at the first nonzero landing pad in each LSDA, and include every
# byte through the end of the symbol. Never align the unequal parent bodies.
suffixes = {
    "project":[("linked_list..IntoIter",4,0x4591b90),("btree..set",4,0x392ffe0),
               ("_Unwind_Resume",4,0x63f0a50),("panic_in_cleanup",9,0x64df4c0)],
    "fill":[("_rjem_sdallocx",9,0x64df4a0),("_Unwind_Resume",4,0x63f0a50)]
}
if not (read(0x63f0a50,6,".plt")==bytes.fromhex("ff2522d70f00")):
    raise AssertionError()
if not (any(l.startswith("00000000064ee178 ") and "_Unwind_Resume@" in l for l in dyn)):
    raise AssertionError()
for name,expected in suffixes.items():
    body,rel,_ = built[name]
    first = lambda rows: min(row[2] for row in rows if row[2])
    s = first(records[name]["source_sites"])
    t = first(tables[name])
    start = bounds[name][0]+t
    suffix = body[s:]
    target = raw[name][t:]
    fields = [dict(r,offset=r["offset"]-s) for r in rel if r["offset"]>=s]
    if not (len(fields)==len(expected)):
        raise AssertionError()
    fixed = bytearray(suffix)
    for r,(part,kind,dest) in zip(fields,expected):
        if not (part in r["symbol"] and (r["kind"],r["width"],r["addend"])==(kind,4,-4)):
            raise AssertionError()
        off = r["offset"]
        if not (fixed[off:off+4]==bytes(4)):
            raise AssertionError()
        struct.pack_into("<i",fixed,off,dest-4-start-off)
    stats = compare(suffix,target,fields)
    if not (stats["relocation_qualified"] and fixed==target):
        raise AssertionError()
    masked = {r["offset"]+j for r in fields for j in range(4)}
    for j in range(len(target)):
        mutated = bytearray(target)
        mutated[j] ^= 1
        if not (compare(suffix,mutated,fields)["relocation_qualified"]==(j in masked)):
            raise AssertionError()
        if not (fixed != mutated):
            raise AssertionError()
    records[name]["pads"] = dict(target_va=hex(start),source_offset=s,bindings=expected,
                                 fields=fields,metrics=stats,placed_sha256=sha(fixed))
    print(name,hex(start),"raw",stats["raw_equal_bytes"],"placed",len(fixed),"flips rejected",len(target))

rest,rel,_ = built["rest"]
r, = rel
if not ((r["symbol"],r["offset"],r["kind"],r["width"],r["addend"])==("_rjem_sdallocx",34,9,4,-4)):
    raise AssertionError()
placed = bytearray(rest)
struct.pack_into("<i",placed,34,0x64df4a0-4-(0x4591b90+34))
if not (placed==raw["rest"] and records["rest"]["comparison"]["relocation_qualified"]):
    raise AssertionError()
if not (not records["set"]["comparison"]["relocation_qualified"]):
    raise AssertionError()
if not ([(len(built[k][0]),len(raw[k])) for k in ("project","fill")]==[(488,472),(174,161)]):
    raise AssertionError()
bad = build(source.replace("Ranked(Score, [u8; 20])","Ranked(Score, [u8; 12])"))["rest"][0]
if not (len(bad)!=len(rest) or not compare(bad,raw["rest"],rel)["relocation_qualified"]):
    raise AssertionError()
for j in range(len(rest)):
    flipped = bytearray(placed)
    flipped[j] ^= 1
    if not (flipped != raw["rest"]):
        raise AssertionError()
wrong = bytearray.fromhex(records["project"]["table"])
wrong[18] ^= 1
if not (covered(sites(wrong),0x11b)!=(0x1a2,0)):
    raise AssertionError()
output = dict(target=digest,source_sha256=sha(source.encode()),flags=flags,bindings=bindings,
              records=records,narrow_rest=bad.hex(),wrong_landing=wrong.hex())
encoded = json.dumps(output,indent=2)+"\n"
if sys.argv[1:]==["--emit"]:
    (here/"records.json").write_text(encoded)
else:
    if not ((here/"records.json").read_text()==encoded):
        raise AssertionError()
print("RE-001 #3906 #115",digest,"capstone",capstone.__version__)
print("Two builds identical. Full body sizes and LSDA rows [start,length,pad,action]")
for k,v in records.items():
    print(k,len(raw[k]),v.get("source_size"),v.get("sites"),v.get("source_sites"))
print("list drop 153/157 raw, 157/157 placed. Rejected narrow row, 157 bit changes and wrong fill pad.")
