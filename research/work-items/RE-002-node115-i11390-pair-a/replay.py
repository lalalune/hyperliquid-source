"""From the repository root, python3 -B .../replay.py [--record]. MIT."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
sys.path.insert(0, "tools")
from byte_progress import compare, digest
from elf_index import sections

if not __debug__ or sys.argv[1:] not in ([], ["--record"]):
    raise SystemExit("run with assertions enabled, optional --record")
P = Path(__file__).resolve().parent.relative_to(Path.cwd())
W = Path("work/i11390-pair-a")
W.mkdir(parents=True, exist_ok=True)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# drop, producing caller, vtable, poll, URI, resolve, connect (ELF VAs)
CASES = [
    (0x15a9c50, 0x15d0660, 0x63ff730, 0x159d600, 0x15ab130, 0x15a9730, 0x15a8900),
    (0x174d9c0, 0x16d7df0, 0x640e908, 0x17457f0, 0x174dd00, 0x174d750, 0x174ccc0),
    (0x2aa31b0, 0x294f1a0, 0x6446298, 0x2a64e20, 0x2aae2f0, 0x2a9ded0, 0x2a938c0),
]
node = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(node) == SHA
print(P.name, "node115", SHA)
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
unpack = struct.unpack_from


def region(image, s):
    return image[s["offset"]:s["offset"]+s["size"]]


def build(out, *opts):
    args = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "--emit=obj",
            "-O", "-Ccodegen-units=1", *opts, str(P/"probe.rs"), "-o", out]
    print(" ".join(args))
    subprocess.run(args, cwd=outdir, env=dict(os.environ, TMPDIR=str(outdir)), check=True)
    return (outdir/out).read_bytes()


def extract(obj):
    # ELF64 little-endian RELA, as emitted by the pinned compiler.
    assert unpack("<HH", obj, 16) == (1, 62)
    table = sections(obj)
    data = {s["name"]: region(obj, s) for s in table}
    syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
    names = [data[".strtab"][i:].split(b"\0", 1)[0].decode() or table[k]["name"]
             for i, _, _, k, _, _ in syms]
    idx, = [i for i, n in enumerate(names) if "drop_in_place" in n
            and "probe..make.." in n and syms[i][1] & 15 == 2]
    name = names[idx]
    sec = ".text." + name
    body = data[sec]
    assert table[syms[idx][3]]["name"] == sec
    assert syms[idx][-2:] == (0, len(body)) == (0, 257)

    def relocs(section):
        return [(o, r & 0xffffffff, a, names[r >> 32])
                for o, r, a in struct.iter_unpack("<QQq", data[".rela"+section])]

    refs = [dict(offset=o, kind=k, addend=a, symbol=n, width=4) for o,k,a,n in relocs(sec)]
    vt, = [n for n in data if n.startswith(".data.rel.ro.") and len(data[n]) == 32
           and (0, 1, 0, sec) in relocs(n)]
    vrefs = relocs(vt)
    assert len(vrefs) == 2 and vrefs[1][:3] == (24, 1, 0) and "probe4make" in vrefs[1][3]
    eh = data[".eh_frame"]
    fields = relocs(".eh_frame")
    f, = [o-8 for o,k,a,n in fields if (k,a,n) == (2,0,sec)]
    c = f+4-unpack("<I", eh, f+4)[0]
    ls = ".gcc_except_table."+name
    assert (f+17, 2, 0, ls) in fields and ".rela"+ls not in data
    assert (c+19, 2, 0, "DW.ref.rust_eh_personality") in fields
    assert relocs(".data.DW.ref.rust_eh_personality") == [(0,1,0,"rust_eh_personality")]
    assert unpack("<IIB", eh, f+8) == (0,257,4)
    def record(i):
        return eh[i:i+4+unpack("<I", eh, i)[0]]
    return body, refs, dict(symbol=name, vtable=data[vt].hex(), vtable_rela=vrefs,
                            cie=record(c).hex(), fde=record(f).hex(), lsda=data[ls].hex())


with tempfile.TemporaryDirectory(dir=W.resolve()) as tmp:
    outdir = Path(tmp)
    # Keep rustc's input path relative, including in the object metadata.
    (outdir/P).mkdir(parents=True)
    (outdir/P/"probe.rs").write_bytes((P/"probe.rs").read_bytes())
    one = build("one.o")
    assert one == build("two.o")
    body, refs, meta = extract(one)
    small, oldrefs, ctrl = extract(build("small.o", "--cfg", "small"))
print("identical objects", digest(one), "drop", digest(body), "small", digest(small))
assert bytes.fromhex(meta["vtable"]) == struct.pack("<4Q", 0,3744,8,0)
assert bytes.fromhex(ctrl["vtable"]) == struct.pack("<4Q", 0,3392,8,0)
assert digest(body) == "f90dd2951ad9d5e6d2e720b5854f7dfb6ef6b6d2847b28b1745bfb59129065b6"
assert digest(small) == "ac4764322184dbe70021ea92e743f69395159cf4fff3732202072bd30710c83b"
assert (small[10:14], body[10:14]) == (struct.pack("<I",0xd38), struct.pack("<I",0xe98))

secs = {s["name"]:s for s in sections(node)}


def read(va, size, section=".text"):
    s = secs[section]
    i = va - s["address"]
    assert 0 <= i <= s["size"]-size
    j = s["offset"]+i
    return node[j:j+size]


# Cross-check each .eh_frame_hdr lookup with the actual PC-relative FDE.
hdr = secs[".eh_frame_hdr"]["address"]
assert read(hdr, 4, ".eh_frame_hdr").hex() == "011b033b"
index = region(node, secs[".eh_frame_hdr"])
assert len(index) == 12+8*unpack("<I",index,8)[0]


def frame(va):
    lo, hi = 0, (len(index)-12)//8
    while lo < hi:
        mid = (lo+hi)//2
        if hdr+unpack("<i",index,12+8*mid)[0] < va:
            lo = mid+1
        else:
            hi = mid
    key, off = unpack("<ii",index,12+8*lo)
    f = hdr+off
    size, delta, pc, n = unpack("<IIiI",read(f,16,".eh_frame"))
    assert hdr+key == va == f+8+pc and delta and size >= 12
    return f, read(f,size+4,".eh_frame"), read(va,n)


dyn = {}
for s in (".rela.dyn",".rela.plt"):
    for slot, info, add in struct.iter_unpack("<QQq",region(node, secs[s])):
        assert slot not in dyn
        dyn[slot] = (info,add)
assert dyn[0x64dfd80] == (8,0x2e8a280) and dyn[0x64df4c0] == (8,0x1680cab)
assert dyn[0x64efa28] == (8,0x5cad7b0)
assert dyn[0x64df480] == (8,0x6355830)
plt = read(0x63f0a50,6,".plt")
assert plt[:2] == b"\xff\x25" and 0x63f0a56+unpack("<i",plt,2)[0] == 0x64ee178
for slot, kind, symbol in [(0x64ee178,7,b"_Unwind_Resume"), (0x64df508,6,b"memcpy")]:
    info, add = dyn[slot]
    assert info & 0xffffffff == kind and add == 0
    nameoff, = unpack("<I",region(node,secs[".dynsym"]),24*(info>>32))
    assert region(node,secs[".dynstr"])[nameoff:].split(b"\0",1)[0] == symbol

def shape(rows):
    return [(r["offset"],r["kind"],r["addend"],r.get("width",4)) for r in rows]


# Compare the independently generated field roles with the two earlier
# positive Hyper builds, which retained the middle destructor's hash.
peer = json.loads((P.parent/"RE-002-hyper-dns-caller/records.json").read_bytes())
assert peer["target_sha256"] == SHA
roles = ["drop_slow", "Uri", "Resolve", "Connect", "Uri", "drop_slow", "Uri",
         "panic_in_cleanup", "Uri", "drop_slow", "_Unwind_Resume", "panic_in_cleanup"]
for record in peer["records"][:2]:
    drop = record["vtable"]["drop"]
    assert drop["source_body_sha256"] == digest(body) and drop["frame"]["start"] == CASES[1][0]
    assert shape(refs) == shape(oldrefs) == shape(drop["relocations"])
    for role, r, hyper in zip(roles, refs, drop["relocations"], strict=True):
        hint = {"Resolve":"dns..resolve", "Connect":"ConnectingTcp..connect"}.get(role, role)
        assert role in r["symbol"] and hint in hyper["symbol"]

registry = json.loads(Path("research/byte-windows.json").read_bytes())
assert registry["targets"]["node115"]["sha256"] == SHA
wanted = {a for case in CASES for a in (case[0],*case[4:])} | {0x2e8a280,0x1680cab,0x5cad7b0}
rows = {}
for part in [None,*registry["shards"]]:
    shard = json.loads(Path(part).read_bytes()) if part else registry
    for row in shard["windows"]:
        a = row["start"]
        if any(a < va+257 and row["end"] > va for va,*_ in CASES):
            assert a in {c[0] for c in CASES} and row["end"] == a+257
        if a in wanted:
            assert a not in rows
            rows[a] = row
assert rows.keys() == wanted
def registered(va):
    row = rows[va]
    _, _, target = frame(va)
    assert va+len(target) == row["end"] and digest(target) == row["target_body_sha256"]
    src = row["source"]
    with open(src["path"], "rb") as f:
        f.seek(src["offset"])
        data = f.read(len(target))
    assert digest(data) == src["body_sha256"]
    fields = []
    if spec := row["relocations"]:
        fields = json.loads(Path(spec["path"]).read_bytes())
        for key in spec["pointer"]:
            fields = fields[key]
    return data, fields, compare(data,target,fields)


# Preserve the two original fixed-byte failures after the independent
# connector build replaced the three census rows. Check its object first.
connector = Path("research/work-items/RE-008-node115-hyper-fork-connector-call-drop")
for i, (va, *_) in enumerate(CASES):
    current = rows[va]
    path = current["source"]["path"]
    if path == str(P/"body.bin"):
        current.update(current["prior_candidate"])
    elif path == str(connector/"bodies.bin"):
        assert current["target"] == "node115" and current["dependency"] == "vendored-crates"
        assert current["evidence"] == str(connector/"records.json")
        assert current["relocations"] == dict(path=current["evidence"], pointer=["records", i, "relocations"])
        fresh, fields, current_result = registered(va)
        assert fresh == body and current_result["relocation_qualified"]
        assert [(f["offset"], f["type"], f["width"], f["meaning"]["addend"]) for f in fields] == [
            (r["offset"], r["kind"], 4, r["addend"]) for r in refs]
        prior = current["prior_candidate"]
        for key in ("target", "start", "end", "target_body_sha256"):
            assert prior[key] == current[key]
        rows[va] = prior
        print(hex(va), "connector object and all 12 relocation sites independently reproduced")


helpers = {}
for va in sorted(wanted-{c[0] for c in CASES}):
    src, fields, metrics = registered(va)
    assert metrics["relocation_qualified"]
    helpers[hex(va)] = dict(id=rows[va]["id"], source_sha256=digest(src),
                           target_sha256=rows[va]["target_body_sha256"], bytes=len(src),
                           raw_equal=metrics["raw_equal_bytes"], fixed=metrics["non_relocation_bytes"])
print("registry: three unique full extents; rechecked",len(helpers),"helper/personality windows")


def code(va):
    _, _, data = frame(va)
    ins = list(cs.disasm(data, va))
    assert sum(i.size for i in ins) == len(data)
    return ins


def xrefs(va, parent, vt, poll):
    ins = code(parent)
    direct, = [i for i in ins if i.mnemonic == "call" and i.bytes[0] == 0xe8
               and i.address+i.size+unpack("<i",i.bytes,1)[0] == va]
    lea, = [i for i in ins if i.mnemonic == "lea" and "rip" in i.op_str
            and i.address+i.size+i.disp == vt]
    arg = ins[ins.index(direct)-1]
    assert arg.mnemonic == "lea" and arg.op_str.startswith("rdi, [rsp + ")
    init, = [i for i in ins if i.mnemonic == "mov" and i.disp == arg.disp+0xe98
             and i.op_str.startswith("byte ptr [rsp + ") and i.op_str.endswith(", 0")]
    size, copy = [i for i in ins if i.mnemonic == "mov" and i.op_str in ("edi, 0xea0","edx, 0xea0")]
    assert init.address < size.address < copy.address < lea.address < direct.address
    assert dyn[vt] == (8,va) and dyn[vt+24] == (8,poll)
    assert vt+8 not in dyn and vt+16 not in dyn
    for i, slot in ((ins[ins.index(size)+1],0x64df480),(ins[ins.index(copy)+2],0x64df508)):
        assert i.mnemonic == "call" and i.address+i.size+i.disp == slot
    assert read(vt,32,".data.rel.ro").hex() == meta["vtable"]
    method = code(poll)
    outer = next(i for i in method if i.mnemonic == "movzx" and "[rsi + 0xe98]" in i.op_str)
    inner = next(i for i in method if i.mnemonic == "movzx" and "[rbx + 0x122]" in i.op_str)
    flag = next(i for i in method if i.mnemonic == "cmp" and "[rbx + 0x123], 1" in i.op_str)
    return dict(parent=hex(parent), vtable=hex(vt), poll=hex(poll),
                instructions={hex(i.address): [i.bytes.hex(), i.mnemonic+" "+i.op_str]
                              for i in (init,size,copy,lea,arg,direct,outer,inner,flag)})


def put32(buf, off, value):
    struct.pack_into("<i",buf,off,value)


def unwind(f, raw, va):
    c = f+4-unpack("<I",raw,4)[0]
    ls = f+17+unpack("<i",raw,17)[0]
    cie, fde, lsda = [bytearray.fromhex(meta[k]) for k in ("cie","fde","lsda")]
    put32(cie,19,0x64efa28-(c+19))
    put32(fde,4,f+4-c)
    put32(fde,8,va-(f+8))
    put32(fde,17,ls-(f+17))
    assert len(cie)==32 and cie == read(c,32,".eh_frame")
    assert len(fde)==72 and fde == raw
    assert len(lsda)==60 and lsda == read(ls,60,".gcc_except_table")
    # A corrupted first landing pad or displaced LSDA must fail.
    lsda[7] ^= 1
    assert lsda != read(ls,60,".gcc_except_table")
    assert read(ls,60,".gcc_except_table") != read(ls+1,60,".gcc_except_table")
    return dict(cie=hex(c), fde=hex(f), lsda=hex(ls), placed_fde=raw.hex())


def place(va, dest):
    result = bytearray(body)
    for role, r in zip(roles,refs,strict=True):
        o = r["offset"]
        assert body[o:o+4] == bytes(4) and r["addend"] == -4
        assert r["kind"] == (9 if role in ("drop_slow","panic_in_cleanup") else 4)
        put32(result,o,dest[role]+r["addend"]-(va+o))
    return result


records, candidates = [], []
for va,parent,vt,poll,uri,dns,tcp in CASES:
    f, raw, target = frame(va)
    old, oldfields, before = registered(va)
    assert old == small and shape(oldfields) == shape(refs)
    assert before["raw_equal_bytes"] == 215 and before["non_relocation_difference_offsets"] == [10,11]
    metrics = compare(body,target,refs)
    assert metrics["raw_equal_bytes"] == 217 and metrics["equal_non_relocation_bytes"] == 209
    dest = dict(Uri=uri,Resolve=dns,Connect=tcp,drop_slow=0x64dfd80,
                panic_in_cleanup=0x64df4c0,_Unwind_Resume=0x63f0a50)
    placed = place(va,dest)
    assert placed == target and len(target) == 257
    # A valid but misbound child escapes a mask-only check.
    swapped = place(va,dict(dest,Resolve=tcp,Connect=dns))
    assert compare(body,swapped,refs)["relocation_qualified"] and swapped != target
    assert not compare(body,target,refs[1:])["relocation_qualified"]
    assert not compare(body,read(va+1,257),refs)["relocation_qualified"]
    masked = {j for r in refs for j in range(r["offset"],r["offset"]+4)}
    for i in range(257):
        bad = bytearray(target)
        bad[i] ^= 1
        assert compare(body,bad,refs)["relocation_qualified"] == (i in masked)
        assert bad != placed
    print(hex(va), "prior 215/257 fixed 207/209 delta +10,+11; raw 217/257 fixed 209/209 placed 257/257")
    trace = xrefs(va,parent,vt,poll)
    eh = unwind(f,raw,va)
    print("  parent",hex(parent),"vtable",hex(vt),"poll",hex(poll),"FDE",hex(f),"LSDA",eh["lsda"])
    records.append(dict(start=va,end=va+257,target_hex=target.hex(),target_sha256=digest(target),
                        prior=before, **metrics, placed_equal=257, xrefs=trace, unwind=eh,
                        destinations={k:hex(v) for k,v in dest.items()}))
    row = rows[va].copy()
    row["prior_candidate"] = {k:row[k] for k in ("label","source","source_kind","boundary_basis",
                                                 "evidence","relocations")}
    row.update(label="HttpConnector future drop glue, nested async layout model",
               source_kind="rustc 1.95.0 unlinked Rust object",
               boundary_basis="Full STT_FUNC and FDE, cleanup call and vtable",
               source=dict(path=str(P/"body.bin"),encoding="binary",offset=0,length=257,
                           body_sha256=digest(body)), evidence=str(P/"records.json"),
               relocations=dict(path=str(P/"records.json"),pointer=["relocations"]))
    candidates.append(row)
print("CIE 32, FDE 72 and LSDA 60 bytes agree per placement; shared CIE counted once")
print("rejected 3 shifted LSDA pointers, 3 changed landing pads")
print("rejected 3 shifted starts, 3 missing fields, 3 swapped child pairs and 771 single-bit mutations")
result = dict(target_sha256=SHA, source_sha256=digest((P/"probe.rs").read_bytes()),
              object_sha256=digest(one), control_hex=small.hex(), **meta, relocations=refs,
              roles=roles, helpers=helpers, records=records)
for name, content in [("body.bin",body),("records.json",result),("candidate.json",dict(windows=candidates))]:
    data = content if isinstance(content,bytes) else (json.dumps(content,indent=2, sort_keys=True)+"\n").encode()
    if sys.argv[1:]:
        (P/name).write_bytes(data)
    assert (P/name).read_bytes() == data, name
print("PASS")
