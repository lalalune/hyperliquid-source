"""Trace the two split callers to complete compiler bodies. Static reads only."""
import hashlib
import json
import re
import subprocess as sp
import tempfile
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_REG_RIP, X86_OP_IMM, X86_OP_MEM

here = Path(__file__).parent
src = Path("src/node115-digest-reference-handoff")
binary = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
run = lambda *args: sp.check_output(args, text=True)
target = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = binary.read_bytes()
assert __debug__ and sha(data) == target
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
files = [here/"Cargo.toml", here/"Cargo.lock", here/"src/main.rs",
         src/"Cargo.toml", src/"lib.rs", src/"timer.rs"]
sources = {str(f): sha(f.read_bytes()) for f in files}
source_id = sha(json.dumps(sources, sort_keys=True).encode())
cmd = ["cargo","build","--release","--offline","--locked","--manifest-path",str(files[0])]


def bounds(path):
    row, = [l.split() for l in run("readelf","-WS",path).splitlines() if " .text " in l]
    start, offset, size = [int(x,16) for x in row[3:6]]
    assert start-offset == 4096
    return {int(a,16):int(b,16) for a,b in re.findall(
        r"pc=(\w+)\.\.(\w+)",run("readelf","-wf",path))
        if start<=int(a,16)<int(b,16)<=start+size}


def body(buf, frames, va):
    return buf[va-4096:frames[va]-4096]


def instructions(raw, va):
    rows = list(md.disasm(raw,va))
    assert sum(i.size for i in rows)==len(raw)
    return rows


native = bounds(binary)
# Whole-function comparisons. A named compiler callee is required even for negatives.
pairs = {
    "partition_point": (0x57f2890, "rust-alloc"),
    "calc_split_length": (0x4ca3b70, "rust-alloc"),
    "LeafOrInternal>>::split_off": (0x4ca4580, "rust-alloc"),
    "A>::dying_next": (0x51e32b0, "rust-alloc"),
    "VoteHistory::split_off": (0x4de55d0, "abci"),
    "VoteHistory::demote": (0x5b8e9b0, "abci"),
}
edges = []
for a, calls in [(0x4de4560, [0x4de45b2,0x4de45d2,0x4de461a,0x4de476a,0x4de487d]),
                 (0x4de55d0, [0x4de5622,0x4de5642,0x4de568a,0x4de57da,0x4de58ed])]:
    ops = {i.address:i for i in instructions(body(data,native,a),a)}
    builder = 0x5b7e150 if a==0x4de4560 else 0x5b8e9b0
    for va,dest in zip(calls,[0x4ca4580,0x4ca3b70,0x57f2890,builder,builder],strict=True):
        i = ops[va]
        assert i.mnemonic=="call" and i.operands[0].imm==dest
        edges.append([hex(va),i.bytes.hex(),hex(dest)])


def build(tmp):
    run(*cmd,"--target-dir",tmp)
    path = Path(tmp)/"release/retention"
    elf, frames = path.read_bytes(), bounds(path)
    symbols = [l.split(maxsplit=3) for l in run("nm","-SC",path).splitlines()]
    reloc = {int(p[0],16):int(p[-1],16) for l in run("readelf","-Wr",path).splitlines()
             if " R_X86_64_RELATIVE " in l for p in [l.split()]}
    info, code = {}, {}
    for name in [*pairs, "timer::history_rank"]:
        sym, = [s for s in symbols if len(s)==4 and s[3].endswith(name) and s[2] in "Tt"]
        va,n = int(sym[0],16),int(sym[1],16)
        assert frames[va]==va+n
        info[name]=(va,sym[3])
        code[name]=body(elf,frames,va)
    links=[]
    for key,expected in [
        ("VoteHistory::split_off",["LeafOrInternal>>::split_off","calc_split_length",
                                  "VoteHistory::demote","timer::history_rank"]),
        ("timer::history_rank",["partition_point"]),("VoteHistory::demote",["A>::dying_next"])]:
        va=info[key][0]
        seen=set()
        for i in instructions(code[key],va):
            if i.mnemonic not in ("call","jmp"):
                continue
            op=i.operands[0]
            slot=None
            if op.type==X86_OP_IMM:
                dest=op.imm
            elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                slot=i.address+i.size+op.mem.disp
                dest=reloc.get(slot)
            else:
                continue
            for label in expected:
                if dest==info[label][0]:
                    links.append(dict(caller=key,offset=i.address-va,va=hex(i.address),
                                      raw=i.bytes.hex(),slot=hex(slot) if slot else None,
                                      callee=label,destination=hex(dest)))
                    seen.add(label)
        assert set(expected)==seen,(key,seen)
    records=[]
    for key,(a,dep) in pairs.items():
        va,label=info[key]
        raw=code[key]
        ref=body(data,native,a)
        diff=[k for k in range(max(len(raw),len(ref))) if raw[k:k+1]!=ref[k:k+1]]
        assert (not diff)==(key in ["partition_point","calc_split_length"])
        if not diff:
            for i in instructions(raw,va):
                assert all(o.type!=X86_OP_MEM or o.mem.base!=X86_REG_RIP for o in i.operands)
                assert i.mnemonic!="call"
                if i.group(cs.CS_GRP_JUMP):
                    assert i.operands[0].type==X86_OP_IMM and va<=i.operands[0].imm<va+len(raw)
            for k in range(len(raw)):
                bad=bytearray(raw)
                bad[k]^=1
                assert bad!=ref
        records.append(dict(label=label,dependency=dep,start=hex(a),end=hex(native[a]),
            size=len(ref),target_body_sha256=sha(ref),compiler_va=hex(va),emitted=len(raw),
            compiler_sha256=sha(raw),source_set_sha256=source_id,raw_equal=raw==ref,
            differing_offsets=diff,compiler_hex=raw.hex(),offset=0,
            rejected=len(raw) if not diff else 0))
    return links,records


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    links,records=build(a)
    assert (links,records)==build(b)
assert bytes.fromhex((here/"partition.hex").read_text()).hex()==records[0]["compiler_hex"]
print(json.dumps(dict(target=target,build=cmd,compiler=run("rustc","-vV"),
                      cargo=run("cargo","-V").strip(),capstone=cs.__version__,
                      sources=sources,native_calls=edges,compiler_calls=links,
                      builds=2,masks=[],records=records),indent=2, sort_keys=True))
