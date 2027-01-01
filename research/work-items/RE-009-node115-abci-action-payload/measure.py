"""#115 payload choice inside the envelope requested by the ABCI observer."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PREV = ROOT/"research/work-items/RE-005-node115-action-serialize-dispatch"
HARNESS = PREV.parent/"RE-005-node115-wave20-rmp-serde-a-census/harness"
OUT = ROOT/"work/action31dep"
sys.path.insert(0,str(PREV))
import verify as arms
from verify import require, sha

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, TABLE = 0x36c5720, 0x79b570
SER, JOIN, DROP = 0x36b1600, 0x3d9e820, 0x36cf290
DECODER = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)


def asm(code,pc=0):
    ops = list(DECODER.disasm(code,pc))
    require(ops[-1].address+ops[-1].size==pc+len(code),"incomplete decode")
    return {i.address:i.mnemonic+" "+i.op_str for i in ops}


def body(node,va):
    return node.read(va,node.frames[va]["end"]-va)


def native(node):
    data = body(node,VA)
    require(len(data)==851 and sha(node.data)==SHA,"target")
    ops = asm(data, VA)
    guards = {
        0x36c5736:"mov rax, qword ptr [rsi]", 0x36c5739:"sub rax, 0x86",
        0x36c573f:"mov ecx, 0x14", 0x36c5744:"cmovae rcx, rax",
        0x36c5748:"movabs r12, 0x8000000000000000", 0x36c5752:"lea rax, [rip - 0x2f2a1e9]",
        0x36c5759:"movsxd rcx, dword ptr [rax + rcx*4]", 0x36c575d:"add rcx, rax",
        0x36c5760:"jmp rcx", 0x36c5762:"mov qword ptr [rsp + 8], r12",
        0x36c5767:"mov word ptr [rsp], 0x1a2", 0x36c576d:"mov edi, 1",
        0x36c5784:"mov byte ptr [rax], 0", 0x36c57b8:"mov dword ptr [rsp + 0x78], 0x400",
        0x36c57c0:"mov byte ptr [rsp + 0x7c], 0", 0x36c57d5:"call 0x36b1600",
        0x36c57e2:"add r12, 4", 0x36c57e6:"cmp r13, r12", 0x36c57e9:"jne 0x36c587f",
        0x36c5807:"mov qword ptr [rsp + 0x18], r14",0x36c5811:"mov qword ptr [rsp], 1",
        0x36c5819:"mov qword ptr [rsp + 8], r15", 0x36c581e:"mov qword ptr [rsp + 0x10], 1",
        0x36c5832:"mov edx, 2", 0x36c5837:"call 0x3d9e820", 0x36c5879:"mov ax, 0x1a2",
        0x36c58c6:"mov ax, 0xc1", 0x36c58ca:"mov word ptr [rbx], ax",
        0x36c593d:"lea rsi, [r14 + 8]", 0x36c594a:"jmp 0x36c5959",
        0x36c594c:"lea rsi, [r14 + 8]", 0x36c595d:"cmp eax, 0x1a2",
        0x36c5962:"jne 0x36c5994", 0x36c5964:"mov r13, qword ptr [rsp + 8]",
        0x36c5976:"cmp r13, r12",0x36c5979:"je 0x36c576d", 0x36c598f:"jmp 0x36c5869",
        0x36c5a09:"jmp 0x36c58ca", 0x36c5a0e:"mov qword ptr [rsp + 8], r12",
        0x36c5a13:"jmp 0x36c576d", 0x36c5a2e:"call 0x36cf290",
    }
    for pc,s in guards.items():
        require(ops[pc]==s,(hex(pc),ops[pc],s))
    for pc,dst in [(0x36c5944,0x3d37e80),(0x36c5953,0x37b97a0),(0x22ecfcd,0x38d91b0)]:
        require(node.read(pc,2)==bytes.fromhex("ff15") and
                node.got[pc+6+node.i32(pc+2)]==dst and dst in node.frames,"slot")
    require(node.read(0x38d9215,1)==b"\xe8" and 0x38d921a+node.i32(0x38d9216)==VA,"parent")
    entries = [TABLE+node.i32(TABLE+4*i) for i in range(92)]
    roles = {0x36c593d:"multi",0x36c594c:"order",0x36c5762:"generic",
             0x36c576d:"generic",0x36c5a0e:"generic"}
    return dict(target=hex(VA),size=len(data),sha256=sha(data),fde=node.frames[VA]["fde"],
                sites={hex(k):s for k,s in guards.items()},table=hex(TABLE),
                table_sha256=sha(node.read(TABLE,368)),entries=list(map(hex,entries))), [roles[k] for k in entries]


def classify(fn):
    r, = [r for r in fn["relocs"] if r["kind"]==2]
    sym = r["sym"]
    table = sorted(sym["relas"][sym["shndx"]],key=lambda x:x["offset"])
    require(len(table)==92 and r["addend"]==-4,"selector table")
    offsets=[]
    for i,item in enumerate(table):
        require(item["kind"]==2 and item["sym"]["shndx"]==fn["shndx"]
                and item["offset"]==4*i,"selector relocation")
        offsets.append(item["sym"]["value"]+item["addend"]-4*i-fn["value"])
    calls={r["offset"]-2:r["sym"]["name"] for r in fn["relocs"] if r["kind"]==9}
    instructions = list(DECODER.disasm(fn["body"],0))
    ops = asm(fn["body"])
    require(all(x in ops.values() for x in ["sub rax, 0x86","mov ecx, 0x14","cmovae rcx, rax",
                                            "movsxd rcx, dword ptr [rax + rcx*4]","jmp rcx"]),"selector")
    sizes = {i.address:i.size for i in instructions}
    def role(pc):
        for _ in range(6):
            if pc in calls:
                return {"_rjem_malloc":"generic","order":"order","multi":"multi"}[calls[pc]]
            op = ops[pc]
            require(op.startswith(("mov ","lea ","jmp 0x")),"unexpected arm")
            pc = int(op.split()[1],16) if op.startswith("jmp ") else pc+sizes[pc]
        raise ValueError("no first call")
    routes = [role(pc) for pc in offsets]
    # Change one destination at a time, preserving instruction boundaries.
    for i,route in enumerate(routes):
        bad = offsets.copy()
        bad[i] = offsets[14 if route != "order" else 52]
        require([role(pc) for pc in bad] != routes, "accepted changed arm")
    return offsets,routes


def compile_one(node,source,named=False):
    deps=OUT/"release/deps"
    cmd=["rustc","+1.95.0","--edition=2021","-O","-Coverflow-checks=yes","-Clto=thin",
         "-Cllvm-args=-threads=2","--emit=obj","--crate-name","probe","-Ccodegen-units=16",
         "-L",f"dependency={deps}"]
    for lib in ("serde","rmp_serde","tikv_jemallocator"):
        path,=deps.glob(f"lib{lib}-*.rlib")
        cmd+=["--extern",f"{lib}={path}"]
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        (Path(tmp)/"main.rs").write_text(source)
        subprocess.run(cmd+["main.rs"],cwd=tmp,check=True)
        funcs=arms.build_functions(Path(tmp))
        fn=arms.pick(funcs,["7payload17h"])
        code=fn["body"]
        offsets,roles=classify(fn)
        config=0x1000400 if named else 0x400
        stores=[s for s in asm(code).values() if s.startswith("mov dword ptr [rsp") and s.endswith(f", {config:#x}")]
        require(len(stores)==1,"configuration")
        raw=bytearray(code)
        info=dict(code_sha256=sha(code),length=len(code),source_sha256=sha(source.encode()),
                  fields=arms.plain(fn["relocs"]),table_offsets=list(map(hex,offsets)),config=stores[0])
        if named:
            return bytes(raw),info,roles
        require(len(code)==814,"revisit mismatch")
        require("mov byte ptr [rax], 0" in asm(code).values() and
                "mov word ptr [rbx], 0xc1" in asm(code).values(), "fallback prefix and error")
        children=[]
        for va,part in [(SER,"..action..Action$GT$9serialize17h"),(JOIN,"6concat17h"),(DROP,"drop_in_place")]:
            target=body(node,va)
            child=arms.pick(funcs,[part],len(target))
            pos,=[r["offset"] for r in fn["relocs"] if r["kind"]==4 and (r["sym"]["name"] or r["sym"]["section"].removeprefix(".text."))==child["symbol"]]
            fields=arms.plain(child["relocs"])
            cmp=arms.byte_progress.compare(child["body"],target,fields)
            require(cmp["relocation_qualified"],part)
            if va==SER:
                require(child["body"]==(PREV/"rebuilt.bin").read_bytes()[:10621],"dispatcher body")
                bindings,jump=arms.resolve(node,child,SER,target)
                require(len(bindings)==462 and jump["entries"]==92 and
                        jump["arm_offsets"]==[0x799f5c+node.i32(0x799f5c+i*4)-SER for i in range(92)],"dispatch bindings")
            children.append(dict(start=hex(va),field=pos,length=len(target),raw=cmp["raw_equal_bytes"],
                                 qualified=cmp["non_relocation_bytes"],target_sha256=sha(target),
                                 source_sha256=sha(child["body"]),offset=len(raw),fields=len(fields),
                                 relocation_sha256=sha(json.dumps(fields,sort_keys=True).encode()),
                                 relocations=fields if va!=SER else None))
            raw.extend(child["body"])
        info["children"]=children
        return bytes(raw),info,roles


def run(write):
    node=arms.Node()
    result,expected=native(node)
    result["node115"]=SHA
    print(SHA)
    variants=[r["variant_ident"] for r in arms.check_tables(node)["rows"]]
    require([(i,variants[i],k) for i,k in enumerate(expected) if k!="generic"]==
            [(14,"Order","order"),(52,"MultiSig","multi")],"special cases")
    subprocess.run(["cargo","+1.95.0","build","--manifest-path",HARNESS/"Cargo.toml",
                    "--release","--offline","--locked","--target-dir",OUT,"-j3"],check=True)
    base=(PREV/"action_serialize.rs").read_text().split("/// Named MessagePack")[0]
    source=base.replace("#![forbid(unsafe_code)]","")+"""
pub fn encode_compact(action: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(action)
}
"""+(HERE/"payload.rs").read_text()
    raw,compact,roles=compile_one(node,source)
    require((raw,compact,roles)==compile_one(node,source),"object builds")
    require(roles==expected,"route mismatch")
    other,control,negative=compile_one(node,source.replace("rmp_serde::to_vec(","rmp_serde::to_vec_named("),True)
    require(control["config"]!=compact["config"] and negative==expected,"named control")
    print("92 routes checked, 90 generic, index 14 Order, index 52 MultiSig")
    print("unmatched parent",compact["length"],"vs",result["size"])
    print("compact",compact["config"],"named control",control["config"])
    for c in compact["children"]:
        print(c["start"],c["length"],"raw",c["raw"],"qualified",c["qualified"],"fields",c["fields"])
    control["offset"]=len(raw)
    result.update(routes=roles,compact=compact,named=control,
                  inputs={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in
                          [PREV/"action_serialize.rs",PREV/"arms.tsv",PREV/"verify.py",
                           HARNESS/"Cargo.lock",HARNESS/"Cargo.toml"]})
    for name,data in [("compiled.bin",raw+other),("comparison.json",(json.dumps(result,indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)
        print(name,sha(data))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--write",action="store_true")
    run(parser.parse_args().write)
