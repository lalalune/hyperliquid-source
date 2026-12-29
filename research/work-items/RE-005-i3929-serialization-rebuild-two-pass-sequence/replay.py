#!/usr/bin/env python3
"""MIT. Static ELF checks and host Rust tests; never execute the captured node."""
import argparse, bisect, hashlib, io, json, os, re, resource, subprocess
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
W=ROOT/"work/serialization-next/replay"
TARGET=ROOT/"artifacts/node/115/hl-node"
SHA="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START,END=0x5823210,0x582347d
def sha(b): return hashlib.sha256(b).hexdigest()
def run(cmd,**kwargs):
    r=subprocess.run(list(map(str,cmd)),cwd=ROOT,text=True,capture_output=True,**kwargs)
    if r.returncode: raise RuntimeError(f"{cmd}: {r.returncode}\n{r.stdout}\n{r.stderr}")
    return r.stdout
def span(elf,va,n):
    for s in elf.iter_sections():
        if s["sh_type"]!="SHT_NOBITS" and s["sh_addr"]<=va and va+n<=s["sh_addr"]+s["sh_size"]:
            return s.data()[va-s["sh_addr"]:va-s["sh_addr"]+n]
    raise AssertionError(hex(va))
ANCHORS={
    0x5823241:"4c8b6e08", 0x5823245:"488b5e10",
    0x5823254:"e837f9ffff", 0x5823277:"4c69fb78010000",
    0x58232a9:"e882a9ffff", 0x58232b9:"4981c678010000",
    0x58232ce:"4885ed", 0x58232d1:"0f8877010000",
    0x5823396:"e875f5ffff", 0x58233c9:"e8929fffff",
    0x58233d9:"4981c578010000", 0x58233fa:"49c70608000000",
}
def anchors(body):
    for va,h in ANCHORS.items():
        b=bytes.fromhex(h)
        assert body[va-START:va-START+len(b)]==b,hex(va)
def static():
    data=TARGET.read_bytes(); assert sha(data)==SHA
    elf=ELFFile(io.BytesIO(data)); body=span(elf,START,END-START); anchors(body)
    frames=run(["readelf","-W","--debug-dump=frames-interp",TARGET])
    fdes={int(a,16):(int(b,16),line) for line in frames.splitlines()
          if (m:=re.search(r"FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)",line))
          for a,b in [m.groups()]}
    assert fdes[START][0]==END
    md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    ins=list(md.disasm(body,START)); assert sum(i.size for i in ins)==len(body)
    boundaries={i.address for i in ins}; edges=[]; calls=[]
    for i in ins:
        if i.mnemonic.startswith("j") and i.operands[0].type==2:
            assert i.operands[0].imm in boundaries
            edges.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
        if i.mnemonic=="call": calls.append([hex(i.address),i.op_str])
    helpers={}
    for va in [0x5822b90,0x581dc30,0x5822910,0x581d360]:
        end=fdes[va][0]
        helpers[hex(va)]={"end":hex(end),"sha256":sha(span(elf,va,end-va)),"fde":fdes[va][1]}
    # Candidate E8 scan is admitted only after complete owning-FDE disassembly.
    text=elf.get_section_by_name(".text"); tb=text.data(); base=text["sh_addr"]
    starts=sorted(fdes); callers=[]
    for m in re.finditer(b"\xe8",tb):
        off=m.start()
        if off+5>len(tb) or base+off+5+int.from_bytes(tb[off+1:off+5],"little",signed=True)!=START: continue
        addr=base+off; owner=starts[bisect.bisect_right(starts,addr)-1]; end=fdes[owner][0]
        if addr>=end: continue
        decoded=list(md.disasm(span(elf,owner,end-owner),owner))
        assert sum(i.size for i in decoded)==end-owner
        matches=[i for i in decoded if i.address==addr and i.mnemonic=="call" and i.operands[0].type==2 and i.operands[0].imm==START]
        if matches: callers.append({"site":hex(addr),"owner":hex(owner),"end":hex(end),"fde":fdes[owner][1]})
    assert callers
    slots={0x64df480:0x6355830,0x64df498:0x141e264,0x64df4a0:0x635de30}
    actual={r["r_offset"]:r["r_addend"] for s in elf.iter_sections() if isinstance(s,RelocationSection)
            for r in s.iter_relocations() if r["r_offset"] in slots}
    assert actual==slots
    rejected=0
    for va in ANCHORS:
        b=bytearray(body);b[va-START]^=1
        try: anchors(b)
        except AssertionError: rejected+=1
    assert rejected==len(ANCHORS)
    obs={"target_sha256":SHA,"start":hex(START),"end":hex(END),"length":len(body),"sha256":sha(body),
         "fde":fdes[START][1],"branches":edges,"calls":calls,"helpers":helpers,"callers":callers,
         "relative_slots":{hex(a):hex(b) for a,b in actual.items()},"byte_corruptions_rejected":rejected}
    asm="\n".join(f"{i.address:x}: {i.bytes.hex():22s} {i.mnemonic} {i.op_str}".rstrip() for i in ins)+"\n"
    return obs,asm
def behavior():
    env=os.environ.copy();env["CARGO_BUILD_JOBS"]="2";env["CARGO_TARGET_DIR"]=str(W/"cargo")
    for release in [False,True]:
        cmd=["cargo","+1.95.0","build","--offline","--locked","--manifest-path","src/bincode-fork/Cargo.toml"]
        if release: cmd+=["--release"]
        run(cmd,env=env)
        folder=W/"cargo"/("release" if release else "debug")
        base=["rustc","+1.95.0","--edition=2021","--extern",f"bincode_fork={folder}/libbincode_fork.rlib","-L",f"dependency={folder}/deps"]
        if release: base+=["-Cpanic=abort"]
        run(base+[P/"checks.rs","-o",W/"checks"])
        print(("release" if release else "debug")+": "+run([W/"checks"]).strip(),flush=True)
    src=(ROOT/"src/bincode-fork/src/lib.rs").read_text(encoding="utf-8")
    start=src.index("pub fn encode_to_vec<")
    function=src[start:src.index("\n}\n",start)+3]
    mutants={
        "baseline-single-pass": """pub fn encode_to_vec<E: Encode>(val: E, config: Configuration) -> Result<Vec<u8>, EncodeError> {
    let mut encoder = EncoderImpl::new(VecWriter::new(), config);
    val.encode(&mut encoder)?;
    Ok(encoder.into_writer().into_inner())
}""",
        "wrong-capacity":function.replace("with_capacity(size)","with_capacity(size + 1)"),
        "ignore-size-error":function.replace("val.encode(&mut encoder)?;","let _ = val.encode(&mut encoder);",1),
        "omit-write-pass":function.replace("    val.encode(&mut encoder)?;\n    Ok","    Ok"),
    }
    # Change only the last encode call to discard its error.
    pos=function.rindex("val.encode(&mut encoder)?;")
    mutants["ignore-write-error"]=function[:pos]+function[pos:].replace("val.encode(&mut encoder)?;","let _ = val.encode(&mut encoder);",1)
    for name,mutant in mutants.items():
        assert mutant!=function
        (W/"mutant.rs").write_text((P/"checks.rs").read_text(encoding="utf-8")+"\n"+mutant, encoding="utf-8")
        run(base+[W/"mutant.rs","-o",W/"mutant"])
        r=subprocess.run([W/"mutant"],capture_output=True,text=True)
        assert r.returncode and "assertion" in r.stderr,name
    print("PASS baseline regression and 4 compiled wrapper mutants rejected",flush=True)
if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));W.mkdir(parents=True,exist_ok=True)
    if (P/"validation.json").exists():
        for path,digest in json.loads((P/"validation.json").read_text(encoding="utf-8"))["input_hashes"].items():
            assert sha((ROOT/path).read_bytes())==digest,path
    obs,asm=static()
    for name,content in {"observations.json":json.dumps(obs,indent=2)+"\n","target.asm":asm}.items():
        if a.write:(P/name).write_text(content, encoding="utf-8")
        else:assert (P/name).read_text(encoding="utf-8")==content,name
    print("PASS complete FDE/CFG, 4 helper FDEs, incoming calls, allocator RELA, 12 byte corruptions",flush=True)
    behavior()
