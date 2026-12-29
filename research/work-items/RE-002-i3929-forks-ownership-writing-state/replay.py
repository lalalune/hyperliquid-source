#!/usr/bin/env python3
"""MIT. Static compiler comparisons only; no target/probe execution."""
import copy, elftools, importlib.util, io, json, platform, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
spec=importlib.util.spec_from_file_location("prior",ROOT/"research/work-items/RE-002-i3929-forks-ownership-encoder-kind/replay.py")
prior=importlib.util.module_from_spec(spec);spec.loader.exec_module(prior)
from x86_115 import EvidenceError
base=prior.base
read,sha,require=base.read,base.sha,base.require
TARGETS=[(0x2e70900,0x2e705d0,"vendor"),(0x2e8ccc0,0x2e8c990,"fork")]
# Observed compiler data extents, verified against actual definitions below.
LENS={19:16,46:4,71:9,96:6,141:4,194:1,225:7,257:4,
      264:32,297:7,304:32,368:2,439:48,463:7,500:4,
      507:32,540:7,547:32,622:2,649:2,670:1,691:1,724:2,756:1}
def build(d,cfg=None):
    d.mkdir()
    cmd=["rustc","--edition=2021","--crate-name","writing","-Copt-level=3",
         "-Coverflow-checks=yes","-Clto=thin","-Csave-temps",
         "-Cllvm-args=--inline-threshold=300","-Cllvm-args=--tail-dup-size=0",
         str(P/"model.rs"),"-o",str(d/"probe")]
    if cfg:cmd+=["--cfg",cfg]
    run=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True)
    (d/"compiler.log").write_text(run.stdout+run.stderr, encoding="utf-8")
    require(run.returncode==0,run.stderr)
    objects=[ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(d.glob("*.o"))]
    defs={}
    for e in objects:
        t=e.get_section_by_name(".symtab")
        if not t:continue
        for s in t.iter_symbols():
            if s.name and isinstance(s["st_shndx"],int):
                defs.setdefault(s.name,[]).append((e,t,s))
    def resolve(e,t,s):
        if isinstance(s["st_shndx"],int):return e,t,s
        ds=defs.get(s.name,[])
        require(len(ds)==1,"unique external data definition "+s.name)
        return ds[0]
    def relocs(e,t,idx,st,n):
        out=[]
        for sec in e.iter_sections():
            if sec["sh_type"]!="SHT_RELA" or sec["sh_info"]!=idx:continue
            for r in sec.iter_relocations():
                off=r["r_offset"]-st
                if 0<=off<n:out.append((off,r,t.get_symbol(r["r_info_sym"])))
        return out
    def fn(e,t,s):
        idx,st,n=s["st_shndx"],s["st_value"],s["st_size"]
        return dict(symbol=s.name,body_hex=e.get_section(idx).data()[st:st+n].hex(),
                    relocations=[dict(offset=o,kind=r["r_info_type"],addend=r["r_addend"],symbol=z.name)
                                 for o,r,z in relocs(e,t,idx,st,n)])
    found=[(e,t,s) for vs in defs.values() for e,t,s in vs
           if "writing..Writing" in s.name and s["st_size"]]
    require(len(found)==1,"unique Writing function")
    e,t,s=found[0];out=fn(e,t,s)
    states={}
    for name,ds in defs.items():
        if not name.startswith("STATE_"):continue
        require(len(ds)==1,"one static ABI witness")
        de,dt,sy=ds[0];st=sy["st_value"];n=sy["st_size"]
        states[name]=de.get_section(sy["st_shndx"]).data()[st:st+n].hex()
    require(len(states)==7,"seven static ABI witnesses")
    out["static_states"]=states
    # Negative ABI may have a different extent; retain its honest complete body.
    if len(bytes.fromhex(out["body_hex"]))!=775:return out
    for row,(off,r,z) in zip(out["relocations"],relocs(e,t,s["st_shndx"],s["st_value"],s["st_size"])):
        require(r["r_info_type"] in (2,9) and r["r_addend"]==-4,"code relocation")
        if r["r_info_type"]==9:continue
        de,dt,ds=resolve(e,t,z);idx,v=ds["st_shndx"],ds["st_value"]
        n=LENS[off];data=de.get_section(idx).data()
        require(v+n<=len(data),"data extent")
        row["data_hex"]=data[v:v+n].hex()
        nested=[]
        for o,rr,zs in relocs(de,dt,idx,v,n):
            nr=dict(offset=o,kind=rr["r_info_type"],addend=rr["r_addend"])
            if off==19:
                require(zs["st_shndx"]==s["st_shndx"],"jump-table target function")
                nr["body_offset"]=zs["st_value"]+rr["r_addend"]-o-s["st_value"]
            else:
                funcs=[ss for ss in dt.iter_symbols() if ss["st_shndx"]==zs["st_shndx"]
                       and ss["st_value"]==zs["st_value"]+rr["r_addend"]
                       and ss["st_info"]["type"]=="STT_FUNC" and ss["st_size"]]
                if funcs:nr["function"]=fn(de,dt,funcs[0])
                nr["symbol"]=zs.name or (funcs[0].name if funcs else "")
            nested.append(nr)
        if nested:row["nested"]=nested
    return out

def masked_equal(row,b):
    src=bytes.fromhex(row["body_hex"])
    mask={i for r in row["relocations"] for i in range(r["offset"],r["offset"]+4)}
    return len(src)==len(b) and all(x==y for i,(x,y) in enumerate(zip(src,b)) if i not in mask)

def inspect(im,row,a,kind,override=None):
    b=read(im,a,775) if override is None else override;require(im.exact_fde(a)==(a,a+775),"Writing FDE")
    require(masked_equal(row,b),"Writing complete code")
    instructions=base.insns(b,a);starts={i.address for i in instructions}
    refs=[];bools=[]
    for r in row["relocations"]:
        off=r["offset"];dest=a+off+4+struct.unpack_from("<i",b,off)[0]
        rr=dict(offset=off,destination=hex(dest),source_symbol=r["symbol"])
        if r["kind"]==9:
            target=im.relative()[dest]
            expect=0x167d950 if off in (271,514) else 0x1686bd0
            require(target==expect,"named formatter helper binding")
            st,en=im.exact_fde(target)
            rr.update(helper=hex(target),end=hex(en),sha256=sha(read(im,st,en-st)))
        else:
            data=bytes.fromhex(r["data_hex"]);actual=read(im,dest,len(data))
            nested=r.get("nested",[]);mask={i for n in nested for i in range(n["offset"],n["offset"]+(4 if off==19 else 8))}
            require(all(x==y for i,(x,y) in enumerate(zip(data,actual)) if i not in mask),"literal/vtable header")
            rr.update(data_hex=actual.hex(),nested=[])
            for n in nested:
                no=n["offset"]
                if off==19:
                    target=dest+struct.unpack_from("<i",actual,no)[0]
                    require(target==a+n["body_offset"] and target in starts,"jump table CFG destination")
                    rr["nested"].append(dict(offset=no,body_offset=target-a))
                else:
                    target=im.relative()[dest+no];st,en=im.exact_fde(target)
                    nr=dict(offset=no,target=hex(target),end=hex(en),sha256=sha(read(im,st,en-st)),symbol=n["symbol"])
                    if off in (264,507):require(target==kind,"Kind ownership vtable edge")
                    if off in (304,547):
                        helper=n["function"];hb=read(im,st,en-st)
                        require(masked_equal(helper,hb),"complete bool reference callback")
                        nr["comparison"]=dict(source=helper,target_hex=hb.hex())
                        # Formatter::pad and both complete boolean labels.
                        for hr in helper["relocations"]:
                            ho=hr["offset"];hd=target+ho+4+struct.unpack_from("<i",hb,ho)[0]
                            require(hr["kind"] in (2,9) and hr["addend"]==-4,"boolean emitted relocation")
                            if hr["kind"]==9:require(im.relative()[hd]==0x167fa70,"boolean pad binding")
                            else:require(read(im,hd,4 if ho==14 else 5)==(b"true" if ho==14 else b"false"),"bool label")
                        bools.append((helper,hb,target))
                    rr["nested"].append(nr)
        refs.append(rr)
    branches=[]
    for i in instructions:
        if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
            target=int(i.op_str,16);require(target in starts,"direct CFG boundary")
            branches.append([hex(i.address),hex(target)])
    mask={i for r in row["relocations"] for i in range(r["offset"],r["offset"]+4)}
    return dict(start=hex(a),end=hex(a+775),file_offset=hex(im.offset(a)),body_hex=b.hex(),
                sha256=sha(b),raw_equal=sum(x==y for x,y in zip(bytes.fromhex(row["body_hex"]),b)),
                unmasked=775-len(mask),references=refs,branches=branches,
                disassembly=prior.disasm(b,a)),bools

def main():
    version=subprocess.check_output(["rustc","--version"],text=True).strip()
    require(version=="rustc 1.95.0 (59807616e 2026-04-14)","compiler pin")
    blob=(ROOT/"artifacts/node/115/hl-node").read_bytes();require(sha(blob)==base.SHA,"target digest")
    im=base.Image(blob);require(json.loads((ROOT/"research/catalogue/seed-candidates.json").read_text(encoding="utf-8"))["binary_sha256"]==base.SHA,"seed digest")
    work=ROOT/"work/worker47-writing";work.mkdir(exist_ok=True)
    tmp=Path(tempfile.mkdtemp(prefix="replay-",dir=work))
    pos=build(tmp/"positive");require(pos==build(tmp/"repeat"),"two compiler builds")
    label=build(tmp/"label","negative_label");flag=build(tmp/"flag","negative_flag")
    report=dict(target_sha256=base.SHA,model_sha256=sha((P/"model.rs").read_bytes()),
                rustc=version,capstone=base.capstone_version,pyelftools=elftools.__version__,
                python=platform.python_version(),two_builds_equal=True,
                compiler=pos,negative_label=label,negative_flag=flag,functions=[],consumers=[],controls={})
    report["replay_dependencies"]={str(path.relative_to(ROOT)):sha(path.read_bytes()) for path in [
        prior.PACKET/"replay.py",base.PACKET/"replay.py",ROOT/"tools/x86_115.py",
        ROOT/"tools/elf_index.py",ROOT/"tools/fde_extents.py"]}
    mutations=0;relocation_mutations=0;data_mutations=0;edge_controls=0;unique_helpers={};equivalent_relocations=[]
    def rejects(f):
        try:f()
        except (ValueError,KeyError,EvidenceError,struct.error):return True
        return False
    for a,k,owner in TARGETS:
        row,helpers=inspect(im,pos,a,k);row["owner"]=owner;report["functions"].append(row)
        b=bytes.fromhex(row["body_hex"]);mask={i for r in pos["relocations"] for i in range(r["offset"],r["offset"]+4)}
        for i in range(len(b)):
            if i in mask:continue
            bad=bytearray(b);bad[i]^=1;require(not masked_equal(pos,bad),"code corruption");mutations+=1
        require(not masked_equal(pos,b[:-1]) and not masked_equal(pos,b+b"\0"),"extent controls")
        for i in sorted(mask):
            bad=bytearray(b);bad[i]^=1
            if rejects(lambda:inspect(im,pos,a,k,bad)):
                relocation_mutations+=1
            else:
                changed,_=inspect(im,pos,a,k,bad)
                original_ref,changed_ref=[(x,y) for x,y in zip(row["references"],changed["references"]) if x!=y][0]
                require(original_ref.get("data_hex")==changed_ref.get("data_hex") and
                        not original_ref.get("nested") and "data_hex" in original_ref,
                        "only duplicate literal destinations may survive")
                equivalent_relocations.append(dict(function=hex(a),byte_offset=i,
                    original=original_ref,changed=changed_ref))
        for j,r in enumerate(pos["relocations"]):
            if "data_hex" not in r:continue
            data=bytes.fromhex(r["data_hex"])
            nested_mask={x for n in r.get("nested",[]) for x in range(n["offset"],n["offset"]+(4 if r["offset"]==19 else 8))}
            for i in range(len(data)):
                if i in nested_mask:continue
                candidate=copy.deepcopy(pos);bad=bytearray(data);bad[i]^=1
                candidate["relocations"][j]["data_hex"]=bad.hex()
                require(rejects(lambda:inspect(im,candidate,a,k)),"data corruption")
                data_mutations+=1
        for entry in range(4):
            candidate=copy.deepcopy(pos)
            candidate["relocations"][0]["nested"][entry]["body_offset"]+=1
            require(rejects(lambda:inspect(im,candidate,a,k)),"jump-table boundary corruption")
            edge_controls+=1
        require(rejects(lambda:inspect(im,pos,a,k+1)),"wrong Kind callback")
        edge_controls+=1

        require(masked_equal(label,b),"same-length label control code")
        lr=next(r for r in label["relocations"] if r["offset"]==96)
        require(bytes.fromhex(lr["data_hex"])==b"ShutIt","negative label compiler data")
        require(lr["data_hex"]!=next(r for r in row["references"] if r["offset"]==96)["data_hex"],"label rejected")
        row["negative_flag_parent_matches"]=masked_equal(flag,b)
        # Kind supplies the niche: the parent alone cannot distinguish bool/u8.
        require(masked_equal(flag,b),"u8 parent control remains code-equal")
        require(rejects(lambda:inspect(im,flag,a,k)),"u8 callback rejected")
        row["negative_flag_callback_rejected"]=True
        for h,hb,ha in helpers:unique_helpers[ha]=(h,hb)
    for ha,(h,b) in unique_helpers.items():
        mask={i for r in h["relocations"] for i in range(r["offset"],r["offset"]+4)}
        for i in range(len(b)):
            if i in mask:continue
            bad=bytearray(b);bad[i]^=1;require(not masked_equal(h,bad),"bool code corruption");mutations+=1
        require(not masked_equal(h,b[:-1]) and not masked_equal(h,b+b"\0"),"bool extent controls")
    # Revalidate the prior packet's concrete incoming fork/vendor witnesses.
    for site,owner in prior.SITES.items():
        _,_,_,parent,slot=next(r for r in prior.LEAVES if r[1]==owner)
        st,en=im.fde(site);body=read(im,st,en-st);ds=base.insns(body,st)
        i,=[i for i in ds if i.address==site]
        require(i.mnemonic=="mov" and base.rip(i)==[slot],"consumer load")
        require(im.relative()[slot]==parent,"incoming callback binding")
        ws=prior.witnesses(im,ds);base.check_owner(owner,ws)
        report["consumers"].append(dict(site=hex(site),start=hex(st),end=hex(en),
            sha256=sha(body),callback=hex(parent),owner=owner,witnesses=ws[:2]))
    report["controls"]=dict(unmasked_byte_mutations=mutations,relocation_byte_mutations=relocation_mutations,
                            data_byte_mutations=data_mutations,edge_controls=edge_controls,
                            extent_controls=4+2*len(unique_helpers))
    report["content_equivalent_relocation_mutations"]=equivalent_relocations
    report["valid_state_tags"]=[]
    for name,h in pos["static_states"].items():
        data=bytes.fromhex(h);tag=struct.unpack_from("<Q",data)[0]
        index=1 if tag<3 else tag-3
        require(0<=index<4,"valid jump table index")
        expected={"STATE_INIT":0,"STATE_KEEP":2,"STATE_CLOSED":3}.get(name,1)
        require(index==expected,"compiler static state to target CFG case")
        report["valid_state_tags"].append(dict(symbol=name,tag=tag,jump_table_index=index))
    out=json.dumps(report,sort_keys=True,indent=2)+"\n";(tmp/"observations.json").write_text(out, encoding="utf-8")
    if (P/"observations.json").exists():require(out==(P/"observations.json").read_text(encoding="utf-8"),"recorded replay")
    print(out,end="")
if __name__=="__main__":main()
