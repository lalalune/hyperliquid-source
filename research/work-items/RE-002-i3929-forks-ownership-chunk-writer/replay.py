#!/usr/bin/env python3
"""MIT; static compiler/FDE/ownership comparison. Executes neither ELF nor probes."""
import hashlib, importlib.util, io, json, re, struct, subprocess, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
spec = importlib.util.spec_from_file_location("previous", P.parent / "RE-002-i3929-forks-ownership-decoded-length/replay.py")
common = importlib.util.module_from_spec(spec); spec.loader.exec_module(common)
Image, read, insns, rip, sha, require = (getattr(common,n) for n in ("Image","read","insns","rip","sha","require"))
LEAVES = {0x2e6dd10: "vendor", 0x2e86a10: "fork"}

def build(directory, negative=False):
    directory.mkdir()
    cmd = ["rustc", "--edition", "2021", "--crate-name", "chunk_model", "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin", "-C", "save-temps", str(P/"model.rs"), "-o", str(directory/"probe")]
    if negative: cmd += ["--cfg", "negative"]
    subprocess.run(cmd, check=True, capture_output=True)
    found=[]
    for path in directory.glob("*.o"):
        elf=ELFFile(io.BytesIO(path.read_bytes())); table=elf.get_section_by_name(".symtab")
        if table is None: continue
        for symbol in table.iter_symbols():
            if "chunk_model..Chunk" not in symbol.name or "write_str" not in symbol.name or not symbol["st_size"]: continue
            idx, start, size = symbol["st_shndx"], symbol["st_value"], symbol["st_size"]
            body=elf.get_section(idx).data()[start:start+size]; rel=[]
            for section in elf.iter_sections():
                if section["sh_type"]!="SHT_RELA" or section["sh_info"]!=idx: continue
                syms=elf.get_section(section["sh_link"])
                for r in section.iter_relocations():
                    offset=r["r_offset"]-start
                    if not 0<=offset<size: continue
                    s=syms.get_symbol(r["r_info_sym"])
                    require(r["r_info_type"] in (2,4,9) and r["r_addend"]==-4, "unexpected relocation")
                    row=dict(offset=offset, kind=r["r_info_type"], symbol=s.name, addend=-4, width=4)
                    if offset==115:
                        row["literal_hex"]=elf.get_section(s["st_shndx"]).data()[s["st_value"]:s["st_value"]+30].hex()
                    rel.append(row)
            found.append((body,sorted(rel,key=lambda r:r["offset"])))
    require(len(found)==1,"unique compiler function")
    return found[0]

def compare(body, rel, target):
    require(len(body)==len(target)==191,"FDE extent")
    mask={i for r in rel for i in range(r["offset"],r["offset"]+4)}
    differences=[i for i,(x,y) in enumerate(zip(body,target)) if x!=y]
    return dict(raw_equal=191-len(differences), raw_differences=differences,
                unmasked_bytes=191-len(mask), unmasked_differences=[i for i in differences if i not in mask])

def locations(im, decoded):
    result=[]
    for i in decoded:
        for dest in rip(i):
            if dest not in im.relative(): continue
            try:
                n,line,col=struct.unpack("<QII", read(im,dest+8,16))
                if not 10<=n<=250: continue
                path=read(im,im.relative()[dest],n).decode()
            except (ValueError, UnicodeDecodeError): continue
            owner=common.owner_from_path(path)
            if owner:
                result.append(dict(site=hex(i.address),location=hex(dest),path=path,line=line,column=col,owner=owner))
    return result

def main():
    version=subprocess.check_output(["rustc","--version"],text=True).strip()
    require(version=="rustc 1.95.0 (59807616e 2026-04-14)","compiler version")
    blob=(ROOT/"artifacts/node/115/hl-node").read_bytes(); require(sha(blob)==common.SHA,"target identity")
    im=Image(blob)
    seeds=json.loads((ROOT/"research/catalogue/seed-candidates.json").read_text(encoding="utf-8")); require(seeds["binary_sha256"]==common.SHA,"seed identity")
    prior=json.loads((P.parent/"RE-002-node115-zforks-thinlto-byte-matches/records.json").read_text(encoding="utf-8"))
    for addr in LEAVES:
        row,=[r for r in prior["records"] if r["start"]==addr]
        require(row["size"]==191 and "ChunkSize" in row["symbol"],"catalogue lead")
    work=ROOT/"work/worker47"; work.mkdir(parents=True,exist_ok=True)
    tmp=Path(tempfile.mkdtemp(prefix="chunk-",dir=work))
    pos,rel=build(tmp/"positive-a"); pos2,rel2=build(tmp/"positive-b"); neg,nrel=build(tmp/"negative",True)
    require((pos,rel)==(pos2,rel2),"two-build reproducibility")
    require([r["offset"] for r in rel]==[46,80,96,103,115,122,129,145,154,160,173,181,187],"relocation frontier")
    report=dict(target_sha256=common.SHA, rustc=version, capstone=common.capstone_version,
        model_sha256=sha((P/"model.rs").read_bytes()), compiler_body_hex=pos.hex(),
        compiler_body_sha256=sha(pos), negative_body_hex=neg.hex(), relocations=rel,
        negative_relocations=nrel, seed_items=len(seeds["items"]), two_builds_equal=True, leaves=[], callers=[])
    for addr,owner in LEAVES.items():
        start,end=im.exact_fde(addr); require(end-start==191,"whole target FDE")
        body=read(im,addr,191); decoded=insns(body,addr); witnesses=locations(im,decoded)
        require(len(witnesses)==3 and all(w["owner"]==owner for w in witnesses),"owner witnesses")
        positive=compare(pos,rel,body); negative=compare(neg,nrel,body)
        require(not positive["unmasked_differences"] and negative["unmasked_differences"],"compiler discrimination")
        destinations=[]
        for r in rel:
            off=r["offset"]; dest=addr+off+4+struct.unpack_from("<i",body,off)[0]
            item=dict(offset=off,destination=hex(dest),symbol=r["symbol"])
            if r["kind"]==9:
                if dest in im.relative(): item["resolved"]=hex(im.relative()[dest])
                else:
                    elf=ELFFile(io.BytesIO(blob)); symbols=elf.get_section_by_name(".dynsym")
                    rows=[(kind,symbols.get_symbol(sym).name) for slot,kind,addend,sym in im.relocations() if slot==dest]
                    require(rows==[(6,"memcpy")],"unexpected external GOT")
                    item["external_symbol"]="memcpy"

            if "literal_hex" in r:
                require(read(im,dest,30).hex()==r["literal_hex"],"expect message")
                item["literal_hex"]=r["literal_hex"]
            destinations.append(item)
        report["leaves"].append(dict(start=hex(addr),end=hex(end),file_offset=hex(im.offset(addr)),
            target_body_sha256=sha(body),owner=owner,locations=witnesses,positive=positive,negative=negative,
            destinations=destinations,disassembly=[f"{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}" for i in decoded]))
    # Focused direct call/jump xrefs. Byte prefilter candidates require full FDE instruction-boundary confirmation.
    base,text=im.text_bytes()
    for m in re.finditer(rb"[\xe8\xe9]",text):
        at=m.start()
        if at+5>len(text): continue
        dest=base+at+5+struct.unpack_from("<i",text,at+1)[0]
        if dest not in LEAVES: continue
        site=base+at
        try: start,end=im.fde(site)
        except Exception: continue
        decoded=insns(read(im,start,end-start),start)
        matches=[i for i in decoded if i.address==site and i.mnemonic in ("call","jmp")]
        if not matches: continue
        report["callers"].append(dict(site=hex(site),callee=hex(dest),start=hex(start),end=hex(end),
            body_sha256=sha(read(im,start,end-start)), locations=locations(im,decoded),
            instruction=f"{matches[0].bytes.hex()} {matches[0].mnemonic} {matches[0].op_str}"))
    # Address-taken callbacks: real dynamic relocations and bounded RIP references.
    incoming={slot:addr for slot,addr in im.relative().items() if addr in LEAVES}
    require(incoming=={0x6457038:0x2e6dd10,0x645b7e0:0x2e86a10,0x64e89f0:0x2e6dd10,0x64e8a30:0x2e86a10},"incoming relocations")
    report["incoming_relocations"]=[dict(slot=hex(slot),callback=hex(addr)) for slot,addr in sorted(incoming.items())]
    report["vtables"]=[]
    for slot in (0x6457038,0x645b7e0):
        raw=read(im,slot-24,24)
        require(struct.unpack("<QQQ",raw)==(0,20,1),"vtable header layout")
        report["vtables"].append(dict(start=hex(slot-24),header_hex=raw.hex(),size=20,alignment=1,
            methods=[dict(slot=hex(a),target=hex(im.relative()[a])) for a in (slot,slot+8,slot+16)]))
    lookup=dict(incoming)
    lookup.update({0x6457020:0x2e6dd10,0x645b7c8:0x2e86a10})
    report["indirect_references"]=[]
    pattern=rb"[\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\xff[\x15\x25]"
    for match in re.finditer(pattern,text):
        at=match.start(); n=len(match[0])
        if at+n+4>len(text): continue
        dest=base+at+n+4+struct.unpack_from("<i",text,at+n)[0]
        if dest not in lookup: continue
        site=base+at
        start,end=im.fde(site); decoded=insns(read(im,start,end-start),start)
        hits=[i for i in decoded if i.address==site and dest in rip(i)]
        if not hits: continue
        report["indirect_references"].append(dict(site=hex(site),destination=hex(dest),callback=hex(lookup[dest]),
            start=hex(start),end=hex(end),body_sha256=sha(read(im,start,end-start)),locations=locations(im,decoded),
            excerpt=[f"{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}" for i in decoded if site-8<=i.address<=site+8]))
    require(len(report["indirect_references"])==15,"reference frontier")
    witness_refs=[r for r in report["indirect_references"] if r["locations"]]
    require(len(witness_refs)==11,"witnessed reference frontier")
    for r in witness_refs:
        require(all(w["owner"]==LEAVES[int(r["callback"],16)] for w in r["locations"]),"vtable consumer ownership")
        require(not all(w["owner"]!=LEAVES[int(r["callback"],16)] for w in r["locations"]),"swapped vtable accepted")
    controls=0
    target=read(im,0x2e86a10,191)
    for i in range(191):
        if any(r["offset"]<=i<r["offset"]+4 for r in rel): continue
        mutated=bytearray(pos); mutated[i]^=1
        require(compare(mutated,rel,target)["unmasked_differences"],"unmasked corruption")
        controls+=1
    for bad in (target[:-1],target+b"\0"):
        try: compare(pos,rel,bad)
        except ValueError: pass
        else: raise ValueError("extent corruption accepted")
    for leaf in report["leaves"]:
        require(all(w["owner"]!= ("vendor" if leaf["owner"]=="fork" else "fork") for w in leaf["locations"]),"swapped owner")
    # Static branch calculations, not target/probe execution.
    report["boundaries"]=[dict(used=u,input_length=n,capacity=18,branch="slice panic" if u>18 else "short-write panic" if n>18-u else "success",copied=None if u>18 else min(n,18-u)) for u,n in [(0,0),(0,18),(0,19),(17,1),(17,2),(18,0),(18,1),(19,0),(255,0)]]
    report["controls"]=dict(unmasked_mutations=controls,extent_mutations=2,swapped_owners=2,compiled_capacity_rejections=2,swapped_vtable_rejections=11)
    encoded=json.dumps(report,indent=2)+"\n"
    if "--record" in sys.argv: (P/"observations.json").write_text(encoded, encoding="utf-8")
    else: require(json.loads((P/"observations.json").read_text(encoding="utf-8"))==report,"replay drift")
    print("target",common.SHA)
    print("two fresh positive builds equal",sha(pos))
    print("complete FDEs: 2; each 191 bytes, 139 non-relocation bytes equal")
    print("ownership: vendor 0x2e6dd10, fork 0x2e86a10; three Locations each")
    print("confirmed direct callers",len(report["callers"]),"indirect references",len(report["indirect_references"]))
    print("controls",json.dumps(report["controls"],sort_keys=True))
    print("PASS; static only; no target/probe execution")
if __name__=="__main__": main()
