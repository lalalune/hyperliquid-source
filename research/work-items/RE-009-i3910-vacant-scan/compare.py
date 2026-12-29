"""RE-009 #3910. Compare three vacant-entry probes, retaining unequal extents."""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKETS = Path.cwd() / "research/work-items"
spec = importlib.util.spec_from_file_location("scan", PACKETS / "RE-009-i3910-checkpoint-rayon/census.py")
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)
from check import SHA, one, require, sha, word
from visitor import function, read

# Store, store length, call, entry, length, key, length, insert, leaf, object length
CASES = {
    "account": (0x3d49a60,1925,0x3d49c0d,0x3704e80,1543,0x3d48020,347,0x34d3040,408,1558),
    "contract": (0x3d48af0,1916,0x3d48c8e,0x3704880,1523,0x3d47ec0,345,0x34d9510,544,1556),
    "slot": (0x3d49270,2021,0x3d49419,0x3704210,1635,0x3d47d20,411,0x34c7610,808,1672),
}
DB = {
    0x64e61a0: ("rocksdb_readoptions_create",0x5d34c90),
    0x64e5bb8: ("rocksdb_create_iterator",0x5d34520),
    0x64e5bb0: ("rocksdb_iter_seek",0x5d34840),
    0x64e20a8: ("rocksdb_iter_valid",0x5d34810),
    0x64e50e0: ("rocksdb_iter_next",0x5d348e0),
    0x64e20b0: ("rocksdb_iter_key",0x5d34900),
    0x64e50a8: ("rocksdb_iter_destroy",0x5d347e0),
    0x64e5b88: ("rocksdb_readoptions_destroy",0x5d34d20),
}


def decode(body, start):
    ins = list(scan.md.disasm(body,start))
    require(sum(i.size for i in ins)==len(body), "short decode")
    return ins


def calls(ins):
    return {i.address:i.address+5+word(i.bytes,1) for i in ins
            if i.mnemonic=="call" and i.bytes[0]==232}


def features(body, start, leaf, native):
    ins = decode(body,start)
    def at(op, suffix):
        return one(i for i in ins if i.mnemonic==op and i.op_str.endswith(suffix))
    sites = [at("cmp",", 0x1388"), at("mov","eax, 0x1fffe5"),
             at("mov","eax, 0x1fe00000"), at("mov","edi, "+hex(leaf))]
    require(any(i.mnemonic=="cmp" and i.op_str.endswith(", 0x18") for i in ins),"range")
    require(any(i.mnemonic=="cmove" for i in ins),"saturation")
    # A single slot layout would give the wrong pointer for the contract map.
    count = {408:0x196,544:0x21a,808:0x322}[leaf]
    require(any(i.mnemonic=="movzx" and "word ptr [rax + "+hex(count)+"]" in i.op_str
                for i in ins), "node count")
    base = "+ 0x160]" if leaf==544 else "rax + rdx]"
    require(any(i.mnemonic=="mov" and i.op_str.startswith("qword ptr [rax + rdx")
                and base in i.op_str for i in ins),"value array")
    if native:
        sites += [at("mov","ecx, 5"),at("bt","ecx, eax")]
        require(sum(i.mnemonic=="bt" and i.op_str=="eax, ecx" for i in ins)==2,"tag masks")
        require(ins[6].mnemonic=="sub" and ins[7].op_str=="rbp, rdi" and
                ins[8].op_str=="qword ptr [rdi], 0" and ins[9].mnemonic=="je","occupied")
        by_pc = {i.address:i for i in ins}
        def after(i, count=1):
            for _ in range(count):
                i=by_pc[i.address+i.size]
            return i
        def branch(i,op):
            require(i.mnemonic==op,"condition "+op)
            return by_pc[int(i.op_str,16)]
        occupied=branch(ins[9],"je")
        if leaf==544:
            require(occupied.op_str=="rax, qword ptr [rbp + 8]" and
                    after(occupied).op_str=="rcx, qword ptr [rbp + 0x18]","occupied index")
            shift=branch(after(occupied, 2),"jmp")
            require(shift.op_str=="rcx, 4" and after(shift).op_str=="rax, rcx" and after(shift, 2).op_str=="rax, 0x160","stride")
        else:
            require(occupied.op_str=="rcx, qword ptr [rbp + 0x18]" and
                after(occupied).op_str=="rcx, 4" and
                after(occupied, 2).op_str=="rcx, qword ptr [rbp + 8]","stride")
        prefix=at("cmp","rbp, r13")
        done=branch(after(prefix),"ja")
        exact=at("cmp","r13, rbp")
        inc=branch(after(exact),"jne")
        require(inc.mnemonic=="inc" and inc.op_str=="r12" and
                after(inc, 2).op_str=="r12, rax","saturating count")
        require(branch(ins[ins.index(exact)-1],"jne").address==done.address and
                after(done).op_str=="al, bl","prefix stop")
        require(branch(after(sites[-1], 2),"jb").address==inc.address,"early count")
        require(branch(after(sites[0]),"jbe").op_str=="bl, 1","sample cutoff")
        first,second=sites[1:3]
        require(ins[ins.index(first)-1].op_str=="r13d, 2" and
                branch(after(first, 3),"jb").address==after(second, 4).address
                and branch(after(second, 2),"jae").op_str=="r13d, 1"
                and after(second, 3).op_str=="r13d, r13d","tag selection")
    return [(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in [ins[6]]+sites]


def compiled(folder, token):
    name,_ = scan.lookup(folder,token,True)
    raw,fields,fde,lsda = function(folder,name)
    require(len(raw)==word(fde,12),"object width")
    return raw,fields,dict(symbol=name,raw=raw.hex(),source_sha256=sha(raw),
                           fields=fields,fde=fde.hex(),lsda=lsda.hex())


def check(folder, kind, case):
    store,n,pc,start,size,key,kn,insert,leaf,extent = case
    scan.SIZE.update({store:n,start:size,key:kn})
    caller = scan.target(store)[1]
    require(calls(decode(caller,store))[pc]==start,"incoming")
    tf,body = scan.target(start)
    ins = decode(body,start)
    direct = calls(ins)
    require(list(direct.values())==[0x5c842e0,key,0x3d9e820,key,0x36d4280,0x5c842e0,
        0x5c84210,insert,0x36d4280,0x63f0a50,0x3d54580,0x36d4280,0x63f0a50,
        0x46eccb0,0x63f0a50],"outgoing")
    rip,ffi = {},[]
    for i in ins:
        if "rip" not in i.op_str:
            continue
        va = i.address+i.size+word(i.bytes,i.size-4)
        binding = scan.dyn.get(va)
        rip[hex(i.address)] = [hex(va),binding]
        if va in DB:
            name,child = DB[va]
            require(binding==("relative",child),"DB destination")
            ffi.append(name)
    require(scan.dyn[0x64df9f8]==("glob","bcmp") and
            any(v[0]=="0x64df9f8" for v in rip.values()),"prefix")
    raw,fields,obj = compiled(folder,"14or_insert_with17h")
    require(size!=len(raw)==extent,"extent negative")
    require(ffi==[s for _,(s,_,_) in sorted(fields.items()) if s.startswith("rocksdb_")],
            "iterator sites")
    k,kr,keyobj = compiled(folder,"5entry3key17h")
    require(sum(s==keyobj["symbol"] for s,_,_ in fields.values())==2,"two key calls")
    require(len(k)==kn,"key size")
    kb = scan.target(key)[1]
    bindings = {
        "handle_error": (9,0x64df498,("relative",0x141e264)),
        "_rjem_malloc": (9,0x64df480,("relative",0x6355830)),
        "memcpy": (9,0x64df508,("glob","memcpy")),
        "_rjem_sdallocx": (9,0x64df4a0,("relative",0x635de30)),
        "concat": (4,0x3d9e820,None),
        "drop_in_place": (4,0x3d54580,None),
        "_Unwind_Resume": (4,0x63f0a50,None),
    }
    mask = set()
    placed = bytearray(k)
    links = {}
    for off,(s,t,a) in kr.items():
        expected,va,binding = one(v for label,v in bindings.items() if label in s)
        require(t==expected and a==-4 and k[off:off+4]==bytes(4),"key field")
        if binding:
            require(scan.dyn[va]==binding,"key GOT")
        links[off]=hex(va)
        struct.pack_into("<i",placed,off,va-key-off+a)
        mask.update(range(off,off+4))
    require(len(mask)==len(kr)*4 and placed==kb,"key placement")
    native_fde=scan.target(key)[0]
    fde=bytes.fromhex(keyobj["fde"])
    lsda=bytes.fromhex(keyobj["lsda"])
    kt=scan.frames[key]+17+word(native_fde,17)
    require(fde[12:17]==native_fde[12:17] and fde[16]==4 and
            fde[21:]==native_fde[21:]+bytes(4 if kind=="slot" else 0),"key CFI")
    require(len(lsda)==28 and read(kt,28)==lsda,"key LSDA")
    keyobj.update(target=hex(key),target_sha256=sha(kb),destinations=links,
                  target_fde=native_fde.hex(),target_lsda=hex(kt),
                  raw_equal=sum(a==b for a,b in zip(k,kb)))
    if kind=="slot":
        bad,br,alt=compiled(folder.parent/"inline_slot","5entry3key17h")
        bm={k+j for k in br for j in range(4)}
        diff=[i for i in range(kn) if i not in bm and bad[i]!=kb[i]]
        require(len(bad)==411 and len(diff)==82,"inline control")
        keyobj["negative"]=dict(alt,unmasked_diff=diff)
        print("Inline slot key control",len(diff),"unmasked differences")
    pos = scan.frames[start]
    loc = pos+17+word(tf,17)
    # Single-byte ULEBs. Type-table base is LSDA + 3 + 0x59.
    require(tf[16]==4 and read(loc,5).hex()=="ff9b590155","LSDA header")
    length=0x55
    evidence = features(body,start,leaf,True)
    obj["features"] = features(raw,0,leaf,False)
    for site,encoded,*_ in evidence[1:]:
        i = int(site,16)-start+len(bytes.fromhex(encoded))-1
        damaged = bytearray(body)
        damaged[i] ^= 1
        try:
            features(damaged,start,leaf,True)
        except (ValueError,IndexError,KeyError):
            continue
        raise ValueError("undetected site flip")
    print(kind,hex(pc),"->",hex(start),"native",size,"compiled",len(raw),
          "key",hex(key),"raw",keyobj["raw_equal"],"/",kn,"unmasked",kn-len(mask),"/",kn-len(mask),"outside",len(kr),"RELA")
    print("FDE",hex(pos),"LSDA",hex(loc),"stack, threshold, masks, allocation, first exact",evidence)
    return dict(caller=[hex(pc),caller[pc-store:pc-store+5].hex()],start=hex(start),
                end=hex(start+size),target_sha256=sha(body),target_hex=body.hex(),
                fde=hex(pos),fde_hex=tf.hex(),lsda=hex(loc),call_table=read(loc+5,length).hex(),
                calls={hex(a):hex(b) for a,b in direct.items()},rip=rip,features=evidence,
                rocksdb=ffi,source=obj,key=keyobj)


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("build",type=Path)
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    print("RE-009 #3910 Linux x86-64 node #115",SHA)
    records={name:check(args.build/name,name,case) for name,case in CASES.items()}
    text=json.dumps(dict(node_sha256=SHA,records=records),indent=2)+"\n"
    path=HERE/"records.json"
    if args.write:
        path.write_text(text, encoding="utf-8")
    require(path.read_text(encoding="utf-8")==text,"replay")
    print("PASS three extent negatives, 18 instruction flips, no window credit",sha(text.encode()))
