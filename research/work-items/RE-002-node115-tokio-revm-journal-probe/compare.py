"""RE-002 #3929. Check the JournalEntry revert method on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
VERSIONS = ("19.0.3","41.0.0","43.0.2")
SOURCE = "a7173f8c9a478df00ebb14df35eea576c100d75cb927d15f2c6c490433e5d769"


def build(root,lib):
    deps = lib.parent
    flags = ["-L",f"dependency={deps}"]
    if deps.parents[1].name=="x86_64-unknown-linux-gnu":
        flags.extend(["-L",f"dependency={deps.parents[2]/'release/deps'}"])
    source = HERE/"probe.rs"
    assert sha256(source.read_bytes()).hexdigest()==SOURCE
    sysroot = subprocess.check_output(["rustc","+1.95.0","--print","sysroot"],text=True).strip()
    path = Path(sysroot)/"lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld"
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        temp = Path(tmp)
        subprocess.run(["rustc","+1.95.0","--edition=2021","--crate-type","staticlib","-Copt-level=3",
                        "-Coverflow-checks=yes","-Clto=thin","-Ccodegen-units=2",*flags,"--extern",
                        f"revm_context_interface={lib}",source,"--out-dir","."],cwd=temp,check=True)
        names = subprocess.check_output(["ar","t","libprobe.a"],text=True,cwd=temp).splitlines()
        selected = [f for f in names if "revm_context_interface-" in f and f.endswith(".o")]
        assert selected and all(Path(f).name==f for f in selected)
        subprocess.run(["ar","x","libprobe.a",*selected],cwd=temp,check=True)
        candidates = []
        for f in selected:
            e = ELFFile(io.BytesIO((temp/f).read_bytes()))
            if any(matches(s) for s in e.get_section_by_name(".symtab").iter_symbols()):
                candidates.append(temp/f)
        obj, = candidates
        (root/"journal.o").write_bytes(obj.read_bytes())
        subprocess.run(["cc",f"-B{path}","-fuse-ld=lld","-pie","-nostartfiles",
                        "-Wl,--emit-relocs,-e,take_journal,--gc-sections","libprobe.a",
                        "-ldl","-lm","-lpthread","-lc","-o",root/"probe"],cwd=temp,check=True)


def matches(s):
    return s["st_info"]["type"]=="STT_FUNC" and "JournalEntryTr$GT$6revert" in s.name and s["st_size"]>0


def inspect(path,version):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    symbols = elf.get_section_by_name(".symtab")
    sym, = [s for s in symbols.iter_symbols()if matches(s)]
    sections = dict(enumerate(elf.iter_sections()))
    sec = sections[sym["st_shndx"]]
    raw = sec.data()
    assert len(raw)==sym["st_size"] and sym["st_value"]==0
    def ref(r):
        s = symbols.get_symbol(r["r_info_sym"])
        return sections.get(s["st_shndx"]),s["st_value"]+r["r_addend"]
    refs = []
    fields = []
    for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
        off,kind,add = r["r_offset"],r["r_info_type"],r["r_addend"]
        assert raw[off:off+4]==bytes(4)
        q,index = ref(r)
        name = symbols.get_symbol(r["r_info_sym"]).name or q.name
        fields.append(dict(offset=off,kind=kind,addend=add,width=4,symbol=name))
        if q is None or kind!=2 or q["sh_size"]!=24 or not q.name.startswith(".data.rel.ro."):
            continue
        meta = elf.get_section_by_name(".rela"+q.name)
        if not meta or meta.num_relocations()!=1:
            continue
        z, = meta.iter_relocations()
        file,k = ref(z)
        n,line,col = struct.unpack("<QII",q.data()[8:])
        if file is None or n>=400:
            continue
        if file.data()[k:k+n].endswith(f"revm-context-interface-{version}/src/journaled_state/entry.rs".encode()):
            assert index==-4 and z["r_info_type"]==1 and z["r_offset"]==0
            refs.append([off,line,col])
    return sym.name,raw,fields,refs


def module(name, path, digest):
    assert sha256(path.read_bytes()).hexdigest() == digest, path
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


vt = module("vtables", ITEMS/"RE-002-node115-tokio-error-vtables/compare.py",
            "ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936")


def field(body, u, p):
    return struct.unpack_from("<i", body, p)[0]+u+p+4


def output(args, files):
    for name, content in files.items():
        if not isinstance(content, bytes):
            content = (json.dumps(content, sort_keys=True, separators=(",", ":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = vt.get(HERE/name, "c79d73e881ca86811aadb44e996dd0abab26361271da06b5072c56d418e3f1a3")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


def locations(e,u,suffix):
    text = e.body(u)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    sites = []
    for op in md.disasm(text,u):
        if op.mnemonic!="lea" or op.operands[1].mem.base!=capstone.x86.X86_REG_RIP:
            continue
        loc = op.address+op.size+op.operands[1].mem.disp
        if loc not in e.rel or not e.dr["sh_addr"]<=loc<=e.dr["sh_addr"]+e.dr["sh_size"]-24:
            continue
        n,line,col = struct.unpack("<QII",e.read(e.dr,loc+8,16))
        src = e.rel[loc]
        if not 0<n<300 or not e.ro["sh_addr"]<=src<=e.ro["sh_addr"]+e.ro["sh_size"]-n:
            continue
        if not e.read(e.ro,src,n).endswith(suffix.encode()):
            continue
        p = op.address-u+3
        assert text[p+4:p+6]==bytes.fromhex("ff15")
        slot = field(text,u,p+6)
        sites.append(dict(offset=p,line=line,column=col,record=loc,call_slot=slot,child=e.rel[slot]))
    assert len(sites)==15 and len({s["call_slot"] for s in sites})==1
    return sites


def coordinates(sites):
    return [[s["offset"],s["line"],s["column"]] for s in sites]


def evaluate(args):
    src = "src/journaled_state/entry.rs"
    controls,meta = {},{}
    for v in VERSIONS:
        root = args.target_dir/v
        lib = getattr(args,"rlib"+v[:2]).resolve()
        if args.build:
            root.mkdir(parents=True)
            build(root,lib)
        sym,code,fields,refs = inspect(root/"journal.o",v)
        elf = vt.Image(root/"probe")
        addr, = [a for a,names in elf.names.items() if sym in names]
        linked = elf.body(addr)
        assert len(code)==len(linked)
        sites = locations(elf,addr,f"revm-context-interface-{v}/"+src)
        assert coordinates(sites)==refs
        print(v,len(linked),"bytes",len(fields),"fields",len(refs),"source locations")
        meta[v] = dict(method=sym,section_start=addr,rlib_name=lib.name,rlib_sha256=vt.digest(lib.read_bytes()),
                       executable_sha256=elf.sha,object_sha256=vt.digest((root/"journal.o").read_bytes()),
                       relocations=fields,locations=sites,linked_sha256=vt.digest(linked),object_code_sha256=vt.digest(code))
        controls[v] = dict(size=len(linked),locations=refs)
        if v=="41.0.0":
            original,body,raw_fields = code,linked,fields
            entry,image = addr,elf

    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    u = 0x5be3400
    dst = target.body(u)
    refs = locations(target,u,"z_vendor/revm-context-interface/"+src)
    assert len(dst)==len(body)==1865
    assert coordinates(refs)==controls["41.0.0"]["locations"]
    assert [controls[v]["size"] for v in VERSIONS]==[4729,1865,1917]
    expected = {tuple(r[1:]) for r in coordinates(refs)}
    for v,count in zip(VERSIONS,(1,15,0)):
        accepted = sorted(expected & {tuple(r[1:]) for r in controls[v]["locations"]})
        print(v,len(accepted),"of 15 source positions agree")
        assert len(accepted)==count
        controls[v]["common_coordinates"] = accepted

    previous = inspect(args.prior.resolve(),"41.0.0")
    before = previous[1]
    assert len(before)==1854
    assert [(r["offset"],r["kind"]) for r in previous[2] if r["kind"]==23]==[(0x418,23),(0x427,23)]
    meta["prior"] = dict(name=args.prior.name,file_sha256=vt.digest(args.prior.read_bytes()),
                         symbol=previous[0],sha256=vt.digest(before),size=len(before))
    print("Previous executable compiler body",len(before),"bytes with TPOFF32 at +0x418 and +0x427")

    by_offset = {r["offset"]:r for r in raw_fields}
    assert len(raw_fields)==len(by_offset)==61
    assert by_offset[0x40c]["kind"]==20 and by_offset[0x411]["symbol"]=="__tls_get_addr"
    assert by_offset[0x411]["kind"]==4
    assert original[0x409:0x415]==bytes.fromhex("488d3d00000000e800000000")
    assert body[0x409:0x415]==bytes.fromhex("66666664488b042500000000")==dst[0x409:0x415]
    assert all(by_offset[p]["kind"]==21 for p in (0x425,0x432))
    seed = by_offset[0x40c]["symbol"]
    assert "foldhash" in seed and "PER_HASHER_NONDETERMINISM" in seed
    assert all(by_offset[p]["symbol"]==seed for p in (0x425,0x432))
    fields = vt.bare([r for r in raw_fields if r["offset"] not in (0x40c,0x411,0x425,0x432)])
    assert len(fields)==57 and {r["kind"] for r in fields}=={2,4,9}
    residual = [0x425,0x426,0x432,0x433]
    pre = vt.compare(original,dst,fields)
    post = vt.compare(body,dst,fields)
    assert not post["raw_equal"] and not post["relocation_qualified"]
    assert post["non_relocation_difference_offsets"]==residual
    print("Compiler",pre["raw_equal_bytes"],"linked",post["raw_equal_bytes"],"of",len(dst))
    print("Residual offsets after 57 ordinary fields",residual)
    tls_checks = []
    for p in (0x425,0x432):
        value, = struct.unpack_from("<i",body,p)
        observed, = struct.unpack_from("<i",dst,p)
        assert value!=observed and observed==-0x578
        print(hex(p),"foldhash DTPOFF32",hex(value),"vs",hex(observed))
        tls_checks.append(dict(offset=p,kind=21,observed=observed))
    ordinary = {q for r in fields for q in range(r["offset"],r["offset"]+4)}
    changed = set(range(0x409,0x415)) | ordinary | set(range(0x425,0x429)) | set(range(0x432,0x436))
    assert all(original[p]==body[p] for p in range(len(body)) if p not in changed)
    common = [f["offset"] for f in fields if body[f["offset"]:f["offset"]+4]==dst[f["offset"]:f["offset"]+4]]
    print("Fully equal ordinary fields",common)
    print(len(fields)-len(common),"differing ordinary fields and two unresolved TLS offsets. No exact credit")
    assert common==[0x60d]
    p = common[0]
    assert body[p-1]==dst[p-1]==0xe8 and by_offset[p]["kind"]==4
    assert "TransientStorage12remove_value" in by_offset[p]["symbol"]
    sibling = field(dst,u,p)
    own = field(body,entry,p)
    assert sibling==u-192 and own==entry-192
    own_linked = image.body(own)
    child = target.body(sibling)
    [(description, own_raw)] = vt.objects([args.target_dir/"41.0.0"/"journal.o"],
        lambda s: "remove_value" if "TransientStorage12remove_value" in s else None)
    assert ".text."+description["symbol"]==by_offset[p]["symbol"]
    assert description["symbol"] in image.names[own]
    assert len(own_linked)==len(own_raw)==len(child)==189
    helper_fields = vt.bare(description["relocations"])
    assert [r["offset"] for r in helper_fields]==[22,48,74,139]
    helper_pre = vt.compare(own_raw,child,helper_fields)
    helper_post = vt.compare(own_linked,child,helper_fields)
    assert all(not c["raw_equal"] and c["relocation_qualified"] for c in (helper_pre,helper_post))
    vt.negative_controls(own_linked,child,helper_fields)
    print("Sibling at",hex(sibling),"compiler",helper_pre["raw_equal_bytes"],"linked",
          helper_post["raw_equal_bytes"],"of",len(child),"with four differing fields")
    helper = dict(start=sibling,end=target.frames[sibling],target_body_sha256=vt.digest(child),
                  compiler=helper_pre,linked=helper_post,fields=helper_fields,
                  linked_sha256=vt.digest(own_linked),compiler_sha256=vt.digest(own_raw))
    meta["41.0.0"]["sibling"] = description
    for i,f in enumerate(fields):
        check = vt.compare(body,dst,fields[:i]+fields[i+1:])
        extra = set(check["non_relocation_difference_offsets"])-set(residual)
        assert bool(extra)==(f["offset"]!=p)
    for i in range(0x409,0x415):
        changed = bytearray(body)
        changed[i] ^= 1
        check = vt.compare(changed,dst,fields)
        assert set(check["non_relocation_difference_offsets"])-set(residual)=={i}
    print("Verified all 57 field omissions and 12 linker relaxation flips")
    print("Verified 173 sibling literal flips and 4 field omissions")
    proof = dict(sibling=helper,target_sha256=target.sha,start=u,end=target.frames[u],target_body_sha256=vt.digest(dst),
                 locations=refs,versions=controls,compiler=pre,linked=post,tls=tls_checks,
                 ordinary_fields=fields,equal_ordinary=common,source_sha256=vt.digest(body),compiler_sha256=vt.digest(original))
    return {"records.json":proof,"local.json":meta,"unlinked.bin":original,"linked.bin":body}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prior",required=True,type=Path)
    parser.add_argument("--target-dir",required=True,type=Path)
    parser.add_argument("--build",action="store_true")
    parser.add_argument("--strict-local",action="store_true")
    parser.add_argument("--output-dir",type=Path)
    for v in VERSIONS:
        parser.add_argument("--rlib"+v[:2],required=True,type=Path)
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    if args.build:
        assert not args.target_dir.exists()
        assert subprocess.check_output(["rustc","+1.95.0","-V"],text=True).strip()=="rustc 1.95.0 (59807616e 2026-04-14)"
    output(args,evaluate(args))


if __name__=="__main__":
    main()
