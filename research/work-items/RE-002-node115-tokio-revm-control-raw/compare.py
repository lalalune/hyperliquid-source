"""RE-002 #3929. Check REVM control handlers and instruction table provenance on Linux x86-64 node #115."""
import argparse
import io
import re
from elftools.elf.elffile import ELFFile
import capstone
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")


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
            original = vt.get(HERE/name, "6cfa333e5456d43532e0f20ec96852a9b51791e05e6767e756a54a196836fc21")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


VARIANTS = ("owned", "borrowed", "boxed")
VERSIONS = ("37.0.3", "41.0.0", "43.0.2")
PROBES = [(v,"owned") for v in VERSIONS] + [("41.0.0",h) for h in VARIANTS[1:]]
TABLES = (0x6441210,0x6441f00,0x6485ef8,0x6486c60,0x649eea0)
ROLES = {0:"stop",0xfe:"invalid",0x0c:"unknown",0x5b:"jumpdest"}
MARKERS = {
    0x3b:("instructions/host.rs","extcodesize"),
    0x3c:("instructions/host.rs","extcodecopy"),
    0x20:("interpreter_types.rs","keccak256"),
    0x51:("interpreter_types.rs","mload"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--strict-local", action="store_true")
    for v in VERSIONS:
        parser.add_argument("--rlib"+v[:2],required=True,type=Path)
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    if args.build:
        assert not args.target_dir.exists()
        version = subprocess.check_output(["rustc","+1.95.0","-V"],text=True).strip()
        assert version=="rustc 1.95.0 (59807616e 2026-04-14)"
        args.target_dir.mkdir(parents=True)
    output(args,collect(args))


def build(args,version,host):
    lib = getattr(args,"rlib"+version[:2]).resolve()
    assert re.fullmatch(r"librevm_interpreter-[0-9a-f]{16}\.rlib",lib.name)
    deps = lib.parent
    p = args.target_dir/f"table-{version}-{host}.o"
    source = HERE/"table.rs"
    vt.get(source,"d4c6aafca6f72ad9bb228646847f11cb86040c2e95a6543ab0811be17dcd5c4c")
    if args.build:
        flags = ["-L",f"dependency={deps}"]
        if deps.parents[1].name=="x86_64-unknown-linux-gnu":
            flags.extend(["-L",f"dependency={deps.parents[2]/'release/deps'}"])
        subprocess.run(["rustc","+1.95.0","--edition=2021","--crate-type","lib","--emit=obj","-Copt-level=3",
                        "-Coverflow-checks=yes","-Ccodegen-units=1",*flags,"--extern",f"revm_interpreter={lib}",
                        "--cfg",host,source,"-o",p],check=True)
    meta = dict(version=version,host=host,rlib=lib.name,rlib_sha256=vt.digest(lib.read_bytes()),
                object=p.name,object_sha256=vt.digest(p.read_bytes()))
    return p,meta


def compiler(path,version):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    sections = dict(enumerate(elf.iter_sections()))
    rel = elf.get_section_by_name(".rela.data.rel.ro.TABLE")
    symbols = sections[rel["sh_link"]]
    assert elf["e_machine"]=="EM_X86_64" and elf["e_type"]=="ET_REL"
    assert rel.num_relocations()==256 and sections[rel["sh_info"]]["sh_size"]==2048

    def ref(r):
        sym = symbols.get_symbol(r["r_info_sym"])
        return sections.get(sym["st_shndx"]),sym["st_value"]+r["r_addend"]

    slots = {}
    for i,r in enumerate(rel.iter_relocations()):
        assert r["r_offset"]==8*i and r["r_info_type"]==1
        s,k = ref(r)
        assert k==0 and s is not None and s.name.startswith(".text.")
        slots[i] = s.name,s.data()
    tags = {}
    for i,(suffix,method) in MARKERS.items():
        name,code = slots[i]
        assert method in name
        locations = []
        for r in elf.get_section_by_name(".rela"+name).iter_relocations():
            s,_ = ref(r)
            if s is None or s["sh_size"]!=24 or not s.name.startswith(".data.rel.ro."):
                continue
            meta = elf.get_section_by_name(".rela"+s.name)
            if not meta or meta.num_relocations()!=1:
                continue
            n,line,col = struct.unpack("<QII",s.data()[8:])
            q, = meta.iter_relocations()
            src,k = ref(q)
            if src is not None and src.data()[k:k+n].endswith(f"revm-interpreter-{version}/src/{suffix}".encode()):
                assert q["r_offset"]==0 and q["r_info_type"]==1 and k+n<=src["sh_size"]
                locations.append([line,col])
        tags[i], = locations
    methods = {}
    for i,method in ROLES.items():
        name,code = slots[i]
        assert f"instructions7control{len(method)}{method}17h" in name
        assert len(code)==3 and not elf.get_section_by_name(".rela"+name)
        sym, = symbols.get_symbol_by_name(name.removeprefix(".text."))
        assert sym["st_size"]==len(code) and sections[sym["st_shndx"]].name==name
        users = [k for k,(section,_) in slots.items() if section==name]
        assert len(users)==(102 if i==12 else 1)
        methods[i] = dict(section=name,slots=users,body_sha256=vt.digest(code))
    return slots,methods,tags


def locate(e,slots):
    # Derive candidate bases with complete PUSH, DUP and SWAP bodies only.
    anchors = range(0x60,0xa0)
    assert len({slots[i][1] for i in anchors})==64
    first = slots[0x60][1]
    starts = {u for u,end in e.frames.items() if end-u==len(first) and e.body(u)==first}
    candidates = {p-8*0x60 for p,u in e.rel.items() if u in starts}
    for i in anchors:
        expected = slots[i][1]
        candidates = {a for a in candidates if e.rel.get(a+8*i) in e.frames
                      and e.body(e.rel[a+8*i])==expected}
    assert sorted(candidates)==list(TABLES)
    return sorted(candidates)


def trace(e,a):
    tags,refs = {},{}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    for i,(suffix,_) in MARKERS.items():
        u = e.rel[a+8*i]
        matches = []
        for op in md.disasm(e.body(u),u):
            if op.mnemonic!="lea" or op.operands[1].mem.base!=capstone.x86.X86_REG_RIP:
                continue
            loc = op.address+op.size+op.operands[1].mem.disp
            if loc not in e.rel or not e.dr["sh_addr"]<=loc<=e.dr["sh_addr"]+e.dr["sh_size"]-24:
                continue
            n,b,c = struct.unpack("<QII",e.read(e.dr,loc+8,16))
            src = e.rel[loc]
            if not e.ro["sh_addr"]<=src<=e.ro["sh_addr"]+e.ro["sh_size"]-n or not 0<n<=200:
                continue
            if e.read(e.ro,src,n).endswith(("z_vendor/revm-interpreter/src/"+suffix).encode()):
                matches.append((dict(start=u,end=e.frames[u],instruction=op.address,location=loc,suffix=suffix),[b,c]))
        (refs[i],tags[i]), = matches
    return refs,tags


def collect(args):
    local,probes = [],{}
    for v,h in PROBES:
        path,meta = build(args,v,h)
        slots,methods,tags = compiler(path,v)
        print(v,h,"locations",*[tags[i] for i in MARKERS])
        local.append(dict(**meta,methods=methods))
        probes[v,h] = slots,methods,tags
    primary = probes["41.0.0","owned"]
    assert len({m["object_sha256"] for m in local})==len(PROBES)
    assert len({m["section"] for v,h in PROBES if v=="41.0.0" for m in probes[v,h][1].values()})==12
    for (v,h),(slots,methods,tags) in probes.items():
        for i in ROLES:
            assert methods[i]["slots"]==primary[1][i]["slots"]
            assert slots[i][1]==primary[0][i][1]
        if v=="41.0.0":
            assert tags==primary[2]
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    bases = locate(target,primary[0])
    groups,tables = {},[]
    for a in bases:
        refs,tags = trace(target,a)
        assert tags==primary[2]
        misses = {v:[i for i in MARKERS if tags[i]!=probes[v,"owned"][2][i]] for v in VERSIONS}
        assert misses=={"37.0.3":[59,60],"41.0.0":[],"43.0.2":[32,81]}
        sites = [target.rel[a+8*i] for i in range(256)]
        assert all(u in target.frames for u in sites)
        children = tuple(sites[i] for i in ROLES)
        assert len(set(children))==4
        for i,u in zip(ROLES,children):
            assert [j for j,k in enumerate(sites) if k==u]==primary[1][i]["slots"]
        groups.setdefault(children,[]).append(a)
        assert all(target.body(sites[i])==probes["41.0.0",h][0][i][1]
                   for h in VARIANTS for i in range(0x60,0xa0))
        print(hex(a),"64 exact anchor slots, 4 source witnesses, UNKNOWN refs",sites.count(sites[12]))
        tables.append(dict(base=a,sites=sites,metadata=refs,locations=tags,version_misses=misses))
    assert [len(g) for g in groups.values()]==[2,2,1]
    rows,packed = [],b""
    for (children,bases),h in zip(groups.items(),VARIANTS,strict=True):
        slots,methods,_ = probes["41.0.0",h]
        for i,u in zip(ROLES,children):
            code = slots[i][1]
            dst = target.body(u)
            assert len(dst)==3 and code==dst
            vt.negative_controls(code,dst,[])
            for j in ROLES:
                assert (code==slots[j][1])==(i==j)
            assert code!=target.read(target.text,u+1,len(code))
            role = ROLES[i]
            rows.append(dict(id=f"node115-tokio-revm-control-raw-{u:x}",role=role,start=u,end=target.frames[u],
                             variant=h,tables=bases,opcodes=methods[i]["slots"],source_offset=len(packed),
                             source_body_sha256=vt.digest(code),target_body_sha256=vt.digest(dst),
                             comparison=vt.compare(code,dst,[])))
            packed += code
            print(hex(u),role,code.hex())
    assert len(rows)==12 and len(packed)==36 and len({r["start"] for r in rows})==12
    print("Rejected 36 flipped bytes, 36 wrong roles, 12 shifted destinations")
    print("12 exact functions, 36 of 36 direct bytes. No host or release identity assigned")
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(packed),records=rows,tables=tables,
                 versions={v:probes[v,"owned"][2] for v in VERSIONS})
    return {"bodies.bin":packed,"records.json":proof,"local.json":local}


if __name__=="__main__":
    main()
