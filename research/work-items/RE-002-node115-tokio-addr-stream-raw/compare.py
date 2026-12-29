"""RE-002 #3929. Check AddrStream layout and I/O methods on Linux x86-64 node #115."""
import argparse
import os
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
            original = vt.get(HERE/name, "187494a529b1aca9d621752497f9112a127b564627286e62d48c886683fac370")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-dir", required=True, type=Path)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    if args.build:
        assert not args.target_dir.exists()
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    output(args, collect(args))


stream = module("stream_results", ITEMS/"RE-002-node115-tokio-result-streams/compare.py",
                "efa37e0dabb6aa0f1a719c74d603c5ce19735c2849bf31262e28330a22dfe366")

ROLES = {
    0x15b40:"drop",0x15c30:"poll_read",0x15c50:"poll_write",0x15c40:"poll_flush",
    0x15c60:"poll_shutdown",0x15cc0:"poll_write_vectored",0x15cb0:"is_write_vectored",
}


def compiler(root):
    folder = root
    exe = vt.Image(folder/"release/addr_stream_probe")
    symbols = {s:k for u,k in ROLES.items() for s in exe.names[u]}
    positions,files = {},set()
    for line in (folder/"src/addr_stream_probe.map").read_text(encoding="utf-8").splitlines():
        if ":(.text." not in line:
            continue
        raw,lma,size,align,entry = line.split(maxsplit=4)
        u = int(raw,16)
        if u not in ROLES:
            continue
        assert u==int(lma,16) and len(exe.body(u))==int(size,16)
        obj,section = entry.removesuffix(")").split(":(")
        file = folder/"release/deps"/Path(obj).name
        files.add(file)
        key = file.name,section
        assert key not in positions
        positions[key] = u
    pieces,manifest = {},[]
    for o,b in vt.objects(files,symbols.get):
        key = o["object"],o["section"]
        if key not in positions or o["section"]!=".text."+o["symbol"]:
            continue
        u = positions[key]
        assert u not in pieces and o["family"]==ROLES[u] and o["symbol"] in exe.names[u]
        assert vt.compare(b,exe.body(u),o["relocations"])["relocation_qualified"]
        pieces[u] = o,b
        aliases = sorted(exe.names[u])
        manifest.append(dict(address=u,aliases=aliases,compiler_sha256=vt.digest(b),
                             linked_sha256=vt.digest(exe.body(u)),**o))
    assert set(ROLES)==set(pieces)
    return exe,pieces,sorted(manifest,key=lambda m:m["address"])

PINS = {
    "Cargo.toml":"9d07cd468f7725c06db176d8610879015c2fee3f68322ead03be7f08646e67f2",
    "Cargo.lock":"320d3847c5facc4fb5b60cd93a8ee78af06ce4e9fe718815d1ab0f3a15c5583d",
    "src/main.rs":"f7da9dffceb28a2dd2dd702c74ab5660ef2cd0427c59f8f82eea2fdff5da2110",
}
ID = "e307ce9b28f2ea458ae0d581bf9ed5ce2ffe93c04c39963ac0c8b2c0738e407d"


def build(args):
    folder = args.target_dir
    src = folder/"src"
    probe = HERE/"harness/id.rs"
    vt.get(probe,ID)
    if args.build:
        (src/"src").mkdir(parents=True)
    for p,sha in PINS.items():
        original = vt.get(HERE/"harness"/p,sha)
        if args.build:
            (src/p).write_bytes(original)
        assert vt.get(src/p,sha)==original
    if args.build:
        env = dict(os.environ,CARGO_TARGET_DIR=str(folder))
        subprocess.run(["cargo","+1.95.0","--config","profile.release.package.hyper.codegen-units=64",
                        "rustc","--release","--locked","--offline","-j2","--","-Ccodegen-units=64",
                        "-Csave-temps","-Clink-arg=-Wl,-Map=addr_stream_probe.map"],cwd=src,env=env,check=True)
        deps = folder/"release/deps"
        lib, = deps.glob("libhyper-*.rlib")
        subprocess.run(["rustc","+1.95.0","--edition=2021","--crate-type","lib","--emit=obj","-O",
                        "-L",f"dependency={deps}","--extern",f"hyper={lib}",probe,"-o",folder/"id.o"],check=True)


def prefix(image,write,duplex,size,unwind):
    assert image.rel[duplex+72]==write
    assert image.rel[write]==image.rel[duplex]
    for a in (write,duplex):
        assert struct.unpack("<QQ",image.read(image.dr,a+8,16))==(size,8)
    for i in range(5):
        assert image.rel[write+24+8*i]==image.rel[duplex+32+8*i]
    sites = dict(zip(ROLES.values(),[image.rel[duplex+i] for i in (0,24,32,40,48,56,64)],strict=True))
    d,r,w,f,s,v,k = sites.values()
    imports = stream.dynamic(image)
    t = image.body(d)
    assert len(t)==80
    def slot(u,p):
        return field(image.body(u),u,p)

    assert slot(d,22)==slot(d,54) and imports[slot(d,22)]=="close"
    assert slot(d,37)==slot(d,62) and slot(d,70)==unwind
    assert len(image.body(slot(d,37)))==145 and len(image.body(image.rel[slot(d,76)]))==20
    assert image.body(r)[0]==image.body(w)[0]==233
    sub = {"read":slot(r,1),"write":slot(w,1),"vector":slot(v,27),"poll_drop":slot(d,8)}
    lengths = {name:len(image.body(a)) for name,a in sub.items()}
    assert lengths["vector"]==367
    shutdown = image.body(s)
    n = len(shutdown)
    p,q,i = {80:(16,33,1),83:(16,27,1),98:(20,31,5)}[n]
    assert imports[slot(s,p)]=="shutdown" and imports[slot(s,q)]=="__errno_location"
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ops = {o.address-s:o for o in md.disasm(shutdown,s)}
    assert ops[i].op_str=="edi, dword ptr [rdi + 0x18]"
    assert ops[i+3].op_str=="edi, -1" and ops[i+6].mnemonic=="je"
    assert ops[i+8].op_str=="esi, 1" and ops[p-2].mnemonic=="call"
    return dict(write=write,duplex=duplex,receiver_size=size,align=8,functions=sites,
                shutdown_extent=n,shutdown_sha256=vt.digest(shutdown),close_slot=slot(d,22),
                shutdown_slot=slot(s,p),errno_slot=slot(s,q),registration=slot(d,37),
                child=sub,child_extents=lengths)


def caller(image,table):
    u = 0x2a66330
    data = image.body(u)
    assert len(data)==17196
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ops = {o.address:o for o in md.disasm(data,u)}
    assert ops[0x2a699cd].op_str=="edi, 0x60"
    al = image.rel[field(data,u,0x2a699d4-u)]
    assert len(image.body(al))==194 and ops[0x2a699d2].mnemonic=="call"
    copies = {}
    registers = {}
    for a,op in ops.items():
        if 0x2a699e1<=a<=0x2a69a25:
            dst,src = op.op_str.split(", ")
            if op.mnemonic=="movaps":
                registers[dst] = src
            else:
                assert op.mnemonic=="movups"
                copies[dst] = registers.pop(src)
    assert copies=={f"xmmword ptr [rax{f' + {i:#x}' if i else ''}]":f"xmmword ptr [rsp + {0xae0+i:#x}]"
                    for i in range(0,96,16)}
    assert ops[0x2a69a4a].op_str=="qword ptr [rsp + 0x19d0], rax"
    assert ops[0x2a69a52].mnemonic=="lea" and field(data,u,0x2a69a55-u)==table
    assert ops[0x2a69a59].op_str=="qword ptr [rsp + 0x19d8], rax"
    assert ops[0x2a69a61].op_str=="rsi, [rsp + 0x19d0]"
    fulfill = image.rel[field(data,u,0x2a69a6e-u)]
    assert ops[0x2a69a6c].mnemonic=="call" and len(image.body(fulfill))==473
    locs = []
    for a,line,col in ((0x2a69acb,1066,64),(0x2a69b2d,883,51),(0x2a69b46,886,17),
                       (0x2a69b82,893,36),(0x2a69c3d,880,9),(0x2a69e79,1078,33)):
        assert ops[a].mnemonic=="lea"
        loc = field(data,u,a+3-u)
        n,b,c = struct.unpack("<QII",image.read(image.dr,loc+8,16))
        suffix = "z_vendor/hyper/src/server/conn.rs"
        assert image.read(image.ro,image.rel[loc],n).endswith(suffix.encode()) and (line,col)==(b,c)
        locs.append(dict(instruction=a,source=loc,suffix=suffix,line=b,column=c))
    assert image.read(image.ro,field(data,u,0x2a69b42-u),len(b"h2 cannot into_inner"))==b"h2 cannot into_inner"
    phrase = field(data,u,0x2a69e57-u)
    assert image.read(image.ro,image.rel[phrase],len(b"Upgrade expects h1"))==b"Upgrade expects h1"
    return dict(start=u,end=image.frames[u],allocation=al,copies=copies,table_use=0x2a69a52,
                following_call=fulfill,locations=locs)


def id_control(image,table,path):
    u = image.rel[table+80]
    dst = image.body(u)
    assert len(dst)==14
    obj = stream.ELFFile(stream.io.BytesIO(path.read_bytes()))
    sec = obj.get_section_by_name(".text.addr_stream_id").data()
    lit = obj.get_section_by_name(".rodata.cst16").data()
    rel, = obj.get_section_by_name(".rela.text.addr_stream_id").iter_relocations()
    assert (rel["r_offset"],rel["r_info_type"],rel["r_addend"])==(6,2,-4)
    assert sec[:6]==dst[:6] and sec[10:]==dst[10:]
    a = field(dst,u,6)
    value = image.read(image.ro,a,16)
    assert len(lit)==16 and value!=lit
    return dict(entry=u,literal=a,node_value=value.hex(),local_value=lit.hex(),compiler_sha256=vt.digest(sec))


def collect(args):
    build(args)
    exe,objs,manifest = compiler(args.target_dir)
    old_path = args.old_dir/"medium/release/hl_hf_probe"
    old = vt.Image(old_path)
    path = Path("artifacts/node/115/hl-node")
    target = vt.Image(path,vt.TARGET)
    unwind = stream.http.stream.unwind
    native = prefix(target,0x6452480,0x64524c0,96,unwind(path))
    local = prefix(exe,0x590c8,0x59108,96,unwind(args.target_dir/"release/addr_stream_probe"))
    prior = prefix(old,0x3b7620,0x3b7660,64,unwind(old_path))
    assert set(local["functions"].values())==set(ROLES)
    assert (native["shutdown_extent"],local["shutdown_extent"],prior["shutdown_extent"])==(83,80,98)
    print("Receiver size 96, previous 64 withheld. Shutdown node 83 vs local 80 and previous 98 withheld")
    print("Reached child extents",native["child_extents"],"vs local",local["child_extents"])
    witness = caller(target,native["duplex"])
    mismatch = id_control(target,native["duplex"],args.target_dir/"id.o")
    print("Six server/conn.rs locations and 96-byte caller copy checked. TypeId differs, withheld")
    helpers,rows,packed = {},[],b""
    for role,v in local["functions"].items():
        obj,code = objs[v]
        assert role==ROLES[v] and "hyper..server..tcp..addr_stream..AddrStream" in obj["symbol"]
        if role=="poll_shutdown":
            continue
        assert role in obj["symbol"]
        u = native["functions"][role]
        dst = target.body(u)
        fields = vt.bare(obj["relocations"])
        check = vt.compare(code,dst,fields)
        assert check["relocation_qualified"]
        vt.negative_controls(code,dst,fields)
        if fields:
            assert not check["raw_equal"]
            helpers[role] = dict(start=u,end=target.frames[u],source_sha256=vt.digest(code),
                                 target_sha256=vt.digest(dst),comparison=check,relocations=fields)
            print("support",hex(u),role,"unlinked",check["raw_equal_bytes"],"of",len(dst))
            continue
        assert v in (0x15c40,0x15cb0) and check["raw_equal"] and dst==code==exe.body(v)
        assert old.body(prior["functions"][role])==dst
        rows.append(dict(id=f"node115-tokio-addr-stream-raw-{u:x}",role=role,start=u,end=target.frames[u],
                         source_offset=len(packed),source_body_sha256=vt.digest(code),
                         target_body_sha256=vt.digest(dst),comparison=check))
        packed += code
        print("raw",hex(u),role,code.hex())
    assert len(rows)==2 and len(packed)==8
    print("8 of 8 raw bytes. Rejected 8 flips, 86 support flips and 10 missing support fields")
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(packed),records=rows,helpers=helpers,
                 caller=witness,references=native,type_id_control=mismatch)
    meta = dict(executable_sha256=exe.sha,objects=manifest,table=local,old_executable_sha256=old.sha,
                prior_table=prior,id_object_sha256=vt.digest((args.target_dir/"id.o").read_bytes()))
    return {"bodies.bin":packed,"records.json":proof,"local.json":meta}


if __name__ == "__main__":
    main()
