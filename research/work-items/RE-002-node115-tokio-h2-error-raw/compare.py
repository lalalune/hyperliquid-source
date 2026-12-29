"""RE-002 #3929. Compare three independently linked H2 Error cleanups on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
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
            original = vt.get(HERE/name, "5cf43e41f3c68de4ae8afdaa3b039c1c3d7d99b266d5585218f44919ba260d3f")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--input-root", type=Path, default=Path.cwd())
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    if args.build:
        assert not args.target_dir.exists()
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    output(args, collect(args))


PROFILES = {"normal": (64,64), "wide": (256,256), "medium": (64,32)}


http = module("http_pairs", ITEMS/"RE-002-node115-tokio-http-pairs/compare.py",
              "af65937fd2ae99610bfcb50eb132e96799dc6652a6a00a79fb8c24463f84d0c3")


def build(args):
    src = args.target_dir/"src"
    for name, expected in {
        "Cargo.toml": "89838549d0668b09275a8a9d72f49985cf526c16595e210444a42b3cebd3cf91",
        "src/lib.rs": "e0d1201ba0a6d48f9e3a4782f674d6fe695682c542f8a704e8d2955f44eb0383",
        "src/main.rs": "201eace4dd05fea621f0f2f84fd04872842ce79ecefdc3a25598e4b382a908ee",
        "Cargo.lock": "1638fc4856f6cc82fada9bbab0019049610af74dfc31ca156c1ba1db95d35d13",
    }.items():
        original = args.input_root/ITEMS/"RE-002-i3929-hyper-fork-tls-tracing-log-census/harness"
        content = vt.get(original/name, expected)
        if name == "Cargo.toml":
            content = content.replace(b'"tcp", "runtime"', b'"tcp", "runtime", "stream"').replace(
                b'tikv-jemallocator = "=0.6.0"',
                b'tikv-jemallocator = { version = "=0.6.0", features = ["stats", "profiling"] }')
            assert vt.digest(content) == "22cc9931f5610b5af7962db0dbac3f38a4f1de1c18a779794bce5642c87c9c77"
        if args.build:
            (src/name).parent.mkdir(parents=True, exist_ok=True)
            (src/name).write_bytes(content)
        assert (src/name).read_bytes() == content
    if args.build:
        env = dict(os.environ, CARGO_TARGET_DIR=str(args.target_dir))
        version = subprocess.check_output([env["CC"],"--version"],text=True).splitlines()[0]
        assert version == "x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"
        for key,(hyper,app) in PROFILES.items():
            cfg = ["--config", "profile.release.package.h2.codegen-units=256",
                   "--config", f"profile.release.package.hyper.codegen-units={hyper}"]
            if key == "wide":
                cfg += ["--config", "profile.release.package.hl_hf_probe.codegen-units=256"]
            flags = [f"-Ccodegen-units={app}"]
            subprocess.run(["cargo", "+1.95.0", *cfg, "rustc", "--bin", "hl_hf_probe", "--release",
                            "--locked", "--offline", "-j2", "--", *flags, "-Csave-temps",
                            "-Clink-arg=-Wl,-Map=hl_hf_probe.map"], cwd=src, env=env, check=True)
            http.snapshot(args.target_dir, key)
            # Only unused temporary bitcode created here, never the measured ELF inputs.
            for bc in (args.target_dir/"release/deps").glob("hl_hf_probe-*.bc"):
                bc.unlink()


SITES = {
    "normal": (0x14c4a50, 0x63f9388),
    "wide": (0x1740d30, 0x640e718),
    "medium": (0x15bde00, None),
}


def dispatch(image, base):
    words = struct.unpack("<15Q",image.read(image.dr,base,120))
    t = [image.rel.get(base+8*i,z) for i,z in enumerate(words)]
    assert t[1:3] == t[5:7] == [40,8] and t[0]==t[4] and t[3]==t[8] and t[9]==base
    addrs = dict(drop=t[0],display=t[3],debug=t[7],source=t[10],type_id=t[11],
                 description=t[12],cause=t[13],provide=t[14])
    assert [len(image.body(d)) for d in addrs.values()]==[52,566,177,3,14,13,3,1]
    u = addrs["type_id"]
    token = image.read(image.ro,field(image.body(u),u,6),16)
    v = addrs["description"]
    intro = image.read(image.ro,field(image.body(v),v,3),40)
    return dict(base=base,slots=addrs,description=intro.decode("ascii"),type_id=token.hex())


def children(image, drop, unwind):
    q = field(image.body(drop),drop,48)
    t = image.body(q)
    assert len(t)==209 and field(t,q,205)==unwind
    f,g,h,i = [field(t,q,k) for k in (107,134,181,197)]
    assert f==g==h==i
    return dict(io_error=q,allocator=image.rel[f])


def compiler(root, mode):
    folder = root/mode
    path = folder/"release/hl_hf_probe"
    exe = vt.Image(path)
    unwind = http.stream.unwind(path)
    alloc = http.allocator(root)
    funcs = {v for v,ns in exe.names.items() if any("ptr37drop_in_place$LT$h2..error..Error$GT$" in n for n in ns)
             and len(exe.body(v))==52}
    # Choose the copy referenced by Hyper's body-write error constructor.
    owners = [p for p,ns in exe.names.items() if any("hyper5error5Error14new_body_write" in n for n in ns)
              and len(exe.body(p))==230 and exe.body(p)[197]==0xe8]
    refs = {field(exe.body(p),p,198) for p in owners}
    assert refs <= funcs
    start, = [a for a,v in exe.rel.items() if v in refs and exe.rel.get(a+32)==v and exe.rel.get(a+72)==a
             and len(exe.body(field(exe.body(v),v,48)))==209]
    table = dispatch(exe,start)
    roles = {v:k for k,v in table["slots"].items()}
    drop = table["slots"]["drop"]
    dsts = children(exe,drop,unwind)
    roles.update({v:k for k,v in dsts.items()})
    symbols = {s:roles[u] for u in roles for s in exe.names[u]}
    positions,files,pieces = {},set(),{}
    for line in (folder/"src/hl_hf_probe.map").read_text(encoding="utf-8").splitlines():
        if ":(.text." not in line:
            continue
        address,lma,n,align,entry = line.split(maxsplit=4)
        u = int(address,16)
        if u not in roles:
            continue
        assert u == int(lma,16) and len(exe.body(u)) == int(n,16)
        obj,section = entry.removesuffix(")").split(":(")
        if roles[u] == "allocator":
            assert obj.endswith(".rlib(jemalloc.pic.o)") and section == alloc[0]["section"]
            assert u not in pieces
            pieces[u] = alloc
            continue
        file = folder/"release/deps"/Path(obj).name
        files.add(file)
        key = file.name,section
        assert key not in positions
        positions[key] = u
    for o,b in vt.objects(files,symbols.get):
        key = o["object"],o["section"]
        if key in positions:
            u = positions[key]
            assert u not in pieces
            pieces[u] = o,b
    assert set(pieces) == set(roles)
    manifest = []
    for u,(o,b) in sorted(pieces.items()):
        assert o["family"] == roles[u] and o["symbol"] in exe.names[u]
        check = vt.compare(b,exe.body(u),o["relocations"])
        assert check["relocation_qualified"]
        manifest.append(dict(address=u, compiler_sha256=vt.digest(b), linked_sha256=vt.digest(exe.body(u)), **o))

    obj,code = pieces[drop]
    io,body = pieces[dsts["io_error"]]
    assert obj["object"]==io["object"] and len(code)==52
    assert "drop_in_place$LT$std..io..error..Error" in io["symbol"]
    assert "h2..error..Error$u20$as$u20$core..fmt..Display" in pieces[table["slots"]["display"]][0]["symbol"]
    assert "h2..error..Error$u20$as$u20$core..fmt..Debug" in pieces[table["slots"]["debug"]][0]["symbol"]
    rel, = obj["relocations"]
    assert rel==dict(offset=48,width=4,kind=4,addend=-4,symbol=io["symbol"])
    assert io["relocations"] == [dict(offset=p,width=4,kind=9,addend=-4,symbol="_rjem_sdallocx")
                                  for p in (107,134,181,197)] + [
                                      dict(offset=205,width=4,kind=4,addend=-4,symbol="_Unwind_Resume")]
    return exe,pieces,dict(executable_sha256=exe.sha,objects=manifest,table=table,edges=dsts)


def caller(image, drop, display, unwind):
    # The third copy is not a vtable slot. A 40-byte value is copied to
    # the stack, formatted via H2 Display and dropped on the unwind path.
    u = 0x15c2940
    t = image.body(u)
    assert len(t)==457
    assert t[8:33].hex()=="488b472048894424200f10070f104f100f294c24100f290424"
    assert t[160:171].hex()=="4889e148894c2438488b0d"
    assert image.rel[field(t,u,171)]==display
    assert t[435:439].hex()=="4889e7e8" and field(t,u,439)==drop
    assert t[443:447].hex()=="4889dfe8" and field(t,u,447)==unwind
    return dict(start=u,end=image.frames[u],sha256=vt.digest(t),display=display,drop=drop)


def collect(args):
    build(args)
    path = Path("artifacts/node/115/hl-node")
    target = vt.Image(path,vt.TARGET)
    unwind = http.stream.unwind(path)
    local,helpers,refs = {},{},{}
    rows,packed,original,unique = [],bytearray(),bytearray(),set()
    for mode,(u,start) in SITES.items():
        exe,objects,meta = compiler(args.target_dir,mode)
        local[mode] = meta
        table = meta["table"]
        v = table["slots"]["drop"]
        edges = children(target,u,unwind)
        assert edges["allocator"]==0x635de30
        if start:
            data = dispatch(target,start)
            assert data["slots"]["drop"]==u and data["slots"]["display"]==0x179c1e0
            assert data["type_id"]!=table["type_id"] and data["description"]==table["description"]
            print(mode,"type_id mismatch",table["type_id"],data["type_id"])
            refs[mode] = data
            related = {k:z for k,z in data["slots"].items() if k!="drop"}
        else:
            refs[mode] = caller(target,u,0x179c1e0,unwind)
            related = dict(display=0x179c1e0)
        related.update(edges)
        for name,d in related.items():
            src = meta["edges"][name] if name in edges else table["slots"][name]
            child,b = objects[src]
            fields = child["relocations"] if name=="allocator" else vt.bare(child["relocations"])
            n = target.body(d)
            q = vt.compare(b,n,fields)
            assert q["relocation_qualified"],(name,q)
            helpers[mode+"-"+name] = dict(start=d,end=target.frames[d],source_sha256=vt.digest(b),
                                           target_sha256=vt.digest(n),comparison=q,relocations=fields)
        o,code = objects[v]
        src = exe.body(v)
        dst = target.body(u)
        assert src==dst
        key = o["object_sha256"],o["section"]
        assert key not in unique
        unique.add(key)
        fields = vt.bare(o["relocations"])
        before = vt.compare(code,dst,fields)
        check = vt.compare(src,dst,[])
        assert before["relocation_qualified"] and check["raw_equal"]
        assert before["raw_difference_offsets"]==[48,49]
        vt.negative_controls(code,dst,fields)
        for i in range(len(src)):
            wrong = bytearray(src)
            wrong[i] ^= 1
            assert not vt.compare(wrong,dst,[])["raw_equal"]
        rows.append(dict(id=f"node115-tokio-h2-error-raw-{u:x}",start=u,end=target.frames[u],role=mode,
                         source_offset=len(packed),source_body_sha256=vt.digest(src),target_body_sha256=vt.digest(dst),
                         compiler_sha256=vt.digest(code),compiler_relocations=fields,unlinked=before,comparison=check))
        print(hex(u),mode,before["raw_equal_bytes"],"compiler",len(src),"of",len(dst),"linked",
              "IO error",hex(edges["io_error"]))
        original.extend(code)
        packed.extend(src)
    assert len(packed)==156 and len(unique)==3
    assert packed[:52]==packed[52:104]!=packed[104:156]
    print("Rejected 156 individual linked byte flips and 3 omitted compiler fields")
    print("Raw unlinked 150 of 156, raw linked 156 of 156")
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(packed),compiler_sha256=vt.digest(original),
                 records=rows,helpers=helpers,references=refs)
    return {"bodies.bin":bytes(packed),"unlinked.bin":bytes(original),"records.json":proof,"local.json":local}


if __name__ == "__main__":
    main()
