"""RE-002 #3929. Disambiguate Hyper response and TLS stream Result sections on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import json
import io
import os
from elftools.elf.elffile import ELFFile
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
            original = vt.get(HERE/name, "1f50f8e081bf4544d48b6c188f8fa58c244479027ef3b44ce20e9846ca4443df")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-dir", required=True, type=Path)
    parser.add_argument("--http-dir", required=True, type=Path)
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


http = module("http_pairs", ITEMS/"RE-002-node115-tokio-http-pairs/compare.py",
              "af65937fd2ae99610bfcb50eb132e96799dc6652a6a00a79fb8c24463f84d0c3")

tls = module("h2_error", ITEMS/"RE-002-node115-tokio-h2-error-raw/compare.py",
             "9a36f2360c2548dfb33c0285c522a27485183b30fae348e757af4e7aa927c593")

UPDATED_LOCK = "8acece7849c457bff32d6b2fca38c3fa222c18fd20d2fc05964b5f221a4ef594"


def build(args):
    baseline = args.baseline_dir.resolve()
    tls.build(argparse.Namespace(target_dir=baseline,build=False,input_root=args.input_root))
    http.build(argparse.Namespace(target_dir=args.http_dir.resolve(),build=False,input_root=args.input_root))
    src = args.target_dir/"src"
    if args.build:
        env = dict(os.environ, CARGO_TARGET_DIR=str(args.target_dir))
        version = subprocess.check_output([env["CC"],"--version"],text=True).splitlines()[0]
        assert version == "x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"
        (src/"src").mkdir(parents=True)
        for p in ("Cargo.toml","Cargo.lock","src/lib.rs","src/main.rs"):
            (src/p).write_bytes((baseline/"src"/p).read_bytes())
        for package in ("futures-channel","futures-core"):
            subprocess.run(["cargo","+1.95.0","update","--offline","-p",package,"--precise","0.3.31"],
                           cwd=src,env=env,check=True)
    vt.get(src/"Cargo.lock",UPDATED_LOCK)
    for p in ("Cargo.toml","src/lib.rs","src/main.rs"):
        assert (src/p).read_bytes()==(baseline/"src"/p).read_bytes()
    if args.build:
        for key,(hyper,app) in tls.PROFILES.items():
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


SELECT = {
    "normal": {0x221870:0x16db450,0x26b930:0x15893d0,0x29bcb0:0x2e86f50},
    "wide": {0x24ba60:0x15a9350},
    "medium": {0x2003c0:0x2aa0cf0,0x23e040:0x15eeb70,0x24a730:0x2a9cb20},
    "http": {0x20ba00:0x2c89b50},
}
BASELINE = {
    "normal": {0x221880:0x16db450,0x26b780:0x15893d0,0x29bcc0:0x2e86f50},
    "wide": {0x24ba50:0x15a9350},
    "medium": {0x2003d0:0x2aa0cf0,0x23e170:0x15eeb70,0x24a740:0x2a9cb20},
    "http": {0x20ba00:0x2c89b50},
}
POSITIONS = (83,110,126,173,189,197)
KINDS = (9,9,4,9,9,4)
TLS_POSITIONS = (18,35,43,57,72,89,97,105,111)
TLS_KINDS = (9,9,4,9,4,9,4,4,9)
NAMES = {
    "tls": "hyper_tls..stream..MaybeHttpsStream$LT$tokio..net..tcp..stream..TcpStream$GT$",
    "response": "http..response..Response$LT$hyper..body..body..Body$GT$",
}


def dynamic(image):
    elf = ELFFile(io.BytesIO(image.raw))
    rel = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(rel["sh_link"])
    return {r["r_offset"]:symbols.get_symbol(r["r_info_sym"]).name
            for r in rel.iter_relocations() if r["r_info_type"]==6}


def edges(image, u, unwind, imports):
    code = image.body(u)
    assert len(code)==201
    f,g,k,h,i,w = [field(code,u,p) for p in POSITIONS]
    assert f==g==h==i and unwind==w
    raw = image.body(k)
    roles = dict(allocator=image.rel[f])
    if len(raw)==128:
        roles["response"] = k
        ds = http.edges(image,k,unwind)
        assert http.shape(image,ds)==(318,365,165,694,75,20)
        assert ds[2]==roles["allocator"]
        roles.update(zip(http.ROLES,ds,strict=True))
        info = http.payload(image,ds,unwind)
        return "response",roles,info
    assert len(raw)==115
    a,c,v,e,r,d,s,z,t = [field(raw,k,p) for p in TLS_POSITIONS]
    assert [imports[x] for x in (a,c,e)]==["SSL_free","BIO_meth_free","close"]
    assert w==z and r==s and d==e
    p = image.rel[t]
    assert image.read(image.ro,field(image.body(p),p,7),36)==b"panic in a destructor during cleanup"
    roles.update(tls=k,registration=r,panic=p,poll=v)
    info = dict(imports={"SSL_free":a,"BIO_meth_free":c,"close":e},poll_extent=len(image.body(v)))
    return "tls",roles,info


def compiler(root, mode, group):
    folder = root/("normal" if mode=="http" else mode)
    path = folder/"release/hl_hf_probe"
    exe = vt.Image(path)
    unwind = http.stream.unwind(path)
    dyn = dynamic(exe)
    alloc = http.allocator(root)
    roles,graph = {},{}
    for v in group:
        kind,ds,info = edges(exe,v,unwind,dyn)
        graph[v] = kind,ds,info
        roles[v] = "result_"+kind
        for name,d in ds.items():
            assert roles.setdefault(d,name)==name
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
            # Two PollEvented symbols can alias one section. Only the
            # section symbol is referenced by the stream cleanup RELA.
            if roles[u]=="poll" and o["symbol"]!=o["section"].removeprefix(".text."):
                assert o["symbol"] in exe.names[u] and o["section"].removeprefix(".text.") in exe.names[u]
                continue
            assert u not in pieces
            pieces[u] = o,b
    assert set(pieces) == set(roles)
    manifest = []
    for u,(o,b) in sorted(pieces.items()):
        assert o["family"] == roles[u] and o["symbol"] in exe.names[u]
        check = vt.compare(b,exe.body(u),o["relocations"])
        assert check["relocation_qualified"]
        manifest.append(dict(address=u, compiler_sha256=vt.digest(b), linked_sha256=vt.digest(exe.body(u)), **o))

    for v,(kind,ds,info) in graph.items():
        obj = pieces[v][0]
        typed = pieces[ds[kind]][0]
        assert "Result$LT$"+NAMES[kind]+"$C$hyper..error..Error" in obj["symbol"]
        assert "drop_in_place$LT$"+NAMES[kind] in typed["symbol"]
        assert obj["object"]==typed["object"]
        fields = obj["relocations"]
        assert tuple(f["offset"] for f in fields)==POSITIONS and tuple(f["kind"] for f in fields)==KINDS
        assert all(f["width"]==4 and f["addend"]==-4 for f in fields)
        assert [f["symbol"].removeprefix(".text.") for f in fields]==[
            "_rjem_sdallocx","_rjem_sdallocx",typed["symbol"],"_rjem_sdallocx","_rjem_sdallocx","_Unwind_Resume"]
        refs = typed["relocations"]
        if kind=="tls":
            order = ("SSL_free","BIO_meth_free","poll","close","registration","close","registration",
                     "_Unwind_Resume","panic")
            pos,kinds = TLS_POSITIONS,TLS_KINDS
        else:
            order = ("header","raw_table","allocator","payload","allocator","extensions","payload",
                     "_Unwind_Resume","panic","panic")
            pos,kinds = http.POSITIONS,(4,4,9,4,9,4,4,4,9,9)
        assert tuple(f["offset"] for f in refs)==pos and tuple(f["kind"] for f in refs)==kinds
        assert [f["symbol"].removeprefix(".text.") for f in refs]==[
            pieces[ds[name]][0]["symbol"] if name in ds else name for name in order]
    return exe,graph,pieces,dict(executable_sha256=exe.sha,objects=manifest,pairs=[])


def evaluate(args, current):
    select = SELECT if current else BASELINE
    path = Path("artifacts/node/115/hl-node")
    target = vt.Image(path,vt.TARGET)
    unwind = http.stream.unwind(path)
    dyn = dynamic(target)
    audit = args.input_root/ITEMS/"RE-001-node115-foundation-fde-twins/rule-h-component-before.json"
    prior = json.loads(vt.get(audit,"98a119a47fde32dc5ea3fa4eb06394c492c330c2b8b5a8ca998d43818e71b520"))
    sites = {int(r["start"],16):r for r in prior["retired"]
             if r["canonical"]=="node115-fp-i3922-forwarder-drop-174d300"}
    assert len(sites)==9 and {u for names in select.values() for u in names.values()}==set(sites)-{0x16cbdb0}
    excluded = []
    for u in (0x174d300,0x16cbdb0):
        kind,ds,meta = edges(target,u,unwind,dyn)
        assert kind=="response" and meta["mpsc_extent"]==1516
        excluded.append(dict(start=u,sha256=vt.digest(target.body(u)),child=ds["response"],details=meta))
    local,negative,helpers = {},[],{}
    unique,rows,packed = set(),[],bytearray()
    for mode,group in select.items():
        root = args.target_dir if current else args.baseline_dir.resolve()
        if mode=="http":
            root = args.http_dir.resolve()
        exe,graph,pieces,meta = compiler(root,mode,group)
        local[mode] = meta
        if mode=="wide" and not current:
            # This equally sized stream wrapper calls a different-size helper.
            q = 0x227160
            raw = exe.body(q)
            assert len(raw)==201 and any("Result$LT$"+NAMES["tls"] in s for s in exe.names[q])
            child = field(raw,q,126)
            assert len(exe.body(child))==229
            meta["rejected"] = dict(address=q,child=child,extent=229,wrapper_sha256=vt.digest(raw),
                                     child_sha256=vt.digest(exe.body(child)))
            print("Rejected alternate stream child of 229 bytes instead of 115")
        for v,u in group.items():
            kind,ds,info = edges(target,u,unwind,dyn)
            family,local_ds,details = graph[v]
            assert family==kind and set(ds)==set(local_ds)
            assert ds["allocator"]==0x635de30
            old = sites[u]
            assert old["differing_sites"]==[f"+126:.text:{ds[kind]:#x}/0x174f040"]
            obj,code = pieces[v]
            key = obj["object_sha256"],obj["section"]
            assert key not in unique
            unique.add(key)
            rel = vt.bare(obj["relocations"])
            native = target.body(u)
            check = vt.compare(code,native,rel)
            linked = vt.compare(exe.body(v),native,rel)
            assert check["relocation_qualified"] and not check["raw_equal"]
            assert linked["relocation_qualified"] and not linked["raw_equal"]
            vt.negative_controls(code,native,rel)
            if kind=="response":
                for label in ("mpsc_extent","oneshot_extent"):
                    if info[label]!=details[label]:
                        negative.append(dict(start=u,role=label,target_size=info[label],probe_size=details[label]))
            for name,d in ds.items():
                child,b = pieces[local_ds[name]]
                n = target.body(d)
                fields = child["relocations"] if name=="allocator" else vt.bare(child["relocations"])
                checked = vt.compare(b,n,fields) if len(n)==len(b) else None
                data = dict(start=d,role=name,target_size=len(n),probe_size=len(b),source_sha256=vt.digest(b),
                            target_sha256=vt.digest(n),relocations=fields,comparison=checked)
                if name=="payload":
                    assert len(b)==len(n)==694 and n[244:250].hex()=="f048836128fd"
                    if current or mode=="http":
                        assert b[244:250]==n[244:250] and checked["relocation_qualified"]
                    else:
                        assert b[244:250].hex()=="31d248875128"
                        assert checked["non_relocation_difference_offsets"]==list(range(244,250))
                if checked is None or not checked["relocation_qualified"]:
                    print("Secondary mismatch",hex(u),name,len(n),len(b),
                          checked and checked["non_relocation_difference_offsets"][:5])
                    assert name=="poll" or (name=="payload" and not current)
                    negative.append(data)
                else:
                    helpers[f"{u:x}-{name}"] = data
            meta["pairs"].append(dict(wrapper=v,target=u,object=obj["object"],callees=local_ds,
                                      details=details,linked_comparison=linked))
            rows.append(dict(id=f"node115-tokio-result-streams-{u:x}",start=u,end=target.frames[u],
                             retired_alias=old["id"],compiler_family=kind,compiler_root=mode,callees=ds,details=info,
                             source_offset=len(packed),source_body_sha256=vt.digest(code),
                             target_body_sha256=vt.digest(native),comparison=check,relocations=rel))
            packed.extend(code)
            print(hex(u),mode,kind,check["raw_equal_bytes"],"of",len(code),"typed child",hex(ds[kind]))
    assert len(unique)==8 and len(packed)==1608
    print("Rejected",sum(r["comparison"]["non_relocation_bytes"] for r in rows),"literal flips and",
          sum(len(r["relocations"]) for r in rows),"omitted fields")
    print("Compiler raw",sum(r["comparison"]["raw_equal_bytes"] for r in rows),"of",len(packed))
    print("Linked raw",sum(p["linked_comparison"]["raw_equal_bytes"] for m in local.values() for p in m["pairs"]),
          "of",len(packed))
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(packed),records=rows,helpers=helpers,
                 negatives=negative,excluded=excluded)
    return {"bodies.bin":bytes(packed),"records.json":proof,"local.json":local}



def collect(args):
    build(args)
    print("Baseline futures-core and futures-channel 0.3.34")
    before = evaluate(args,False)
    prior = before["records.json"]
    raw = (json.dumps(prior,sort_keys=True,separators=(",",":"))+"\n").encode()
    assert vt.digest(raw)=="69078da21e2d6f8758694c45d0eed0afda42f45d6a5d828cb1802e26de56d00e"
    assert sum(n["role"]=="payload" for n in prior["negatives"])==5
    print("Candidate futures-core and futures-channel 0.3.31")
    after = evaluate(args,True)
    assert before["bodies.bin"]==after["bodies.bin"]
    current = after["records.json"]
    assert len(current["negatives"])==2
    assert [r["role"] for r in current["negatives"]]==["poll","poll"]
    assert len(current["helpers"])==50
    after["baseline.json"] = prior
    after["local.json"]["baseline"] = before["local.json"]
    return after


if __name__ == "__main__":
    main()
