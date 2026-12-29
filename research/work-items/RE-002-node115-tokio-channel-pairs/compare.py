"""RE-002 #3929. Compare MPSC Receiver drop specializations on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
import shutil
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
            original = vt.get(HERE/name, "81839e0166c27d2d285d6d27008997bf10473aff9a784cb4dcba712bf5a93177")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--default-dir", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--input-root", type=Path, default=Path.cwd())
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    args.default_dir = args.default_dir.resolve()
    assert args.default_dir != args.target_dir
    if args.build:
        assert not args.default_dir.exists() and not args.target_dir.exists()
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    output(args, collect(args))


stream = module("stream", ITEMS/"RE-002-node115-tokio-recv-stream/compare.py",
                "e64346b4875c43c694cf336044a15fbd3e23056a18ebc0d64ce17e8a73e4bffe")


def build(args):
    stream.build(args)
    src = args.default_dir/"src"
    if args.build:
        shutil.copytree(args.target_dir/"src",src,ignore=shutil.ignore_patterns("*.map"))
        env = dict(os.environ, CARGO_TARGET_DIR=str(args.default_dir), RUSTFLAGS="-C save-temps")
        subprocess.run(["cargo","+1.95.0","build","--release","--locked","--offline","-j2"],
                       cwd=src, env=env, check=True)
    for p in ("src/lib.rs","src/main.rs","Cargo.toml","Cargo.lock"):
        assert (src/p).read_bytes() == (args.target_dir/"src"/p).read_bytes()


def classify(name):
    if "ptr129drop_in_place$LT$futures_channel..mpsc..Receiver$LT$core..result..Result$LT$bytes..bytes..Bytes$C$hyper..error..Error" in name:
        return "result"
    if "ptr87drop_in_place$LT$futures_channel..mpsc..Receiver$LT$hyper..common..never..Never" in name:
        return "never"


def edges(exe,u,resume):
    b = exe.body(u)
    assert len(b) == 90
    d,a,bis,w,p = [field(b,u,k) for k in (8,38,72,80,86)]
    assert a == bis and w == resume
    panic = exe.rel[p]
    assert len(exe.body(panic)) == 20
    text = field(exe.body(panic),panic,7)
    assert exe.read(exe.ro,text,36) == b"panic in a destructor during cleanup"
    return d,exe.rel[a],panic


def compiler(root,mapped):
    path = root/"release/hl_hf_probe"
    exe = vt.Image(path)
    resume = stream.unwind(path)
    roles = {u:classify(s) for u,names in exe.names.items() for s in names if classify(s)}
    if not mapped:
        roles = {u:k for u,k in roles.items() if k == "never"}
    assert len(roles) == (24 if mapped else 1)
    graph = {u:edges(exe,u,resume) for u in roles}
    for d,a,p in graph.values():
        for v,k in ((d,"drop"),(a,"arc"),(p,"panic")):
            assert roles.setdefault(v,k)==k
    symbols = {s:roles[v] for v in roles for s in exe.names[v]}
    if mapped:
        positions, files = {}, set()
        for line in (root/"src/hl_hf_probe.map").read_text(encoding="utf-8").splitlines():
            if ":(.text." not in line:
                continue
            v,lma,n,align,entry = line.split(maxsplit=4)
            u = int(v,16)
            if u not in roles:
                continue
            assert u == int(lma,16) and len(exe.body(u)) == int(n,16)
            obj,section = entry.removesuffix(")").split(":(")
            obj = root/"release/deps"/Path(obj).name
            files.add(obj)
            key = obj.name, section
            assert key not in positions
            positions[key] = u
    else:
        files = [p for p in (root/"release/deps").glob("hl_hf_probe-*.rcgu.o")
                 if any(s.encode() in p.read_bytes() for s in symbols)]
    pieces, manifest = {}, []
    for o,b in vt.objects(files,symbols.get):
        if mapped:
            u = positions[o["object"],o["section"]]
        else:
            u, = [v for v in roles if o["symbol"] in exe.names[v]]
        assert u not in pieces and o["symbol"] in exe.names[u]
        assert vt.compare(b,exe.body(u),o["relocations"])["relocation_qualified"]
        pieces[u] = (o,b)
        manifest.append(dict(address=u, compiler_sha256=vt.digest(b), linked_sha256=vt.digest(exe.body(u)), **o))
    assert set(pieces) == set(roles)
    for u,(d,a,p) in graph.items():
        o,b = pieces[u]
        refs = o["relocations"]
        assert [f["offset"] for f in refs] == [8,38,72,80,86]
        assert [f["kind"] for f in refs] == [4,9,9,4,9]
        assert all(f["width"] == 4 and f["addend"] == -4 for f in refs)
        assert [f["symbol"].removeprefix(".text.") for f in refs] == [
            pieces[d][0]["symbol"], pieces[a][0]["symbol"], pieces[a][0]["symbol"],
            "_Unwind_Resume", pieces[p][0]["symbol"]]
        shape = (len(exe.body(d)),len(exe.body(a)))
        assert shape in ([(709,275)] if roles[u]=="never" else [(735,337),(1357,337)])
    return exe,graph,pieces,dict(executable_sha256=exe.sha, objects=manifest, pairs=[])


def collect(args):
    build(args)
    roots = {"large": compiler(args.target_dir,True), "default": compiler(args.default_dir,False)}
    groups, local = {}, {}
    for role,(exe,graph,objs,meta) in roots.items():
        local[role] = meta
        for u,(drop,arc,panic) in sorted(graph.items()):
            groups.setdefault((len(exe.body(drop)),len(exe.body(arc))),[]).append((role,u))
    assert {k:len(v) for k,v in groups.items()} == {(1357,337):17,(735,337):6,(709,275):2}
    path = Path("artifacts/node/115/hl-node")
    target = vt.Image(path,vt.TARGET)
    resume = stream.unwind(path)
    audit = args.input_root/ITEMS/"RE-001-node115-foundation-fde-twins/rule-h-component-before.json"
    old = json.loads(vt.get(audit,"98a119a47fde32dc5ea3fa4eb06394c492c330c2b8b5a8ca998d43818e71b520"))
    aliases = {int(r["start"],16):r for r in old["retired"]
               if r["canonical"]=="node115-fp-i3922-forwarder-drop-174d520"}
    kept, = json.loads(vt.get(ITEMS/"RE-002-node115-tokio-hyper-receiver/records.json",
                              "180c1fcb72041b1f4e364b0b725e6e69cfc07ec4c1409c98bdd65bd919424389"))["records"]
    assert len(aliases)==20 and kept["start"]==0x2e893d0 and kept["start"] in aliases
    assert vt.digest(target.body(kept["start"]))==kept["target_body_sha256"]
    canonical = edges(target,0x174d520,resume)
    assert canonical[0]==0x1714e50 and len(target.body(canonical[0]))==1516
    unique, helpers, rows, rejected, packed = set(), {}, [], [], bytearray()
    for u, prior in sorted(aliases.items()):
        if u == kept["start"]:
            continue
        ds = edges(target,u,resume)
        assert ds != canonical and ds[2]==canonical[2]
        shape = (len(target.body(ds[0])),len(target.body(ds[1])))
        if shape not in groups:
            assert u==0x16f49a0 and shape==(712,275)
            _,ref,pcs,_ = roots["default"]
            obj,raw = pcs[next(iter(ref))]
            q = vt.compare(raw,target.body(u),obj["relocations"])
            assert obj["family"]=="never" and q["relocation_qualified"]
            rejected.append(dict(start=u, retired_alias=prior["id"], drop=ds[0], arc=ds[1], shape=shape,
                                 target_body_sha256=vt.digest(target.body(u)), nearest_drop=709,
                                 comparison=q, compiler_sha256=vt.digest(raw),
                                 target_drop_sha256=vt.digest(target.body(ds[0]))))
            print(hex(u),"withheld: 712-byte Drop differs from both 709-byte Never candidates")
            continue
        role,v = groups[shape].pop(0)
        exe,graph,objs,meta = roots[role]
        obj,code = objs[v]
        key = obj["object_sha256"], obj["section"]
        assert key not in unique
        unique.add(key)
        rel = vt.bare(obj["relocations"])
        native = target.body(u)
        check = vt.compare(code,native,rel)
        linked = vt.compare(exe.body(v),native,rel)
        assert check["relocation_qualified"] and not check["raw_equal"]
        assert linked["relocation_qualified"] and not linked["raw_equal"]
        vt.negative_controls(code,native,rel)
        for dest,src in zip(ds,graph[v],strict=True):
            child,b = objs[src]
            n = target.body(dest)
            assert len(n)==len(b)
            checked = vt.compare(b,n,child["relocations"])
            assert checked["relocation_qualified"]
            info = dict(size=len(b), role=child["family"], source_sha256=vt.digest(b),
                        target_sha256=vt.digest(n), relocations=vt.bare(child["relocations"]), comparison=checked)
            assert helpers.setdefault(hex(dest),info)==info
        meta["pairs"].append(dict(wrapper=v, target=u, object=obj["object"], callees=graph[v],
                                  linked_comparison=linked))
        print(hex(u), obj["family"], shape, check["raw_equal_bytes"], "of 90")
        rows.append(dict(id=f"node115-tokio-channel-pairs-{u:x}", start=u,end=target.frames[u],
                         retired_alias=prior["id"], compiler_family=obj["family"], compiler_root=role, callees=ds,
                         source_offset=len(packed), source_body_sha256=vt.digest(code),
                         target_body_sha256=vt.digest(native), comparison=check, relocations=rel))
        packed.extend(code)
    assert len(rows)==len(unique)==18 and len(rejected)==1
    assert sorted(len(g)for g in groups.values())==[0,1,6]
    print("Rejected 18 x 70 literal flips and 18 x 5 omitted fields")
    print("18 independent sections",sum(r["comparison"]["raw_equal_bytes"]for r in rows),
          "raw of",len(packed),"90 unresolved fields")
    print("Linked raw bytes",sum(p["linked_comparison"]["raw_equal_bytes"]for m in local.values()for p in m["pairs"]))
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(packed),records=rows,
                 helpers=helpers,withheld=rejected,excluded=kept["start"])
    return {"bodies.bin":bytes(packed),"records.json":proof,"local.json":local}


if __name__ == "__main__":
    main()
