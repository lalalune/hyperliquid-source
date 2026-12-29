"""RE-002 #3929. Compare HTTP HeaderMap and Extensions cleanup sections on Linux x86-64 node #115."""
import argparse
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
            original = vt.get(HERE/name, "120a6056dab9ae809022fec2c08f920af16a1e597e763a638a67bebbfffe13c7")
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


http = module("http_pairs", ITEMS/"RE-002-node115-tokio-http-pairs/compare.py",
              "af65937fd2ae99610bfcb50eb132e96799dc6652a6a00a79fb8c24463f84d0c3")

FAMILIES = {
    "extensions": ("174e620",75,"ptr49drop_in_place$LT$http..extensions..Extensions$GT$",[13,36,63,71]),
    "headers": ("174e670",318,"ptr49drop_in_place$LT$http..header..map..HeaderMap$GT$",
                [35,47,71,167,209,221,229,300,308,314]),
}


def edges(image, u, kind, unwind):
    b = image.body(u)
    assert len(b) == FAMILIES[kind][1]
    fields = [field(b,u,p) for p in FAMILIES[kind][3]]
    if kind == "extensions":
        raw,f,g,w = fields
        assert w == unwind and f == g
        t = image.body(raw)
        assert len(t)==365 and [field(t,raw,k) for k in (220,293,353,361)]==[f,f,f,w]
        ds = (raw,image.rel[f])
        refs = (raw,ds[1],ds[1],w)
    else:
        f,v,g,j,k,x,p,l,w,q = fields
        assert w == unwind and f == g == j == k == l and p == q
        a,z = image.rel[f],image.rel[p]
        child = image.body(x)
        assert len(child)==205 and [field(child,x,k) for k in (102,187,195,201)]==[f,f,w,p]
        vec = image.body(v)
        assert len(vec)==180 and [field(vec,v,k) for k in (132,170,176)]==[p,w,p]
        panic = image.body(z)
        assert len(panic)==20 and image.read(image.ro,field(panic,z,7),36)==b"panic in a destructor during cleanup"
        ds = (v,x,a,z)
        refs = (a,v,a,a,a,x,z,a,w,z)
    return ds,refs


def compiler(root):
    folder = root/"normal"
    path = folder/"release/hl_hf_probe"
    exe = vt.Image(path)
    unwind = http.stream.unwind(path)
    alloc = http.allocator(root)
    inputs,roles,graph = {},{},{}
    for kind,(_,size,needle,_) in FAMILIES.items():
        starts = sorted(v for v,ns in exe.names.items() if any(needle in s for s in ns) and len(exe.body(v))==size)
        inputs[kind] = starts
        for v in starts:
            assert v not in roles
            roles[v] = kind
            ds,refs = edges(exe,v,kind,unwind)
            graph[v] = (ds,refs)
            names = ("raw_table","allocator") if kind=="extensions" else ("vec","elements","allocator","panic")
            for d,key in zip(ds,names,strict=True):
                assert roles.setdefault(d,key)==key
    assert len(inputs["extensions"])==37 and len(inputs["headers"])==40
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
    for v,(ds,refs) in graph.items():
        o,code = pieces[v]
        fields = o["relocations"]
        assert [r["offset"] for r in fields]==FAMILIES[roles[v]][3]
        assert all(r["width"]==4 and r["addend"]==-4 for r in fields)
        for d,r in zip(refs,fields,strict=True):
            assert r["symbol"].removeprefix(".text.")==("_Unwind_Resume" if d==unwind else pieces[d][0]["symbol"])
            assert r["kind"]==(9 if d!=unwind and roles[d] in ("panic","allocator") else 4)
    return exe,inputs,graph,pieces,dict(executable_sha256=exe.sha,objects=manifest,pairs=[])


def allocate(sites,inputs,graph,objects):
    # Reserve genuine neighboring sections before assigning any standalone section.
    pairs = [u for u in sites["extensions"] if u+80 in sites["headers"]]
    available = [v for v in inputs["extensions"] if v+80 in inputs["headers"] and
                 objects[v][0]["object"]==objects[v+80][0]["object"]]
    assert len(pairs)==17 and len(available)>=len(pairs)
    chosen = {}
    for u,v in zip(pairs,available):
        chosen[u] = v
        chosen[u+80] = v+80
    for kind,group in sites.items():
        free = [v for v in inputs[kind] if v not in chosen.values()]
        for u in group:
            if u not in chosen:
                chosen[u] = free.pop(0)
    assert len(chosen)==len(set(chosen.values()))==54
    assert len({graph[chosen[u]][0][1] for u in sites["headers"]})==27
    return chosen,pairs


def collect(args):
    http.build(args)
    exe,inputs,graph,objs,meta = compiler(args.target_dir)
    path = Path("artifacts/node/115/hl-node")
    target = vt.Image(path,vt.TARGET)
    unwind = http.stream.unwind(path)
    audit = args.input_root/ITEMS/"RE-001-node115-foundation-fde-twins/rule-h-component-before.json"
    prior = json.loads(vt.get(audit,"98a119a47fde32dc5ea3fa4eb06394c492c330c2b8b5a8ca998d43818e71b520"))
    sites = {}
    for kind,(tail,size,token,positions) in FAMILIES.items():
        sites[kind] = {int(r["start"],16):r for r in prior["retired"]
                       if r["canonical"]=="node115-fp-i3922-forwarder-drop-"+tail}
        assert len(sites[kind])==27
    chosen,pairs = allocate(sites,inputs,graph,objs)
    print("Distinct compiler copies",len(chosen),"adjacent pairs",len(pairs))
    unique,helpers,rows,packed = set(),{},[],bytearray()
    for kind,group in sites.items():
        canonical = int(FAMILIES[kind][0],16)
        owner,_ = edges(target,canonical,kind,unwind)
        for u,old in sorted(group.items()):
            ds,refs = edges(target,u,kind,unwind)
            assert ds != owner and 0x635de30 in ds
            v = chosen[u]
            obj,code = objs[v]
            key = obj["object_sha256"],obj["section"]
            assert obj["family"]==kind and key not in unique
            unique.add(key)
            rel = vt.bare(obj["relocations"])
            native = target.body(u)
            check = vt.compare(code,native,rel)
            linked = vt.compare(exe.body(v),native,rel)
            assert check["relocation_qualified"] and not check["raw_equal"]
            assert linked["relocation_qualified"] and not linked["raw_equal"]
            vt.negative_controls(code,native,rel)
            for dest,src in zip(ds,graph[v][0],strict=True):
                child,b = objs[src]
                n = target.body(dest)
                fields = child["relocations"] if child["family"]=="allocator" else vt.bare(child["relocations"])
                checked = vt.compare(b,n,fields)
                assert checked["relocation_qualified"]
                info = dict(size=len(b),role=child["family"],source_sha256=vt.digest(b),
                            target_sha256=vt.digest(n),relocations=fields,comparison=checked)
                assert helpers.setdefault(hex(dest),info)==info
            meta["pairs"].append(dict(wrapper=v,target=u,object=obj["object"],callees=graph[v][0],linked_comparison=linked))
            rows.append(dict(id=f"node115-tokio-http-fields-{u:x}",start=u,end=target.frames[u],
                             retired_alias=old["id"],compiler_family=kind,compiler_root="normal",callees=ds,
                             source_offset=len(packed),source_body_sha256=vt.digest(code),
                             target_body_sha256=vt.digest(native),comparison=check,relocations=rel))
            packed.extend(code)
            print(hex(u),kind,check["raw_equal_bytes"],"of",len(code),"direct",*[hex(d) for d in ds])
    assert len(unique)==54 and len(packed)==10611
    print("Rejected",sum(r["comparison"]["non_relocation_bytes"] for r in rows),"literal flips and",
          sum(len(r["relocations"]) for r in rows),"omitted fields")
    print("Compiler raw",sum(r["comparison"]["raw_equal_bytes"] for r in rows),"of",len(packed))
    print("Linked raw",sum(r["linked_comparison"]["raw_equal_bytes"] for r in meta["pairs"]),"of",len(packed))
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(packed),records=rows,helpers=helpers,
                 neighboring_pairs=[[u,u+80] for u in pairs])
    return {"bodies.bin":bytes(packed),"records.json":proof,"local.json":{"normal":meta}}


if __name__ == "__main__":
    main()
