"""RE-002 #3929. Check linked send-request Map drop on Linux x86-64 node #115."""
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
            original = vt.get(HERE/name, "cff754b78869108fd0ce93a29b32009aa793439dd04074cace24cfbd23b7b879")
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


stream = module("stream_results", ITEMS/"RE-002-node115-tokio-result-streams/compare.py",
                "efa37e0dabb6aa0f1a719c74d603c5ce19735c2849bf31262e28330a22dfe366")

SLOTS = (0x3b6e28,0x3b6e88)
ROLES = {
    0x1d8050:"map",0x1d44f0:"linked_pooled",0x1b6a80:"alternate_pooled",0x1d8060:"prior_map",
    0x2437d0:"poll_a",0x243700:"poll_b",0x1fcdd0:"map_poll",
}


def compiler(root):
    folder = root/"medium"
    exe = vt.Image(folder/"release/hl_hf_probe")
    symbols = {s:k for u,k in ROLES.items() for s in exe.names[u]}
    positions,files = {},set()
    for line in (folder/"src/hl_hf_probe.map").read_text(encoding="utf-8").splitlines():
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
    o,code = pieces[0x1d8050]
    names = exe.names[0x1d8050]
    assert len(names)==2 and all("futures_util..future..future..Map" in n and "send_request" in n for n in names)
    assert sum("HttpsConnector" in n for n in names)==1
    child = pieces[0x1d44f0][0]
    assert child["object"]==o["object"]
    assert child["symbol"].split(".llvm.")[0]==pieces[0x1b6a80][0]["symbol"].split(".llvm.")[0]
    assert "hyper..client..pool..Pooled" in child["symbol"]
    assert o["relocations"]==[dict(offset=6,width=4,kind=4,addend=-4,symbol=child["symbol"])]
    for u in (0x2437d0,0x243700):
        assert "futures_util..future..future..Map" in pieces[u][0]["symbol"]
        r, = pieces[u][0]["relocations"]
        assert r["offset"]==1 and r["symbol"].removeprefix(".text.") in exe.names[0x1fcdd0]
    return exe,pieces,manifest


def inspect(image, table, unwind):
    d,prev,poll = image.rel[table],image.rel[table-32],image.rel[table+24]
    for pos,size in ((table-32,120),(table,112)):
        assert struct.unpack("<QQ",image.read(image.dr,pos+8,16))==(size,8)
    b = image.body(d)
    assert len(b)==11 and len(image.body(prev))==233 and len(image.body(poll))==5
    child = field(b,d,6)
    q = field(image.body(poll),poll,1)
    t = image.body(q)
    assert len(t)==254 and t[5:9]==b[:4]
    assert field(t,q,244)==unwind
    dims = {}
    for offset,n in ((32,274),(57,194),(95,238),(107,196),(140,18),(165,52),(181,19),
                     (206,18),(223,196),(236,196),(250,20)):
        slot = field(t,q,offset)
        addr = image.rel.get(slot,slot)
        assert len(image.body(addr))==n
        dims[offset] = addr
    assert dims[140]==dims[206] and dims[223]==dims[236]
    locs = []
    for p,message,suffix,line,col in (
        (122,b"Map must not be polled after it returned `Poll::Ready`","src/future/future/map.rs",62,17),
        (147,b"not dropped","src/client/pool.rs",507,29),
        (188,b"internal error: entered unreachable code","src/future/future/map.rs",58,49),
    ):
        literal = field(t,q,p)
        assert image.read(image.ro,literal,len(message))==message
        source = field(t,q,p+7)
        size,a,c = struct.unpack("<QII",image.read(image.dr,source+8,16))
        path = image.read(image.ro,image.rel[source],size).decode("ascii")
        assert path.endswith(suffix) and (a,c)==(line,col)
        if image.sha==vt.TARGET:
            suffix = ("z_forks/hyper-fork/" if line==507 else "z_vendor/futures-util/")+suffix
            assert path.endswith(suffix)
        else:
            assert ("hyper-0.14.16/" if line==507 else "futures-util-0.3.31/")+suffix in path
        locs.append(dict(literal=literal,source_record=source,suffix=suffix,line=a,column=c))
    return dict(table=table,drop=d,prior=prev,poll=poll,pooled=child,inner=q,poll_methods=dims,locations=locs)


def pooled(image,u,unwind):
    b = image.body(u)
    assert len(b)==238
    offsets = (9,18,61,119,144,171,193,201,220,228,234)
    refs = [field(b,u,k) for k in offsets]
    resolved = [image.rel.get(q,q) for q in refs]
    a,c,f,g,h,p,z,s,x,w,t = resolved
    assert f==g==h and c==z and p==t and w==unwind
    assert [len(image.body(v)) for v in (a,c,f,p,s,x)]==[1335,213,165,20,136,30]
    return resolved


def collect(args):
    stream.build(args)
    exe,objs,manifest = compiler(args.target_dir)
    path = Path("artifacts/node/115/hl-node")
    target = vt.Image(path,vt.TARGET)
    unwind = stream.http.stream.unwind(path)
    local_unwind = stream.http.stream.unwind(args.target_dir/"medium/release/hl_hf_probe")
    native = inspect(target,0x640e0c8,unwind)
    local = [inspect(exe,p,local_unwind) for p in SLOTS]
    u,v = native["drop"],0x1d8050
    assert u==0x1732e10 and all(q["drop"]==v and q["inner"]==0x1fcdd0 for q in local)
    assert {q["poll"] for q in local}=={0x2437d0,0x243700}
    assert {q["pooled"] for q in local}=={0x1d44f0}
    mismatch = dict(compiler_extent=len(exe.body(0x1d44f0)),target_extent=len(target.body(native["pooled"])),
                    local_sha256=vt.digest(exe.body(0x1d44f0)),target_sha256=vt.digest(target.body(native["pooled"])))
    assert (mismatch["compiler_extent"],mismatch["target_extent"])==(243,238)
    prior = field(target.body(native["pooled"]),native["pooled"],18)
    other = field(exe.body(0x1d44f0),0x1d44f0,18)
    assert len(target.body(prior))==213 and len(exe.body(other))==188
    mismatch["inner_extents"] = [188,213]
    print("Reached Pooled extent 243 vs 238 and nested 188 vs 213, withheld")
    helpers = {}
    for c,d in ((0x1b6a80,native["pooled"]),(0x1d8060,native["prior"]),(0x1fcdd0,native["inner"]),
                (0x2437d0,native["poll"]),(0x243700,native["poll"])):
        obj,code = objs[c]
        fields = vt.bare(obj["relocations"])
        dst = target.body(d)
        check = vt.compare(code,dst,fields)
        print("support",hex(d),ROLES[c],check["raw_equal_bytes"],"of",len(dst),check["non_relocation_difference_offsets"][:6])
        assert check["relocation_qualified"]
        helpers[ROLES[c]] = dict(start=d,end=target.frames[d],source_sha256=vt.digest(code),target_sha256=vt.digest(dst),
                                  comparison=check,relocations=fields)
    native["pooled_support"] = pooled(target,native["pooled"],unwind)
    alternate = pooled(exe,0x1b6a80,local_unwind)
    obj,code = objs[v]
    linked,dst = exe.body(v),target.body(u)
    fields = vt.bare(obj["relocations"])
    before = vt.compare(code,dst,fields)
    check = vt.compare(linked,dst,[])
    assert before["relocation_qualified"] and not before["raw_equal"]
    assert check["raw_equal"] and linked==dst
    vt.negative_controls(code,dst,fields)
    vt.negative_controls(linked,dst,[])
    row = dict(id=f"node115-tokio-map-send-raw-{u:x}",start=u,end=target.frames[u],role="map",source_offset=0,
               source_body_sha256=vt.digest(linked),target_body_sha256=vt.digest(dst),compiler_sha256=vt.digest(code),
               compiler_relocations=fields,unlinked=before,comparison=check)
    print(hex(u),"raw object",before["raw_equal_bytes"],"of 11, linked 11 of 11")
    print("Rejected 11 linked byte flips and omitted compiler field")
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(linked),compiler_sha256=vt.digest(code),
                 records=[row],helpers=helpers,references=native,linked_child_mismatch=mismatch)
    meta = dict(executable_sha256=exe.sha,objects=manifest,tables=local,alternate_pooled=alternate)
    return {"bodies.bin":linked,"unlinked.bin":code,"records.json":proof,"local.json":meta}


if __name__ == "__main__":
    main()
