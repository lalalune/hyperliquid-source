"""RE-002 #3929. Distinguish Never receiver cleanup from Result receiver cleanup on Linux x86-64 node #115."""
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
            original = vt.get(HERE/name, "dbbc8e58825373f6582c4e30461f44c60d16ee153b6c41be595bcbdc10511532")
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
pack = ITEMS/"RE-002-node115-tokio-channel-pairs"
channel = module("channel", pack/"compare.py",
                 "01b40f2e8f75fddb57729f04886cadae780f7bbcf15a9e24e49a395b79b83aa6")


def compiler(folder):
    path = folder/"release/hl_hf_probe"
    exe = vt.Image(path)
    v, = [q for q,ns in exe.names.items() if any(channel.classify(s) == "never" for s in ns)]
    ds = channel.edges(exe,v,http.stream.unwind(path))
    roles = dict(zip((v,*ds),("never","drop","arc","panic"),strict=True))
    positions,files = {},set()
    for line in (folder/"src/hl_hf_probe.map").read_text(encoding="utf-8").splitlines():
        if ":(.text." not in line:
            continue
        loc,lma,size,align,entry = line.split(maxsplit=4)
        q = int(loc,16)
        if q not in roles:
            continue
        assert q == int(lma,16) and len(exe.body(q)) == int(size,16)
        obj,section = entry.removesuffix(")").split(":(")
        file = folder/"release/deps"/Path(obj).name
        files.add(file)
        key = file.name,section
        assert key not in positions
        positions[key] = q
    symbols = {s:k for u,k in roles.items() for s in exe.names[u]}
    pieces,manifest = {},[]
    for o,b in vt.objects(files,symbols.get):
        key = o["object"],o["section"]
        if key not in positions:
            continue
        u = positions[key]
        assert u not in pieces and o["family"] == roles[u] and o["symbol"] in exe.names[u]
        assert vt.compare(b,exe.body(u),o["relocations"])["relocation_qualified"]
        pieces[u] = o,b
        manifest.append(dict(address=u,compiler_sha256=vt.digest(b),linked_sha256=vt.digest(exe.body(u)),**o))
    assert set(roles) == set(pieces)
    d,a,p = ds
    refs = pieces[v][0]["relocations"]
    assert [f["offset"] for f in refs] == [8,38,72,80,86]
    assert [f["kind"] for f in refs] == [4,9,9,4,9]
    assert all(f["width"] == 4 and f["addend"] == -4 for f in refs)
    assert [f["symbol"].removeprefix(".text.") for f in refs] == [
        pieces[d][0]["symbol"],pieces[a][0]["symbol"],pieces[a][0]["symbol"],
        "_Unwind_Resume",pieces[p][0]["symbol"]]
    return exe,v,ds,pieces,dict(executable_sha256=exe.sha,objects=manifest,pairs=[])


def collect(args):
    http.build(args)
    path = Path("artifacts/node/115/hl-node")
    target = vt.Image(path,vt.TARGET)
    u = 0x16f49a0
    ds = channel.edges(target,u,http.stream.unwind(path))
    assert ds == (0x1714b80,0x15c2db0,0x1680cab)
    old, = json.loads(vt.get(pack/"records.json",
                            "342df6db4295796bc208e69e07a903194028728fd4d7c5f609735c5da7f75513"))["withheld"]
    native = target.body(u)
    assert old["start"] == u and old["target_body_sha256"] == vt.digest(native) and old["nearest_drop"] == 709
    prior = args.input_root/ITEMS/"RE-002-i3929-harness-same-extent-census"
    body = vt.get(prior/"bodies.bin","01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3")
    previous = body[66538:66538+712]
    assert vt.digest(previous) == "ba0589393ecc91424316d0ad5ecafc2074c2f3ec9db4a38ce150d1958dfce67b"
    controls,local,helpers = [],{},{}
    for key in ("normal","wide","cold"):
        exe,v,edges,objs,meta = compiler(args.target_dir/key)
        local[key] = meta
        obj,code = objs[v]
        rel = vt.bare(obj["relocations"])
        check = vt.compare(code,native,rel)
        linked = vt.compare(exe.body(v),native,rel)
        assert check == old["comparison"] and vt.digest(code)==old["compiler_sha256"]
        assert check["relocation_qualified"] and not check["raw_equal"]
        assert linked["relocation_qualified"] and not linked["raw_equal"]
        meta["pairs"].append(dict(wrapper=v,target=u,object=obj["object"],callees=edges,linked_comparison=linked))
        child = objs[edges[0]][1]
        if key != "cold":
            assert len(child)==709 and len(target.body(ds[0]))==712
            controls.append(dict(profile=key,compiler_sha256=vt.digest(child),size=len(child),expected=712,
                                 wrapper_comparison=check))
            print(key,"reject 709-byte Drop despite matching wrapper literals")
            continue
        assert child == previous
        print("cold 712-byte Drop agrees with the previous published-crate candidate")
        for dest,source in zip(ds,edges,strict=True):
            o,b = objs[source]
            n = target.body(dest)
            q = vt.compare(b,n,o["relocations"])
            assert q["relocation_qualified"]
            helpers[hex(dest)] = dict(size=len(b),role=o["family"],source_sha256=vt.digest(b),
                                      target_sha256=vt.digest(n),relocations=vt.bare(o["relocations"]),comparison=q)
            print(hex(dest),o["family"],q["raw_equal_bytes"],"of",len(b))
        vt.negative_controls(code,native,rel)
        print("Rejected all 70 literal flips and five deleted fields")
        print(hex(u),"raw",check["raw_equal_bytes"],"of 90, linked",linked["raw_equal_bytes"],"of 90")
        row = dict(id="node115-tokio-never-receiver-16f49a0",start=u,end=target.frames[u],
                   retired_alias=old["retired_alias"],compiler_family="never",compiler_root=key,callees=ds,
                   source_offset=0,source_body_sha256=vt.digest(code),target_body_sha256=vt.digest(native),
                   comparison=check,relocations=rel)
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(code),records=[row],
                 helpers=helpers,controls=controls,earlier_negative=old)
    return {"bodies.bin":code,"records.json":proof,"local.json":local}


if __name__ == "__main__":
    main()
