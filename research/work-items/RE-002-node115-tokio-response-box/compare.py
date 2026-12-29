"""RE-002 #3929. Resolve the remaining 651-byte Hyper Body edge on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
import re
import shutil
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
            original = vt.get(HERE/name, "326646b2c5f123d9f83bb5085eeafcc4b1142ea22bbb51130af6fda4f02ed157")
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


def build(args):
    src = args.target_dir/"src"
    for name, expected in {
        "Cargo.toml": "1166b2bbcda7c0aa3e349f2aaf31445868ecead931d3425ff8ae00fc6c02ccb5",
        "src/lib.rs": "f1c3974acc6482c328c437d76c1a0a670ed078350c8740529b232ab99bcb45f0",
        "src/main.rs": "9a8b2c6d706d5bd028ce2349cf5c805ea6a9b37911b88aa2358e0dd3cf63c661",
        "Cargo.lock": "63feecfa127fb47a43ce8548ca0b28b712be8284254b6346807c701e80036880",
    }.items():
        original = (ITEMS/"RE-002-node115-tokio-bounded-send" if name == "Cargo.lock" else
                    args.input_root/ITEMS/"RE-002-i3929-hyper-fork-tracing-log-census/harness")
        content = vt.get(original/name, expected)
        if name == "Cargo.toml":
            content = content.replace(b'"tcp", "runtime"', b'"tcp", "runtime", "stream"').replace(
                b'tikv-jemallocator = "=0.6.0"',
                b'tikv-jemallocator = { version = "=0.6.0", features = ["stats", "profiling"] }')
            assert vt.digest(content) == "caf64de2ccba84da4a8a8370609b9ae78ad5bf6bdb8a0590e77d860fa6ba5e97"
        if args.build:
            (src/name).parent.mkdir(parents=True, exist_ok=True)
            (src/name).write_bytes(content)
        assert (src/name).read_bytes() == content
    if args.build:
        env = dict(os.environ, CARGO_TARGET_DIR=str(args.target_dir))
        version = subprocess.check_output([env["CC"],"--version"],text=True).splitlines()[0]
        assert version == "x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"
        subprocess.run(["cargo", "+1.95.0", "--config", "profile.release.package.h2.codegen-units=256",
                        "--config", "profile.release.package.hyper.codegen-units=64", "rustc",
                        "--bin", "hl_hf_probe", "--release", "--locked", "--offline", "-j2", "--",
                        "-Ccodegen-units=3", "-Csave-temps", "-Clink-arg=-Wl,-Map=hl_hf_probe.map"],
                       cwd=src, env=env, check=True)
        http.snapshot(args.target_dir,"small")


def downstream(image, ds, unwind):
    h,m,f,b,x,p = ds
    raw = image.body(b)
    assert len(raw) == 651
    fields = {k:field(raw,b,k) for k in
              (93,168,272,284,307,448,465,486,494,511,534,542,554,570,598,607,615,621,633,641,647)}
    for a,c in ((93,511),(272,486),(307,598),(448,534),(465,633)):
        assert fields[a] == fields[c]
    assert image.rel[fields[168]] == f and fields[641] == unwind
    assert all(image.rel[fields[i]] == p for i in (494,542,615,621,647))
    receiver = fields[554]
    assert [field(image.body(receiver),receiver,q) for q in (8,38,72)] == [
        fields[284],fields[307],fields[307]]
    assert len(image.body(fields[570])) == 43
    assert len(image.body(fields[607])) == 187
    return dict(mpsc=fields[284],mpsc_extent=len(image.body(fields[284])),box_drop=fields[570],
                oneshot=fields[607],receiver=receiver,recv_stream=fields[93])


def compiler(root):
    folder = root/"small"
    path = folder/"release/hl_hf_probe"
    exe = vt.Image(path)
    unwind = http.stream.unwind(path)
    candidates = [q for q,ns in exe.names.items() if any(http.classify(n) == "Hyper" for n in ns)
                  and len(exe.body(q))==128]
    v, = [q for q in candidates if len(exe.body(http.edges(exe,q,unwind)[3]))==651]
    ds = http.edges(exe,v,unwind)
    assert http.shape(exe,ds) == (318,365,165,651,75,20)
    detail = downstream(exe,ds,unwind)
    detail.update(http.payload(exe,ds,unwind))
    roles = {v:"Hyper",**dict(zip(ds,http.ROLES,strict=True)),
             detail["box_drop"]:"box",detail["mpsc"]:"mpsc"}
    alloc = http.allocator(root)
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
    h,m,f,b,x,p = ds
    o = pieces[v][0]
    fields = o["relocations"]
    assert tuple(r["offset"] for r in fields)==http.POSITIONS
    assert [r["kind"] for r in fields]==[4,4,9,4,9,4,4,4,9,9]
    assert all(r["width"]==4 and r["addend"]==-4 for r in fields)
    assert [r["symbol"].removeprefix(".text.") for r in fields]==[
        "_Unwind_Resume" if q==unwind else pieces[q][0]["symbol"] for q in (h,m,f,b,f,x,b,unwind,p,p)]
    assert all(pieces[q][0]["object"]==o["object"] for q in (h,b,x))
    refs = {r["offset"]:r["symbol"].removeprefix(".text.") for r in pieces[b][0]["relocations"]}
    assert refs[284]==pieces[detail["mpsc"]][0]["symbol"]
    assert refs[570]==pieces[detail["box_drop"]][0]["symbol"]
    return exe,v,ds,pieces,detail,dict(executable_sha256=exe.sha,objects=manifest,pairs=[])


def collect(args):
    build(args)
    exe,v,edges,objs,detail,meta = compiler(args.target_dir)
    path = Path("artifacts/node/115/hl-node")
    target = vt.Image(path,vt.TARGET)
    packet = ITEMS/"RE-002-node115-tokio-http-pairs"
    previous = json.loads(vt.get(packet/"records.json",
                               "070d95f73b6f7461f7c2e8308a5ffe90d47fc999f72fe57fe3888ff05d47ae42"))
    old,other = previous["withheld"]
    assert old["start"]==0x15dfb80 and other["start"]==0x2e89d20
    u = old["start"]
    unwind = http.stream.unwind(path)
    ds = http.edges(target,u,unwind)
    assert ds[3]==old["payload"]==0x15dd730 and old["compiler_payload_size"]==694
    assert http.shape(exe,edges)==http.shape(target,ds)==tuple(old["shape"])
    actual = downstream(target,ds,unwind)
    actual.update(http.payload(target,ds,unwind))
    assert actual["mpsc_extent"]==1357 and detail["mpsc_extent"]==1516
    assert actual["mpsc"]==0x15e7b80 and actual["box_drop"]==0x15e7650
    assert actual["offsets"]==detail["offsets"]
    assert len(target.body(http.edges(target,other["start"],unwind)[3]))==526
    print("Retain both previous 694-byte controls and the 526-byte exclusion at 0x2e89d20")
    obj,code = objs[v]
    native = target.body(u)
    assert vt.digest(native)==old["target_body_sha256"]
    rel = vt.bare(obj["relocations"])
    check = vt.compare(code,native,rel)
    linked = vt.compare(exe.body(v),native,rel)
    assert check["relocation_qualified"] and not check["raw_equal"]
    assert linked["relocation_qualified"] and not linked["raw_equal"]
    vt.negative_controls(code,native,rel)
    print("Rejected 88 literal flips and ten omitted fields")
    print(hex(u),"raw",check["raw_equal_bytes"],"of 128, linked",linked["raw_equal_bytes"],"of 128")
    helpers = {}
    for dest,src in zip((*ds,actual["box_drop"]),(*edges,detail["box_drop"]),strict=True):
        o,b = objs[src]
        n = target.body(dest)
        fields = o["relocations"] if o["family"]=="allocator" else vt.bare(o["relocations"])
        q = vt.compare(b,n,fields)
        assert q["relocation_qualified"]
        helpers[hex(dest)] = dict(size=len(b),role=o["family"],source_sha256=vt.digest(b),
                                  target_sha256=vt.digest(n),relocations=fields,comparison=q)
        print(hex(dest),o["family"],q["raw_equal_bytes"],"of",len(b))
    print("Second-level MPSC at 0x15e7b80 remains 1357 bytes vs 1516 locally")
    mpsc,b = objs[detail["mpsc"]]
    refs = vt.bare(mpsc["relocations"])
    other_sites = [r for r in previous["records"] if r["second_level_extent_differences"]]
    assert len(other_sites)==4
    others = {r["payload"]["mpsc_drop"] for r in other_sites}
    assert others == {0x1714e50}
    dest, = others
    n = target.body(dest)
    q = vt.compare(b,n,refs)
    assert q["relocation_qualified"] and not q["raw_equal"] and len(b)==1516
    print("Separate 0x1714e50 comparison",q["raw_equal_bytes"],len(b),q["non_relocation_difference_offsets"][:10])
    second = dict(target=dest,source_sha256=vt.digest(b),target_sha256=vt.digest(n),relocations=refs,
                  comparison=q,other_wrappers=[r["start"] for r in other_sites])
    meta["pairs"].append(dict(wrapper=v,target=u,object=obj["object"],callees=edges,payload=detail,
                              linked_comparison=linked))
    row = dict(id="node115-tokio-response-box-15dfb80",start=u,end=target.frames[u],
               retired_alias=old["retired_alias"],compiler_family=obj["family"],compiler_root="small",callees=ds,
               source_offset=0,source_body_sha256=vt.digest(code),target_body_sha256=vt.digest(native),
               comparison=check,relocations=rel,payload=actual,second_level_extent_differences={"mpsc_extent":[1516,1357]})
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(code),records=[row],
                 helpers=helpers,earlier_negative=old,withheld=[other],separate_mpsc=second)
    return {"bodies.bin":code,"records.json":proof,"local.json":{"small":meta}}


if __name__ == "__main__":
    main()
