"""RE-002 #3929. Distinguish Hyper Body and H2 RecvStream responses on Linux x86-64 node #115."""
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
            original = vt.get(HERE/name, "6d4ec6741256230d24956b08790c95450f57afbe98a53aecf5e23d291dab4b5d")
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


PROFILES = {"normal": (64,64), "wide": (256,256), "cold": (64,3)}


def snapshot(root, name):
    out = root/name
    (out/"src").mkdir(parents=True)
    mapping = root/"src/hl_hf_probe.map"
    shutil.copyfile(mapping, out/"src/hl_hf_probe.map")
    deps = out/"release/deps"
    deps.mkdir(parents=True)
    shutil.copyfile(root/"release/hl_hf_probe", out/"release/hl_hf_probe")
    paths = {Path(line.split(maxsplit=4)[-1].split(":(")[0])
             for line in mapping.read_text(encoding="utf-8").splitlines() if ".rcgu.o:(.text." in line}
    assert paths and all(p.parent == root/"release/deps" for p in paths)
    for p in paths:
        shutil.copyfile(p, deps/p.name)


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
        for key,(hyper,app) in PROFILES.items():
            cfg = ["--config", "profile.release.package.h2.codegen-units=256",
                   "--config", f"profile.release.package.hyper.codegen-units={hyper}"]
            if key == "wide":
                cfg += ["--config", "profile.release.package.hl_hf_probe.codegen-units=256"]
            flags = [f"-Ccodegen-units={app}"]
            if key == "cold":
                flags.append("-Cllvm-args=-inline-cold-callsite-threshold=60")
            subprocess.run(["cargo", "+1.95.0", *cfg, "rustc", "--bin", "hl_hf_probe", "--release",
                            "--locked", "--offline", "-j2", "--", *flags, "-Csave-temps",
                            "-Clink-arg=-Wl,-Map=hl_hf_probe.map"], cwd=src, env=env, check=True)
            snapshot(args.target_dir, key)
            # Only unused temporary bitcode created here, never the measured ELF inputs.
            for bc in (args.target_dir/"release/deps").glob("hl_hf_probe-*.bc"):
                bc.unlink()


stream = module("stream", ITEMS/"RE-002-node115-tokio-recv-stream/compare.py",
                "e64346b4875c43c694cf336044a15fbd3e23056a18ebc0d64ce17e8a73e4bffe")

POSITIONS = (9,26,42,59,78,92,104,112,118,124)
ROLES = ("header","raw_table","allocator","payload","extensions","panic")


def allocator(root):
    obj, = (root/"release/build").glob("tikv-jemalloc-sys-*/out/build/src/jemalloc.pic.o")
    name = ".text._rjem_sdallocx"
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
        code = elf.get_section_by_name(name).data()
        reloc = elf.get_section_by_name(".rela"+name)
        assert elf.get_section(reloc["sh_info"]).name == name
        syms = elf.get_section(reloc["sh_link"])
        refs = []
        for record in reloc.iter_relocations():
            pos,kind = record["r_offset"],record["r_info_type"]
            assert record["r_addend"] == -4 and code[pos:pos+4] == bytes(4)
            f = dict(offset=pos, width=4, kind=kind, addend=-4,
                     symbol=syms.get_symbol(record["r_info_sym"]).name)
            if kind == 42:
                f["relaxation"] = "gotpcrelx-mov-lea"
            if kind == 22:
                f["relaxation"] = "gottpoff-ie-le"
            refs.append(f)
    assert [(r["offset"],r["kind"],r["symbol"]) for r in refs] == [
        (36,42,"_rjem_je_sz_size2index_tab"),(47,22,"_rjem_je_tsd_tls"),
        (58,42,"_rjem_je_sz_index2size_tab"),(161,4,"_rjem_je_sdallocx_default")]
    return dict(object=obj.name, family="allocator", section=name, symbol="_rjem_sdallocx",
                relocations=refs), code


def classify(name):
    if "ptr76drop_in_place$LT$http..response..Response$LT$hyper..body..body..Body$GT$$GT$" in name:
        return "Hyper"
    if "ptr74drop_in_place$LT$http..response..Response$LT$h2..share..RecvStream$GT$$GT$" in name:
        return "H2"


def edges(image, u, unwind):
    raw = image.body(u)
    assert len(raw) == 128
    h,m,f,b,ff,x,bb,w,p,pp = [field(raw,u,k) for k in POSITIONS]
    assert (f,b,unwind,p) == (ff,bb,w,pp)
    free,panic = image.rel[f],image.rel[p]
    msg = field(image.body(panic),panic,7)
    assert image.read(image.ro,msg,36) == b"panic in a destructor during cleanup"
    assert [field(image.body(x),x,k) for k in (13,36,63,71)] == [m,f,f,w]
    assert [field(image.body(m),m,k) for k in (220,293,353,361)] == [f,f,f,w]
    assert [field(image.body(h),h,k) for k in (35,71,167,209,229)] == [f,f,f,f,p]
    return h,m,free,b,x,panic


def shape(image, ds):
    return tuple(len(image.body(v)) for v in ds)


def payload(image, ds, unwind):
    h,m,f,b,x,p = ds
    raw = image.body(b)
    if len(raw) == 108:
        flows,methods,slots = stream.graph(image,[b],unwind)
        return dict(flow=flows[b], methods=methods)
    base = field(raw,b,17)
    offsets = [base+n-b for n in struct.unpack("<4i",image.read(image.ro,base,16))]
    assert offsets == [30,177,63,102]
    result = dict(jump_table=base, offsets=offsets)
    if len(raw) == 694:
        fields = {k:field(raw,b,k) for k in
                  (93,168,272,284,307,448,465,486,494,514,544,552,564,613,641,650,658,664,676,684,690)}
        for a,c in ((93,514),(168,613),(272,486),(307,641),(448,544),(465,676)):
            assert fields[a] == fields[c]
        assert image.rel[fields[168]] == f and fields[684] == unwind
        assert all(image.rel[fields[i]] == p for i in (494,552,658,664,690))
        receiver = fields[564]
        assert [field(image.body(receiver),receiver,q) for q in (8,38,72)] == [
            fields[284],fields[307],fields[307]]
        result.update(receiver=receiver, mpsc_drop=fields[284], mpsc_extent=len(image.body(fields[284])),
                      oneshot=fields[650], oneshot_extent=len(image.body(fields[650])))
    return result


def compiler(root, mode, alloc):
    folder = root/mode
    path = folder/"release/hl_hf_probe"
    exe = vt.Image(path)
    unwind = stream.unwind(path)
    roles = {v:classify(s) for v,ns in exe.names.items() for s in ns if classify(s) and len(exe.body(v))==128}
    assert len(roles) == (7 if mode == "cold" else 11)
    graph = {u:edges(exe,u,unwind) for u in sorted(roles)}
    for ds in graph.values():
        for v,k in zip(ds,ROLES,strict=True):
            assert roles.setdefault(v,k) == k
    symbols = {s:roles[u] for u in roles for s in exe.names[u]}
    positions,files,pieces = {},set(),{}
    for line in (folder/"src/hl_hf_probe.map").read_text(encoding="utf-8").splitlines():
        if ":(.text." not in line:
            continue
        v,lma,n,align,entry = line.split(maxsplit=4)
        u = int(v,16)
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
    details = {}
    for v,ds in graph.items():
        h,m,f,b,x,p = ds
        o = pieces[v][0]
        refs = o["relocations"]
        assert tuple(r["offset"] for r in refs) == POSITIONS
        assert [r["kind"] for r in refs] == [4,4,9,4,9,4,4,4,9,9]
        assert all(r["width"] == 4 and r["addend"] == -4 for r in refs)
        assert [r["symbol"].removeprefix(".text.") for r in refs] == [
            "_Unwind_Resume" if q == unwind else pieces[q][0]["symbol"] for q in (h,m,f,b,f,x,b,unwind,p,p)]
        assert all(pieces[q][0]["object"] == o["object"] for q in (h,b,x))
        assert len(exe.body(b)) == (694 if o["family"] == "Hyper" else 108)
        details[v] = payload(exe,ds,unwind)
    return exe, graph, pieces, details, dict(executable_sha256=exe.sha, objects=manifest, pairs=[])


def collect(args):
    build(args)
    alloc = allocator(args.target_dir)
    roots = {k:compiler(args.target_dir,k,alloc) for k in PROFILES}
    groups,local = {},{}
    for key,(exe,graph,pieces,details,meta) in roots.items():
        local[key] = meta
        for v,ds in graph.items():
            groups.setdefault(shape(exe,ds),[]).append((key,v))
    assert {k:len(g) for k,g in groups.items()} == {
        (318,365,165,694,75,20):25,(326,365,165,694,75,20):1,(318,365,165,108,75,20):3}
    path = Path("artifacts/node/115/hl-node")
    target = vt.Image(path,vt.TARGET)
    resume = stream.unwind(path)
    audit = args.input_root/ITEMS/"RE-001-node115-foundation-fde-twins/rule-h-component-before.json"
    old = json.loads(vt.get(audit,"98a119a47fde32dc5ea3fa4eb06394c492c330c2b8b5a8ca998d43818e71b520"))
    aliases = {int(r["start"],16):r for r in old["retired"]
               if r["canonical"]=="node115-fp-i3922-forwarder-drop-174f040"}
    assert len(aliases) == 18
    canonical = edges(target,0x174f040,resume)
    unique,helpers,rows,rejected,packed = set(),{},[],[],bytearray()
    for u,prior in sorted(aliases.items()):
        ds = edges(target,u,resume)
        assert ds != canonical and ds[2] == canonical[2] and ds[5] == canonical[5]
        assert ds[2] == 0x635de30 and ds[5] == 0x1680cab
        info = payload(target,ds,resume)
        dims = shape(target,ds)
        native = target.body(u)
        if dims not in groups:
            assert {0x15dfb80:651,0x2e89d20:526}[u] == dims[3]
            exe,graph,objs,_,_ = roots["normal"]
            v = next(q for q in graph if objs[q][0]["family"]=="Hyper")
            o,code = objs[v]
            q = vt.compare(code,native,o["relocations"])
            assert q["relocation_qualified"]
            rejected.append(dict(start=u, retired_alias=prior["id"], shape=dims, payload=ds[3],
                                 target_body_sha256=vt.digest(native), comparison=q,
                                 compiler_sha256=vt.digest(code), compiler_payload_size=len(exe.body(graph[v][3])),
                                 target_payload_sha256=vt.digest(target.body(ds[3])), analysis=info))
            print(hex(u),"withheld: payload",dims[3],"vs 694")
            continue

        def distance(item):
            key,v = item
            data = roots[key][3][v]
            return (sum(data.get(k) != info.get(k) for k in ("mpsc_extent","oneshot_extent")),
                    abs(data.get("mpsc_extent",0)-info.get("mpsc_extent",0)))

        choices = groups[dims]
        role,v = min(choices,key=distance)
        choices.remove((role,v))
        exe,graph,objs,details,meta = roots[role]
        obj,code = objs[v]
        key = obj["object_sha256"],obj["section"]
        assert key not in unique
        unique.add(key)
        rel = vt.bare(obj["relocations"])
        check = vt.compare(code,native,rel)
        linked = vt.compare(exe.body(v),native,rel)
        assert check["relocation_qualified"] and not check["raw_equal"]
        assert linked["relocation_qualified"] and not linked["raw_equal"]
        vt.negative_controls(code,native,rel)
        for dest,src in zip(ds,graph[v],strict=True):
            child,b = objs[src]
            n = target.body(dest)
            fields = child["relocations"] if child["family"]=="allocator" else vt.bare(child["relocations"])
            checked = vt.compare(b,n,fields)
            assert checked["relocation_qualified"]
            result = dict(size=len(b), role=child["family"], source_sha256=vt.digest(b),
                          target_sha256=vt.digest(n), relocations=fields, comparison=checked)
            assert helpers.setdefault(hex(dest),result) == result
        mismatch = {k:[details[v][k],info[k]] for k in ("mpsc_extent","oneshot_extent")
                    if details[v].get(k) != info.get(k)}
        meta["pairs"].append(dict(wrapper=v, target=u, object=obj["object"], callees=graph[v],
                                  payload=details[v], linked_comparison=linked))
        print(hex(u),obj["family"],role,dims,check["raw_equal_bytes"],"of 128","second-level differences",mismatch)
        rows.append(dict(id=f"node115-tokio-http-pairs-{u:x}", start=u, end=target.frames[u],
                         retired_alias=prior["id"], compiler_family=obj["family"], compiler_root=role, callees=ds,
                         source_offset=len(packed), source_body_sha256=vt.digest(code),
                         target_body_sha256=vt.digest(native), comparison=check, relocations=rel,
                         payload=info, second_level_extent_differences=mismatch))
        packed.extend(code)
    assert len(rows)==len(unique)==16 and len(rejected)==2
    assert sorted(len(g) for g in groups.values()) == [0,0,13]
    print("Rejected 16 x 88 literal flips and 16 x 10 omitted fields")
    print("16 independent sections",sum(r["comparison"]["raw_equal_bytes"] for r in rows),
          "raw of",len(packed),"160 unresolved fields")
    print("Linked raw bytes",sum(p["linked_comparison"]["raw_equal_bytes"] for m in local.values() for p in m["pairs"]))
    proof = dict(target_sha256=target.sha,bodies_sha256=vt.digest(packed),records=rows,
                 helpers=helpers,withheld=rejected)
    return {"bodies.bin":bytes(packed),"records.json":proof,"local.json":local}


if __name__ == "__main__":
    main()
