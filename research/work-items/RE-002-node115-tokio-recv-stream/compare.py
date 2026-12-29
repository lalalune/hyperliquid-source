"""RE-002 #3929. Identify H2 RecvStream and FlowControl cleanup pairs on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
import re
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
            original = vt.get(HERE/name, "7af308562f5a8fb0e9109213197056ecd970fc856552927d2fc60597dde034f1")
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
        if args.build:
            (src/name).parent.mkdir(parents=True, exist_ok=True)
            (src/name).write_bytes(content)
        assert (src/name).read_bytes() == content
    if args.build:
        env = dict(os.environ, CARGO_TARGET_DIR=str(args.target_dir))
        subprocess.run(["cargo", "+1.95.0", "--config", "profile.release.package.h2.codegen-units=256",
                        "--config", "profile.release.package.hyper.codegen-units=64", "rustc",
                        "--bin", "hl_hf_probe", "--release", "--locked", "--offline", "-j2", "--",
                        "-Ccodegen-units=32", "-Csave-temps", "-Clink-arg=-Wl,-Map=hl_hf_probe.map"],
                       cwd=src, env=env, check=True)


def unwind(path):
    asm = subprocess.check_output(["objdump", "-d", "-j", ".plt", path], text=True)
    address, = re.findall(r"^([a-f0-9]+) <_Unwind_Resume@plt>:", asm, re.M)
    return int(address, 16)


def graph(exe, starts, resume):
    pairs, slots = {}, {}
    for u in starts:
        raw = exe.body(u)
        assert len(raw) == 108
        flow = field(raw, u, 90)
        assert flow not in pairs.values()
        pairs[u] = flow
        inner = exe.body(flow)
        assert len(inner) == 81
        a, b, c, d, e, f, g = [field(raw, u, p) for p in (8,17,42,71,79,98,104)]
        assert (c,e,resume) == (d,g,f)
        assert [field(inner, flow, p) for p in (9,34,63,71,77)] == [b,c,c,f,e]
        for role, value in (("clear",a), ("opaque",b), ("arc",c), ("panic",e)):
            assert slots.setdefault(role, value) == value
    methods = {k: v if k == "clear" else exe.rel[v] for k,v in slots.items()}
    assert {k:len(exe.body(v)) for k,v in methods.items()} == {"clear":682,"opaque":1469,"arc":175,"panic":20}
    panic = methods["panic"]
    msg = field(exe.body(panic), panic, 7)
    assert exe.read(exe.ro, msg, 36) == b"panic in a destructor during cleanup"
    return pairs, methods, slots


def identify(root):
    path = root/"release/hl_hf_probe"
    exe = vt.Image(path)
    starts = sorted(u for u, names in exe.names.items()
                    if any("ptr42drop_in_place$LT$h2..share..RecvStream$GT$" in n for n in names))
    assert len(starts) == 24
    pairs, methods, slots = graph(exe, starts, unwind(path))
    names = {v:k for k,v in methods.items()}
    names.update({v:"flow" for v in pairs.values()})
    names.update({v:"stream" for v in starts})
    positions, files, symbols = {}, set(), {}
    for line in (root/"src/hl_hf_probe.map").read_text(encoding="utf-8").splitlines():
        if ":(.text." not in line:
            continue
        v,lma,n,align,entry = line.split(maxsplit=4)
        u = int(v,16)
        if u not in names:
            continue
        assert u == int(lma,16) and len(exe.body(u)) == int(n,16)
        obj,section = entry.removesuffix(")").split(":(")
        obj = root/"release/deps"/Path(obj).name
        files.add(obj)
        key = obj.name, section
        assert key not in positions
        positions[key] = u
        for sym in exe.names[u]:
            assert symbols.setdefault(sym,names[u]) == names[u]
    assert len(positions) == len(names)
    objects, local = {}, []
    for o,b in vt.objects(files, symbols.get):
        u = positions[o["object"], o["section"]]
        assert o["symbol"] in exe.names[u] and names[u] == o["family"] and u not in objects
        linked = exe.body(u)
        assert vt.compare(b, linked, o["relocations"])["relocation_qualified"]
        objects[u] = (o,b)
        local.append(dict(address=u, linked_sha256=vt.digest(linked), compiler_sha256=vt.digest(b), **o))
    assert set(objects) == set(names)
    assert len({objects[u][0]["object"] for u in starts}) == len(starts)
    assert len({objects[u][0]["object_sha256"] for u in starts}) == len(starts)
    for u, v in pairs.items():
        w, flow = objects[u][0], objects[v][0]
        assert w["object"] == flow["object"]
        for o, offsets, roles in (
            (w, (8,17,42,71,79,90,98,104), ("clear","opaque","arc","arc","panic","flow","resume","panic")),
            (flow, (9,34,63,71,77), ("opaque","arc","arc","resume","panic")),
        ):
            for f, p, role in zip(o["relocations"], offsets, roles, strict=True):
                assert f["offset"] == p and f["width"] == 4 and f["addend"] == -4
                assert f["kind"] == (4 if role in ("clear","flow","resume") else 9)
                reference = f["symbol"].removeprefix(".text.")
                if role == "resume":
                    assert reference == "_Unwind_Resume"
                else:
                    assert reference in exe.names[v if role == "flow" else methods[role]]
    return exe, pairs, methods, objects, dict(executable_sha256=exe.sha, slots=slots, objects=local)


def collect(args):
    build(args)
    exe, pairs, methods, objects, local = identify(args.target_dir)
    local["pairs"] = []
    path = Path("artifacts/node/115/hl-node")
    target = vt.Image(path, vt.TARGET)
    # Require every literal byte, then independently check all eight destinations.
    first, code = objects[min(pairs)]
    fields = vt.bare(first["relocations"])
    sites = sorted(u for u, end in target.frames.items() if end-u == len(code)
                   and vt.compare(code, target.body(u), fields)["relocation_qualified"])
    assert len(sites) == len(pairs) == 24
    remote, helpers, slots = graph(target, sites, unwind(path))
    assert helpers == {"clear":0x1799710, "opaque":0x179ba40, "arc":0x179b6a0, "panic":0x1680cab}
    witness = {}
    for name, address in helpers.items():
        obj, child = objects[methods[name]]
        native = target.body(address)
        check = vt.compare(child, native, obj["relocations"])
        assert check["relocation_qualified"]
        witness[name] = dict(address=address, target_body_sha256=vt.digest(native), source_body_sha256=vt.digest(child),
                             comparison=check, relocations=vt.bare(obj["relocations"]))
        print(name, hex(address), check["raw_equal_bytes"], "of", len(child))

    prior = args.input_root/ITEMS/"RE-011-i3922-forwarder-response-drops"
    old = json.loads(vt.get(prior/"records.json", "0d9b512d407f0dc6d90d8ac7872ac12bc3788579c2dd4dde8c25a25d9dbc013b"))
    old_bytes = vt.get(prior/"bodies.bin", "cf6c61d8a154d0f3d3b051108fb15fb433e49bb08e5bbd8fe135fd009f57c96f")
    owner, = [r for r in old["records"] if r["start"] == 0x174def0]
    assert old_bytes[owner["source_offset"]:owner["source_offset"]+owner["size"]] == code
    assert owner["target_body_sha256"] == vt.digest(target.body(owner["start"]))
    assert owner["start"] in remote
    audit = args.input_root/ITEMS/"RE-001-node115-foundation-fde-twins/rule-h-component-before.json"
    retired = json.loads(vt.get(audit,"98a119a47fde32dc5ea3fa4eb06394c492c330c2b8b5a8ca998d43818e71b520"))
    failed = {int(r["start"],16):r for r in retired["retired"]
              if r["canonical"] == "node115-fp-i3922-forwarder-drop-174def0"}
    assert set(failed) == set(sites)-{owner["start"]}
    for u, r in failed.items():
        assert r["differing_sites"] == [f"+90:.text:{hex(remote[u])}/{hex(remote[owner['start']])}"]
    # The displaced FlowControl helper is a separate compiler section in each object.
    assert len({objects[u][1] for u in pairs.values()}) == 1
    for u,v in pairs.items():
        for other in pairs.values():
            assert (objects[u][0]["object"] == objects[other][0]["object"]) == (v == other)
    rows, packed = [], bytearray()
    # A bijection within one typed class. No CGU-order or layout inference.
    for i, (v,u) in enumerate(zip(sorted(pairs), sites, strict=True)):
        wrapper, raw = objects[v]
        flow, cleanup = objects[pairs[v]]
        assert raw == code and vt.bare(wrapper["relocations"]) == fields
        inner = target.body(remote[u])
        deps = vt.bare(flow["relocations"])
        flow_check = vt.compare(cleanup, inner, deps)
        assert flow_check["relocation_qualified"]
        native = target.body(u)
        check = vt.compare(raw,native,fields)
        linked = vt.compare(exe.body(v),native,fields)
        assert linked["relocation_qualified"] and not linked["raw_equal"] and not check["raw_equal"]
        local["pairs"].append(dict(ordinal=i, wrapper=v, flow=pairs[v], object=wrapper["object"],
                                   target=u, linked_comparison=linked))
        vt.negative_controls(raw, native, fields)
        if u == owner["start"]:
            print("Existing forwarder",hex(u),"retained without registration")
            continue
        rows.append(dict(id=f"node115-tokio-recv-stream-{u:x}", start=u, end=target.frames[u],
                         retired_alias=failed[u]["id"], source_ordinal=i, source_offset=len(packed),
                         source_body_sha256=vt.digest(raw),
                         target_body_sha256=vt.digest(native), relocations=fields, comparison=check,
                         flow=dict(address=remote[u], source_sha256=vt.digest(cleanup), target_sha256=vt.digest(inner),
                                   comparison=flow_check, relocations=deps)))
        packed.extend(raw)
    assert len(rows) == 23
    print("24 distinct object sections and 24 same-object FlowControl helpers in each graph")
    print("All 23 retired aliases differ at +90. Rejected 552 cross-object pairings.")
    print("Rejected 24 x 76 literal flips and 24 x 8 omitted fields")
    print(len(rows), "new wrappers", sum(r["comparison"]["raw_equal_bytes"] for r in rows), "raw of", len(packed),
          "with", 8*len(rows), "unresolved fields")
    proof = dict(target_sha256=target.sha, bodies_sha256=vt.digest(packed), records=rows, slots=slots, helpers=witness,
                 excluded_forwarder=dict(start=owner["start"], flow=remote[owner["start"]], sha256=owner["target_body_sha256"]))
    return {"bodies.bin":bytes(packed), "records.json":proof, "local.json":local}


if __name__ == "__main__":
    main()
