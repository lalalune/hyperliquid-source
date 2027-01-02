"""RE-002 #3929. Rebuild Hyper Body cleanup and test its jump table on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import shutil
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
            original = vt.get(HERE/name, "3b852a6d57f50fd8de394d82efcbbed3ecfdbfdd054f3c23c2615bf6ec2724a4")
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



def classify(symbol):
    if "ptr44drop_in_place$LT$hyper..body..body..Body$GT$" in symbol:
        return "Body"
    if "9drop_slow17" in symbol and "alloc4sync16Arc" in symbol:
        return "Arc"
    if "ptr129drop_in_place$LT$futures_channel..mpsc..Receiver$LT$core..result..Result$LT$bytes..bytes..Bytes$C$hyper..error..Error" in symbol:
        return "Receiver"
    return None


def inspect(root):
    release = root/"target/release"
    exe = vt.Image(release/"hl_body_probe")
    name, = [f.name for f in sorted((release/"deps").glob("hl_body_probe-????????????????"))
             if vt.digest(f.read_bytes()) == exe.sha]
    objects = vt.objects(sorted((release/"deps").glob(name+".*.rcgu.o")), classify)
    (obj, code), = [(o, b) for o, b in objects if o["family"] == "Body"]
    v, = [v for v, names in exe.names.items() if obj["symbol"] in names]
    linked = exe.body(v)
    fields = vt.bare(obj["relocations"])
    assert len(code) == len(linked) == 526
    assert [f["offset"] for f in fields] == [
        17,84,93,168,272,284,307,316,336,357,365,382,396,445,473,482,490,496,508,516,522]
    assert vt.compare(code, linked, fields)["relocation_qualified"]
    return exe, v, obj, code, objects


def table(image, u):
    address = field(image.body(u), u, 17)
    jumps = struct.unpack("<4i", image.read(image.ro, address, 16))
    offsets = [address+n-u for n in jumps]
    assert offsets == [30,177,63,102]
    return dict(location=address, case_offsets=offsets)


def operands(image, u):
    body = image.body(u)
    refs = {pos: field(body, u, pos) for pos in (84,93,272,284,307,316,336,357,382,396,473,482,508)}
    for a, b in ((93,382),(272,357),(307,473),(316,482),(336,508)):
        assert refs[a] == refs[b]
    receiver = image.body(refs[396])
    assert field(receiver, refs[396], 8) == refs[284]
    for p in (38,72):
        assert field(receiver, refs[396], p) == refs[307]
    return refs


def collect(args):
    root = args.target_dir
    pins = {
        "Cargo.lock": "9aa1e284bcc31a9668ca853e9bfe659c4116a4746c21593681cf3581c263160a",
        "Cargo.toml": "6602cf1d0fffb3a78c38a80b1cd0cb354ca560b2b5988a24427f48f150459a98",
        "src/main.rs": "ce8d80def2d21e588bc0e86d067ca24ac3f4986c13b3bb9d33a6df34fd464069",
    }
    for rel, pin in pins.items():
        vt.get(HERE/"harness"/rel, pin)
    if args.build:
        shutil.copytree(HERE/"harness", root)
        env = dict(os.environ, CARGO_TARGET_DIR=str(root/"target"))
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "-j2", "--",
                        "-C", "save-temps", "-C", "codegen-units=3", "-Cllvm-args=-inline-cold-callsite-threshold=60"],
                       cwd=root, env=env, check=True)
    for rel, pin in pins.items():
        vt.get(root/rel, pin)

    exe, v, obj, code, objects = inspect(root)
    fields = vt.bare(obj["relocations"])
    u = 0x2e89980
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    native = target.body(u)
    packet = args.input_root/ITEMS/"RE-002-i3929-harness-same-extent-wave2"
    doc = json.loads(vt.get(packet/"census.json", "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2"))
    old = vt.get(packet/"bodies.bin", "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0")
    prior, = [r for r in doc["records"] if r["start"] == u]
    assert prior["target_body_sha256"] == vt.digest(native) and target.frames[u] == prior["end"]
    pos = prior["source_offset"]
    control = old[pos:pos+len(native)]
    assert vt.digest(control) == prior["source_body_sha256"] and fields == prior["relocations"]
    assert [i for i, (a, b) in enumerate(zip(control, code, strict=True)) if a != b] == list(range(244,250))
    assert control[244:250].hex() == "31d248875128" and code[244:250].hex() == "f048836128fd"
    before, current, linked = [vt.compare(b, native, fields) for b in (control, code, exe.body(v))]
    assert before["raw_equal_bytes"] == prior["raw_equal_bytes"] == 446
    assert before["non_relocation_difference_offsets"] == list(range(244,250))
    assert current["raw_equal_bytes"] == 452
    assert all(q["relocation_qualified"] and not q["raw_equal"] for q in (current, linked))
    vt.negative_controls(code, native, fields)

    local = dict(executable_sha256=exe.sha, object=obj, linked_address=v, linked_comparison=linked,
                 linked_sha256=vt.digest(exe.body(v)), jump_table=table(exe, v), callees={})
    actual = table(target, u)
    compiled = operands(exe, v)
    measured = operands(target, u)
    children = {}
    print("Body", hex(u), "446 to 452 raw bytes of 526. Remaining 21 fields unresolved.")
    print("Jump table", actual["case_offsets"], "local link raw", linked["raw_equal_bytes"])
    for p, role, sizes in (
        (84, "Arc", (111,111)), (272, "Arc", (107,107)), (307, "Arc", (337,337)),
        (396, "Receiver", (90,90)), (93, "RecvStream", (109,108)),
        (284, "Receiver$LT$T$GT$", (1357,735)), (316, "oneshot", (187,196)), (336, "Extra", (231,235)),
    ):
        place = compiled[p]
        dest = measured[p]
        expected, = [f for f in obj["relocations"] if f["offset"] == p]
        if role == "Arc":
            assert expected["kind"] == 9
            place = exe.rel[place]
            dest = target.rel[dest]
        else:
            assert expected["kind"] == 4
        symbol = expected["symbol"].removeprefix(".text.")
        assert role in symbol and symbol in exe.names[place]
        left, right = exe.body(place), target.body(dest)
        assert (len(left), len(right)) == sizes
        local["callees"][p] = dict(location=place, symbols=exe.names[place], body_sha256=vt.digest(left))
        child = dict(role=role, address=dest, local_size=len(left), target_size=len(right), target_sha256=vt.digest(right))
        if len(left) == len(right):
            (entry, b), = [(o, b) for o, b in objects if o["symbol"] == symbol]
            assert vt.compare(b, left, entry["relocations"])["relocation_qualified"]
            check = vt.compare(b, right, entry["relocations"])
            assert check["relocation_qualified"]
            local["callees"][p]["object"] = entry
            child.update(source_sha256=vt.digest(b), comparison=check)
            print(hex(dest), role, check["raw_equal_bytes"], "/", len(right), "control only")
        else:
            print(hex(dest), role, "extent mismatch", *sizes)
        children[p] = child
    print("Rejected historical +244..249, 442 literal flips and 21 omitted fields")
    record = dict(id=prior["id"], start=u, end=target.frames[u], length=len(code), source_offset=0,
                  prior_source_sha256=vt.digest(control), source_body_sha256=vt.digest(code),
                  target_body_sha256=vt.digest(native), prior_comparison=before, comparison=current,
                  relocations=fields, jump_table=actual, callees=children)
    proof = dict(target_sha256=vt.TARGET, bodies_sha256=vt.digest(code), records=[record])
    return {"bodies.bin": code, "records.json": proof, "local.json": local}


if __name__ == "__main__":
    main()
