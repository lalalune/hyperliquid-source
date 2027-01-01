"""RE-002 #3929. Verify the Hyper 0.14.16 bounded sender on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tomllib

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
            original = vt.get(HERE/name, "074f932c60493f1ab100e0b85ec2612a249bfb41faa5c8601e3d02766670b03f")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--negative-dir", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--input-root", type=Path, default=Path.cwd())
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    args.negative_dir = args.negative_dir.resolve()
    assert args.negative_dir != args.target_dir
    if args.build:
        assert not args.target_dir.exists()
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    output(args, collect(args))



def prepare(args):
    origin = args.input_root/ITEMS/"RE-002-i3929-hyper-fork-tracing-log-census/harness"
    pins = {
        "Cargo.toml": "1166b2bbcda7c0aa3e349f2aaf31445868ecead931d3425ff8ae00fc6c02ccb5",
        "src/lib.rs": "f1c3974acc6482c328c437d76c1a0a670ed078350c8740529b232ab99bcb45f0",
        "src/main.rs": "9a8b2c6d706d5bd028ce2349cf5c805ea6a9b37911b88aa2358e0dd3cf63c661",
        "Cargo.lock": "beb6274bc80959982a2c6f5a6efcfd7082398ff16469b887698afae7f3d90d7d",
    }
    original = {rel: vt.get(origin/rel, pin) for rel, pin in pins.items()}
    lock = vt.get(HERE/"Cargo.lock", "63feecfa127fb47a43ce8548ca0b28b712be8284254b6346807c701e80036880")
    old = tomllib.loads(original["Cargo.lock"].decode())
    new = tomllib.loads(lock.decode())
    changed = []
    for a, b in zip(old["package"], new["package"], strict=True):
        if a != b:
            assert a["name"] == b["name"] and a["version"] == "0.3.34" and b["version"] == "0.3.31"
            assert a.keys() == b.keys() and {k for k in a if a[k] != b[k]} == {"version", "checksum"}
            changed.append(a["name"])
    assert changed == ["futures-channel", "futures-core"]
    for root, selected in ((args.target_dir, lock), (args.negative_dir, original["Cargo.lock"])):
        src = root/"src"
        if args.build:
            assert not root.exists()
            shutil.copytree(origin, src)
            (src/"Cargo.lock").write_bytes(selected)
            env = dict(os.environ, CARGO_TARGET_DIR=str(root), RUSTFLAGS="-C save-temps")
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j2"],
                           cwd=src, env=env, check=True)
        for name, data in original.items():
            assert (src/name).read_bytes() == (selected if name == "Cargo.lock" else data)


def classify(sym):
    if "BoundedSenderInner$LT$T$GT$8try_send17" in sym:
        return "try_send"
    if "BoundedSenderInner$LT$T$GT$13poll_unparked17" in sym:
        return "poll_unparked"
    if "futures_channel..mpsc..SenderTask" in sym and "drop_in_place" in sym:
        return "PoisonError" if "PoisonError" in sym else "guard"
    if "drop_in_place$LT$core..result..Result$LT$bytes..bytes..Bytes$C$hyper..error..Error" in sym:
        return "Result<Bytes,Error>"
    return None


def inspect(root, target, u):
    release = root/"release"
    exe = vt.Image(release/"hl_hf_probe")
    paths = [p for p in sorted((release/"deps").glob("hl_hf_probe-*.rcgu.o")) if b"8try_send17h" in p.read_bytes()]
    rows = vt.objects(paths, classify)
    (obj, code), = [(o, b) for o, b in rows if o["family"] == "try_send"]
    v, = [v for v, names in exe.names.items() if obj["symbol"] in names]
    linked = exe.body(v)
    fields = obj["relocations"]
    assert len(code) == len(linked) == 962 and len(fields) == 32
    assert vt.compare(code, linked, fields)["relocation_qualified"]
    literals = {577: b"buffer space exhausted; sending this messages would overflow the state",
                695: b"called `Result::unwrap()` on an `Err` value"}
    local_data = vt.observations(linked, v, exe.ro, literals)
    native = target.body(u)
    observed = vt.observations(native, u, target.ro, literals)
    children, helpers = {}, []
    for pos, role in ((29, "poll_unparked"), (840, "guard"), (859, "Result<Bytes,Error>"), (904, "PoisonError")):
        f, = [f for f in fields if f["offset"] == pos]
        assert f["kind"] == 4
        local = field(linked, v, pos)
        dest = field(native, u, pos)
        (child, body), = [(o, b) for o, b in rows if o["family"] == role and o["symbol"] in exe.names[local]]
        assert child["symbol"] == f["symbol"].removeprefix(".text.")
        assert vt.compare(body, exe.body(local), child["relocations"])["relocation_qualified"]
        result = vt.compare(body, target.body(dest), child["relocations"])
        assert result["relocation_qualified"]
        helpers.append(dict(address=local, object=child, linked_sha256=vt.digest(exe.body(local))))
        children[role] = dict(address=dest, length=len(body), source_body_sha256=vt.digest(body),
                              target_body_sha256=vt.digest(target.body(dest)), comparison=result)
    for p in (923, 944):
        assert field(linked, v, p) == field(linked, v, 859)
        assert field(native, u, p) == field(native, u, 859)
    local = dict(executable_sha256=exe.sha, object=obj, location=v, literals=local_data, helpers=helpers,
                 linked_sha256=vt.digest(linked), linked_comparison=vt.compare(linked, native, fields))
    return code, vt.bare(fields), local, children, observed


def collect(args):
    prepare(args)
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    u = 0x2e98e70
    native = target.body(u)
    assert len(native) == 962
    base = args.input_root/ITEMS/"RE-002-i3929-harness-same-extent-census"
    history = json.loads(vt.get(base/"census.json", "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"))
    old_bodies = vt.get(base/"bodies.bin", "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3")
    old, = [r for r in history["records"] if r["start"] == u]
    assert old["target_body_sha256"] == vt.digest(native) and old["end"] == target.frames[u]
    code, fields, local, children, literals = inspect(args.target_dir, target, u)
    control, other, previous, prior_children, prior_literals = inspect(args.negative_dir, target, u)
    pos = old["source_offset"]
    assert control == old_bodies[pos:pos+len(native)] and vt.digest(control) == old["source_body_sha256"]
    assert fields == other == old["relocations"]
    assert children == prior_children and literals == prior_literals
    before, now = [vt.compare(raw, native, fields) for raw in (control, code)]
    assert before["raw_equal_bytes"] == old["raw_equal_bytes"] == 838
    assert before["non_relocation_difference_offsets"] == list(range(519, 525))
    assert [i for i, (a, b) in enumerate(zip(control, code)) if a != b] == list(range(519, 525))
    assert control[519:525].hex() == "31c949874f58" and code[519:525].hex() == "f049836758fd"
    assert now["relocation_qualified"] and not now["raw_equal"] and now["raw_equal_bytes"] == 844
    assert previous["linked_comparison"]["non_relocation_difference_offsets"] == list(range(519,525))
    assert local["linked_comparison"]["relocation_qualified"] and not local["linked_comparison"]["raw_equal"]
    vt.negative_controls(code, native, fields)
    print(hex(u), "try_send", before["raw_equal_bytes"], "to", now["raw_equal_bytes"],
          "raw bytes of", len(native), "with", len(fields), "unresolved fields")
    for role, child in children.items():
        print(role, hex(child["address"]), child["length"], "bytes", child["comparison"]["raw_equal_bytes"], "raw")
    print("Rejected 834 literal flips and 32 omitted fields. Control differs at +519 to +524.")
    record = dict(id=old["id"], start=u, end=target.frames[u], length=len(code), relocations=fields,
                  source_offset=0, source_body_sha256=vt.digest(code), target_body_sha256=vt.digest(native),
                  prior_source_sha256=vt.digest(control), comparison=now, prior_comparison=before,
                  literals=literals, direct_helpers=children)
    proof = dict(target_sha256=vt.TARGET, bodies_sha256=vt.digest(code), records=[record])
    return {"bodies.bin": code, "records.json": proof, "local.json": dict(active=local, control=previous)}


if __name__ == "__main__":
    main()
