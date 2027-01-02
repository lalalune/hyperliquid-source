"""RE-002 #3929. Verify the typed futures-channel Queue::pop_spin on Linux x86-64 node #115."""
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
            original = vt.get(HERE/name, "a330fa56e6ad6d760aa543ecbef4e1d3398bf29b0c9a23621bbe317372c694ae")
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



def classify(sym):
    if "mpsc5queue14Queue$LT$T$GT$8pop_spin17h" in sym:
        return "pop"
    if "40drop_in_place$LT$hyper..error..Error$GT$17" in sym:
        return "error"
    if "90drop_in_place$LT$core..result..Result$LT$bytes..bytes..Bytes$C$hyper..error..Error" in sym:
        return "result"
    return None


def collect(args):
    root = args.target_dir
    pins = {
        "Cargo.lock": "75c0fc55f3d663b852e6d079b73379f78c464371c7103fed7c38ade8c4a4efd7",
        "Cargo.toml": "98051e66c0145735250cca24e0102cbd1029c8176670e37071e341d6d43b7428",
        "src/main.rs": "1260f09777c177e21459e502e9423d336aafd846857685187942bf6b291a99f6",
    }
    for rel, pin in pins.items():
        vt.get(HERE/"harness"/rel, pin)
    if args.build:
        shutil.copytree(HERE/"harness", root)
        env = dict(os.environ, CARGO_TARGET_DIR=str(root/"target"))
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "-j2",
                        "--", "-C", "save-temps", "-C", "codegen-units=2"], cwd=root, env=env, check=True)
    for rel, pin in pins.items():
        vt.get(root/rel, pin)

    release = root/"target/release"
    exe = vt.Image(release/"hl_h2_queue_probe")
    rows = vt.objects(sorted((release/"deps").glob("hl_h2_queue_probe-*.rcgu.o")), classify)
    (obj, code), = [(o, c) for o, c in rows if o["family"] == "pop" and len(c) == 314]
    v, = [v for v, names in exe.names.items() if obj["symbol"] in names]
    linked = exe.body(v)
    fields = vt.bare(obj["relocations"])
    assert [f["offset"] for f in fields] == [38,160,176,226,233,244,251,258,269,288,296,304,310]
    assert vt.compare(code, linked, fields)["relocation_qualified"]

    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    u = 0x2b939e0
    native = target.body(u)
    base = args.input_root/ITEMS/"RE-002-i3929-harness-same-extent-census"
    history = json.loads(vt.get(base/"census.json", "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"))
    old = vt.get(base/"bodies.bin", "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3")
    prior, = [r for r in history["records"] if r["start"] == u]
    assert target.frames[u] == prior["end"] and vt.digest(native) == prior["target_body_sha256"]
    pos = prior["source_offset"]
    rejected = old[pos:pos+len(native)]
    assert vt.digest(rejected) == prior["source_body_sha256"] and prior["relocations"] == fields
    assert [i for i, (a, b) in enumerate(zip(rejected, code, strict=True)) if a != b] == [156]
    assert rejected[155:159].hex() == "498b7e10" and code[155:159].hex() == "498d7e10"
    checks = [vt.compare(b, native, fields) for b in (rejected, code, linked)]
    before, current, local_check = checks
    assert before["raw_equal_bytes"] == prior["raw_equal_bytes"] == 263
    assert before["non_relocation_difference_offsets"] == [156]
    assert current["raw_equal_bytes"] == 264
    assert all(r["relocation_qualified"] and not r["raw_equal"] for r in (current, local_check))
    vt.negative_controls(code, native, fields)
    literals = {223: b"assertion failed: (*tail).value.is_none()", 248: b"assertion failed: (*next).value.is_some()"}
    local = dict(executable_sha256=exe.sha, object=obj, linked_address=v, linked_sha256=vt.digest(linked),
                 literals=vt.observations(linked, v, exe.ro, literals), linked_comparison=local_check, helpers={})
    observed = vt.observations(native, u, target.ro, literals)
    helpers = {}
    for pos, role, dest in [(160, "error", 0x2c95bb0), (296, "result", 0x2ca8c70)]:
        assert field(native, u, pos) == dest
        a = field(linked, v, pos)
        (child, body), = [(o, b) for o, b in rows if o["family"] == role and o["symbol"] in exe.names[a]]
        operand, = [f for f in obj["relocations"] if f["offset"] == pos]
        assert operand["symbol"].removeprefix(".text.") == child["symbol"]
        assert vt.compare(body, exe.body(a), child["relocations"])["relocation_qualified"]
        actual = target.body(dest)
        helpers[role] = dict(start=dest, target_length=len(actual), source_length=len(body),
                             target_sha256=vt.digest(actual), source_sha256=vt.digest(body))
        local["helpers"][role] = dict(address=a, object=child, linked_sha256=vt.digest(exe.body(a)))
        if role == "error":
            assert (len(body), len(actual)) == (175, 208)
            assert actual[8:11] == bytes.fromhex("48 8b 1f")
        else:
            assert len(actual) == len(body) == 38
            assert [r["offset"] for r in child["relocations"]] == [34]
            assert field(actual, dest, 34) == helpers["error"]["start"]
            assert field(exe.body(a), a, 34) == local["helpers"]["error"]["address"]
            check = vt.compare(body, actual, child["relocations"])
            assert check["relocation_qualified"]
            helpers[role]["comparison"] = check
    print(hex(u), "Queue::pop_spin raw", before["raw_equal_bytes"], "to", current["raw_equal_bytes"], "of 314")
    print("262 non-relocation bytes equal. 13 fields unresolved. Linked raw", local_check["raw_equal_bytes"])
    print("Result drop", check["raw_equal_bytes"], "of 38. Shared Error cleanup size mismatch 175 vs 208.")
    print("Rejected historical +156 MOV, 262 literal flips and 13 omitted fields")
    record = dict(id=prior["id"], start=u, end=target.frames[u], length=len(code), source_offset=0,
                  prior_source_sha256=vt.digest(rejected), source_body_sha256=vt.digest(code),
                  target_body_sha256=vt.digest(native), prior_comparison=before, comparison=current,
                  relocations=fields, literals=observed, helpers=helpers)
    proof = dict(target_sha256=vt.TARGET, bodies_sha256=vt.digest(code), records=[record])
    return {"bodies.bin": code, "records.json": proof, "local.json": local}


if __name__ == "__main__":
    main()
