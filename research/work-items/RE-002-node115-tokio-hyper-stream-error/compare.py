"""RE-002 #3929. Compare Hyper HTTP/2 on_user_err against node #115."""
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
            original = vt.get(HERE/name, "d3e120aee78a2d2399d50fd2b680a2751eb192897f8ab99af5c7c163fe2e763c")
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


def collect(args):
    for rel, sha in {
            "Cargo.toml": "d1484d1acb039788016c1cf6af070b73fe604af069d79ebaeb448cf072afc7f3",
            "Cargo.lock": "d5b466379f351324f38904ea4f418f16b268d6433711e95cc13c0b03a1521b9d",
            "src/main.rs": "909d779cb54377437911afbcd452bb0a3572ae134845e8a1a7fe60154cb09102"}.items():
        vt.get(HERE/"harness"/rel, sha)
    root = args.target_dir
    if args.build:
        harness = root/"harness"
        shutil.copytree(HERE/"harness", harness)
        env = dict(os.environ, CARGO_TARGET_DIR=str(root/"target"))
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "-j2", "--", "-C", "save-temps", "-C", "codegen-units=1"],
                       cwd=harness, env=env, check=True)
    release = root/"target/release"
    program = release/"hl_h2_stream_probe"
    exe = vt.Image(program)
    bins = [p for p in sorted((release/"deps").glob(program.name+"-????????????????"))
            if vt.digest(p.read_bytes()) == exe.sha]
    binary, = bins
    paths = [p for p in sorted((release/"deps").glob(binary.name+".*.rcgu.o")) if b"11on_user_err17h" in p.read_bytes()]
    (obj, code), = vt.objects(paths, lambda n: "stream" if "SendStreamExt$GT$11on_user_err17h" in n else None)
    assert "h2..share..SendStream" in obj["symbol"] and "hyper..proto..h2" in obj["symbol"]
    loc, = [a for a, symbols in exe.names.items() if obj["symbol"] in symbols]
    linked = exe.body(loc)
    fields = vt.bare(obj["relocations"])
    assert len(code) == len(linked) == 547 and len(fields) == 19
    assert vt.compare(code, linked, fields)["relocation_qualified"]
    labels = {180: b"\x1dsend body user stream error: "}
    local_labels = vt.observations(linked, loc, exe.ro, labels)
    links = []
    for p, name in ((25, "new_user_body"), (529, "drop_in_place$LT$hyper..error..Error")):
        dest = field(linked, loc, p)
        assert any(name in s for s in exe.names[dest])
        links.append(dict(offset=p, local=dest, names=exe.names[dest], size=len(exe.body(dest))))
    local = dict(executable_sha256=exe.sha, method=loc, object=obj, labels=local_labels, links=links,
                 body_sha256=vt.digest(linked))
    origin = args.input_root/ITEMS/"RE-002-i3929-harness-same-extent-wave3"
    db = json.loads(vt.get(origin/"census.json", "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8"))
    raw = vt.get(origin/"bodies.bin", "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed")
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    u = 0x2b911a0
    prior, = [q for q in db["records"] if q["start"] == u]
    start = prior["source_offset"]
    old = raw[start:start+547]
    native = target.body(u)
    assert vt.digest(native) == prior["target_body_sha256"]
    assert vt.digest(old) == prior["source_body_sha256"]
    assert prior["id"] == "node115-i3929-hse3-2b911a0" and prior["relocations"] == fields
    assert [k for k,(a,b) in enumerate(zip(old, code)) if a != b] == [524]
    assert code[523:528] == bytes.fromhex("48 8d 7c 24 08") and old[524] == 0x8b
    before, current, replay = [vt.compare(b, native, fields) for b in (old, code, linked)]
    assert before["non_relocation_difference_offsets"] == [524]
    assert all(r["relocation_qualified"] and not r["raw_equal"] for r in (current, replay))
    vt.negative_controls(code, native, fields)
    target_labels = vt.observations(native, u, target.ro, labels)
    helpers = []
    for p, dest in ((25, 0x2cc9e30), (529, 0x2c95bb0)):
        assert field(native, u, p) == dest
        helper = target.body(dest)
        helpers.append(dict(offset=p, address=dest, length=len(helper), body_sha256=vt.digest(helper)))
    assert [r["size"] for r in links] == [391, 175]
    assert [r["length"] for r in helpers] == [422, 208]
    assert target.body(0x2c95bb0)[8:11] == bytes.fromhex("48 8b 1f")
    for off in (222, 334):
        assert field(target.body(0x2cc9e30), 0x2cc9e30, off) == 0x644e708
    local["comparison"] = replay
    record = dict(id=prior["id"], start=u, end=target.frames[u], length=len(code),
                  symbol=obj["symbol"], target_body_sha256=vt.digest(native),
                  source_offset=0, source_body_sha256=vt.digest(code), relocations=fields,
                  comparison=current, prior_source_sha256=vt.digest(old), prior_comparison=before,
                  labels=target_labels, helpers=helpers)
    print("on_user_err", hex(u), len(code), "bytes, prior", before["raw_equal_bytes"],
          "compiler", current["raw_equal_bytes"], "local", replay["raw_equal_bytes"])
    print("Prior non-relocation difference +524 mov vs lea. Rejected 471 byte flips and 19 omitted fields")
    print("Helper extents differ. Local", [r["size"] for r in links], "captured", [r["length"] for r in helpers])
    result = dict(target_sha256=vt.TARGET, bodies_sha256=vt.digest(code), records=[record])
    return {"bodies.bin": code, "records.json": result, "local.json": local}


if __name__ == "__main__":
    main()
