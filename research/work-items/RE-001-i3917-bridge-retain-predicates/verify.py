"""Compare rebuilt retain_mut, ExtractIf::next and retain bodies with complete #115 functions.

Default: check the committed compiler output against #115. --build: compile the probe twice and require the
committed output. --write: store new output. Equal instructions do not prove type or function names.
"""
import argparse
import json
import re
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from objects import HERE, ROOT, Image, functions_in  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402
from functions import ARGS, CALLS, FUNCTIONS, MARKS, SHA, SLOTS  # noqa: E402

PC32, PLT, GOT = 2, 4, 9


LCPI = r"\.LCPI\d+_\d+"  # constant-pool label numbers follow function order in the object, not the code


def std_remap():
    """Map an installed rust-src back to the virtual /rustc/<commit> path that #115 and the committed objects use."""
    info = subprocess.run(["rustc", "+1.95.0", "-vV"], capture_output=True, text=True, check=True).stdout
    commit = next(l.split()[1] for l in info.splitlines() if l.startswith("commit-hash:"))
    root = subprocess.run(["rustc", "+1.95.0", "--print", "sysroot"], capture_output=True, text=True, check=True).stdout.strip()
    return f"--remap-path-prefix={root}/lib/rustlib/src/rust=/rustc/{commit}"


def build():
    """Pick each compared body through the calls of its exported probe function."""
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "-p", "ret", "--lib", "--target-dir", out,
                        "--", "-Csave-temps"], check=True, cwd=ROOT, stderr=subprocess.DEVNULL,
                       env={**os.environ, "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all " + std_remap()})
        every, shared = {}, {}
        for path in sorted(Path(out, "release/deps").glob("ret.*.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), shared):
                every.setdefault(name, (body, rows))
    result = []
    for probe, arm, *_ in FUNCTIONS:
        name = probe
        if arm != "hook":
            called = {r["symbol"] for r in every[probe][1] if all(m in r["symbol"] for m in MARKS[arm])}
            require(len(called) == 1, "one arm per probe function")
            name = called.pop()
        body, rows = every[name]
        result.append((body, [r | dict(data=r["data"] or shared.get(r["symbol"])) if r["kind"] == PC32 else r
                              for r in rows]))
    return result


def clean(row):
    """Operand without the symbol hashes, which depend on the checkout path."""
    name = row["symbol"].split(".llvm.")[0]
    if name.startswith("anon."):
        name = "anon"
    at = name.rfind("17h")
    if at >= 0 and len(name) == at + 20:
        name = name[:at + 3]
    out = dict(offset=row["offset"], kind=row["kind"], addend=row["addend"], symbol=name)
    if row["data"] is not None and "4ARGS" not in name:
        data, path = row["data"]
        out["data"] = data.hex()
        if path is not None and b"/library/" in path:
            out["path"] = path.split(b"/library/")[1].decode()
    return out


def packed(compiled):
    bodies, listed = b"", []
    for (probe, arm, *_), (body, rows) in zip(FUNCTIONS, compiled, strict=True):
        listed.append(dict(probe=probe, arm=arm, offset=len(bodies), length=len(body), body_sha256=digest(body),
                           operands=[clean(r) for r in rows]))
        bodies += body
    return bodies, listed


def one(table, name):
    hits = [v for k, v in table.items() if k in name]
    require(len(hits) == 1, "source symbol " + name)
    return hits[0]


def check_operand(image, row, dest):
    """Describe the destination of a bound operand, or fail."""
    name, kind = row["symbol"], row["kind"]
    if kind == GOT:
        value = image.dynamic.get(dest)
        require(value == one(SLOTS, name), "slot value")
        return value if isinstance(value, str) else hex(value)
    if kind == PLT:
        require(dest in one(CALLS, name), "callee")
        return hex(dest)
    require(kind == PC32, "operand kind")
    dest -= row["addend"] + 4
    if "4ARGS" in name:
        require(dest == ARGS, "static")
        return "argument static"
    data = bytes.fromhex(row["data"])
    if "path" in row:
        linked = image.read(dest, 24)
        path = image.read(image.dynamic[dest], struct.unpack_from("<Q", linked, 8)[0])
        require(data[16:24] == linked[16:24] and path.endswith(b"/library/" + row["path"].encode()), "location")
        return "{}:{}:{}".format(row["path"], *struct.unpack("<II", linked[16:24]))
    if len(data) > 24 and data[:24] == struct.pack("<QQQ", 0, 8, 8):
        require(image.read(dest, 24) == data[:24], "vtable head")
        return "closure vtable"
    require(image.read(dest, len(data)) == data, "constant")
    return data.decode() if data.startswith(b"assertion") else data.hex()


def bind(image, start, body, operands, code):
    require(image.ends.get(start) == start + len(body) == start + len(code), "complete FDE")
    masks = [dict(offset=r["offset"], kind=r["kind"], addend=r["addend"], width=4) for r in operands]
    result = compare(body, code, masks)
    require(result["relocation_qualified"], "instructions")
    where = [start + r["offset"] + 4 + struct.unpack_from("<i", code, r["offset"])[0] for r in operands]
    bound = [check_operand(image, r, d) for r, d in zip(operands, where, strict=True)]
    return result, [m | dict(destination=hex(d), role=b) for m, d, b in zip(masks, where, bound, strict=True)]


def rejects(*args):
    try:
        bind(*args)
    except (ValueError, KeyError, struct.error):
        return True
    return False


def report(image, bodies, listed):
    records, flips, dropped = [], 0, 0
    for (probe, arm, component, label, starts), item in zip(FUNCTIONS, listed, strict=True):
        require((item["probe"], item["arm"]) == (probe, arm), "order")
        body, operands = bodies[item["offset"]:item["offset"] + item["length"]], item["operands"]
        require(digest(body) == item["body_sha256"], "stored body")
        for start in starts:
            code = image.read(start, len(body))
            result, rows = bind(image, start, body, operands, code)
            for i in range(len(code)):
                bad = bytearray(code)
                bad[i] ^= 1
                require(rejects(image, start, body, operands, bytes(bad)), f"accepted flip at {start + i:#x}")
                flips += 1
            for i in range(len(operands)):
                require(rejects(image, start, body, operands[:i] + operands[i + 1:], code), "accepted omission")
                dropped += 1
            records.append(dict(start=start, end=start + len(body), component=component, probe=probe, arm=arm,
                                label=label, source_offset=item["offset"], source_body_sha256=item["body_sha256"],
                                target_body_sha256=digest(code), bytes=len(body),
                                equal_outside_operands=result["equal_non_relocation_bytes"], relocations=rows))
    return dict(target_sha256=SHA, rustc="1.95.0", compiled=listed, records=records,
                controls=dict(byte_flips_rejected=flips, omitted_operands_rejected=dropped))


def rows_for_registry(document):
    here, out = HERE.relative_to(ROOT).as_posix(), []
    for i, r in enumerate(document["records"]):
        out.append(dict(
            id=f"node115-i3917-bridge-retain-{r['start']:x}", component=r["component"], target="node115",
            start=r["start"], end=r["end"], label=f"{r['label']} ({r['start']:#x})",
            source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
            boundary_basis="Complete #115 .eh_frame FDE; std generic compiled with a first-party predicate, "
                           "relocation-qualified",
            evidence=f"{here}/records.json",
            source=dict(path=f"{here}/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=f"{here}/records.json", pointer=["records", i, "relocations"])))
    return out


EXPECTED_OFFLINE_LOG_SHA256 = '265df0b4d69e1955ae1d06a8ed3e67a917d7af2dde9a2a117ef26f77d393099b'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main(argv=None):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    if args.build or args.write:
        bodies, listed = packed(build())
        require((bodies, listed) == packed(build()), "two builds differ")
        print("two clean builds agree,", len(bodies), "compiled bytes")
    else:
        bodies, listed = (HERE / "bodies.bin").read_bytes(), json.loads((HERE / "records.json").read_text())["compiled"]
    document = report(Image(), bodies, listed)
    text = json.dumps(document, indent=1) + "\n"
    if args.write:
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(text)
    require((HERE / "bodies.bin").read_bytes() == bodies, "bodies.bin differs")
    require(re.sub(LCPI, ".LCPI", (HERE / "records.json").read_text()) == re.sub(LCPI, ".LCPI", text), "records.json differs")
    for r in document["records"]:
        print(f"{r['start']:#x} {r['bytes']} bytes, {r['equal_outside_operands']} equal outside "
              f"{len(r['relocations'])} operands: {r['label']}")
    print(len(document["records"]), "functions,", sum(r["bytes"] for r in document["records"]), "bytes;",
          document["controls"])


if __name__ == "__main__":
    main()
