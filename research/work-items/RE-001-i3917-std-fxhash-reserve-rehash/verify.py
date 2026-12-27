"""Compare six rebuilt std HashMap reserve_rehash bodies with six complete #115 functions.

Default: check the committed compiler output against #115. --build: compile the probe twice and require the
committed output. --write: store new output. Equal instructions do not prove the names of the key and value types.
"""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from objects import HERE, ROOT, Image, functions_in  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402
from functions import LABEL, SHA, TARGETS  # noqa: E402

PC32, PLT, GOT, GOTX, REXGOTX = 2, 4, 9, 41, 42
LOCATION = b"/rust/deps/hashbrown-0.16.1/src/raw/mod.rs"
REHASH = "14reserve_rehash"


def build():
    """Compile the probe; from each lk probe function follow relocations to the reserve_rehash it reaches."""
    every, shared = {}, {}
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = {**os.environ, "RUSTC_BOOTSTRAP": "1", "CARGO_INCREMENTAL": "0",
               "RUSTC_WRAPPER": str(HERE / "share-generics.sh"),
               "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all -C save-temps"}
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "-p", "app", "--target-dir", out],
                       check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
        for path in sorted(Path(out, "release/deps").glob("app-*.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), shared):
                every.setdefault(name, (body, rows))
    bodies = []
    for probe, _, _ in TARGETS:
        start = [n for n in every if n.endswith(probe) and not n.startswith(".")]
        require(len(start) == 1, "one probe function " + probe)
        seen, todo, found = set(), [start[0]], set()
        for _ in range(3):
            nxt = []
            for name in todo:
                for r in every.get(name, (b"", []))[1]:
                    s = r["symbol"].removeprefix(".text.")
                    if s in seen or s not in every:
                        continue
                    seen.add(s)
                    if REHASH in s and not s.startswith("_RNC") and len(every[s][0]) > 1000:
                        found.add(s)
                    nxt.append(s)
            todo = nxt
        require(len(found) == 1, "one reserve_rehash from " + probe)
        body, rows = every[found.pop()]
        bodies.append((body, [r | dict(data=r["data"] or shared.get(r["symbol"])) if r["kind"] == PC32 else r
                              for r in rows]))
    return bodies


def plain(name):
    """Symbol without crate hashes, LLVM suffixes and section prefixes, which depend on the checkout path."""
    name = name.split(".llvm.")[0]
    if ".Lanon." in name or name.startswith("anon."):
        return "anon"
    return re.sub(r"Cs[0-9A-Za-z]+_", "Cs_", name)


def clean(row):
    out = dict(offset=row["offset"], kind=row["kind"], addend=row["addend"], symbol=plain(row["symbol"]))
    if row["symbol"].startswith(".text."):
        out["code"] = True
    elif row["data"] is not None:
        data, path = row["data"]
        out["data"] = data.hex()
        if path is not None:
            require(path == LOCATION, "location in sysroot hashbrown 0.16.1")
            out["path"] = path.decode()
    return out


def check_operand(image, row, dest, seen):
    """Describe the destination of a bound operand, or fail. seen maps symbols to destinations across bodies."""
    name, kind = row["symbol"], row["kind"]
    if kind in (GOT, GOTX, REXGOTX):
        value = image.dynamic.get(dest)
        require(value is not None, "GOT slot")
        require(seen.setdefault(name, value) == value, "one slot value per symbol")
        return f"slot {value:#x}" if isinstance(value, int) else "slot " + value
    if kind == PLT:
        require(image.ends.get(dest) is not None, "callee is a #115 function")
        require(seen.setdefault(name, dest) == dest, "one callee per symbol")
        return f"call {dest:#x}"
    require(kind == PC32, "operand kind")
    dest -= row["addend"] + 4
    if row.get("code"):
        require(image.read(dest, 1) != b"\xcc", "code pointer")
        require(seen.setdefault(name, dest) == dest, "one function per symbol")
        return f"function {dest:#x}"
    data = bytes.fromhex(row["data"])
    linked = image.read(dest, len(data))
    if "path" in row:
        path = image.read(image.dynamic[dest], struct.unpack_from("<Q", linked, 8)[0])
        require(len(data) == 24 and data[8:] == linked[8:], "length, line and column")
        require(path == row["path"].encode(), "location file")
        return "{}:{}:{}".format(row["path"], *struct.unpack("<II", linked[16:]))
    require(data == linked, "data bytes")
    return data.hex()


def bind(image, start, body, operands, code, seen):
    require(image.ends.get(start) == start + len(body) == start + len(code), "complete FDE")
    masks = [dict(offset=r["offset"], kind=r["kind"], addend=r["addend"], width=4) for r in operands]
    result = compare(body, code, masks)
    require(result["relocation_qualified"], "instructions")
    where = [start + r["offset"] + 4 + struct.unpack_from("<i", code, r["offset"])[0] for r in operands]
    bound = [check_operand(image, r, d, seen) for r, d in zip(operands, where, strict=True)]
    return result, [m | dict(destination=hex(d), role=b) for m, d, b in zip(masks, where, bound, strict=True)]


def rejects(image, start, body, operands, code, seen):
    try:
        bind(image, start, body, operands, code, dict(seen))
    except (ValueError, KeyError, struct.error, UnicodeDecodeError):
        return True
    return False


def report(image, bodies):
    records, flips, dropped, seen, offset = [], 0, 0, {}, 0
    for (probe, start, layout), (body, operands) in zip(TARGETS, bodies, strict=True):
        code = image.read(start, len(body))
        result, rows = bind(image, start, body, operands, code, seen)
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            require(rejects(image, start, body, operands, bytes(bad), seen), f"accepted flip at {start + i:#x}")
            flips += 1
        for i in range(len(operands)):
            require(rejects(image, start, body, operands[:i] + operands[i + 1:], code, seen), "accepted omission")
            dropped += 1
        records.append(dict(start=start, end=start + len(body), component="foundation", dependency="rust-std",
                            label=LABEL, layout=layout, probe_function=probe, source_offset=offset,
                            source_body_sha256=digest(body), target_body_sha256=digest(code), bytes=len(body),
                            equal_outside_operands=result["equal_non_relocation_bytes"], operands=operands,
                            relocations=rows))
        offset += len(body)
    return dict(target_sha256=SHA, rustc="1.95.0", records=records,
                controls=dict(byte_flips_rejected=flips, omitted_operands_rejected=dropped))


def rows_for_registry(document):
    here, out = HERE.relative_to(ROOT).as_posix(), []
    for i, r in enumerate(document["records"]):
        start = r["start"]
        out.append(dict(
            id=f"node115-i3917-std-fxhash-reserve-rehash-{start:x}", component=r["component"],
            dependency=r["dependency"], target="node115", start=start, end=r["end"],
            label=f"{LABEL}: {r['layout']} ({start:#x})",
            source_kind="Rust 1.95.0 ThinLTO std HashMap model, shared generic",
            target_body_sha256=r["target_body_sha256"],
            boundary_basis="Complete #115 .eh_frame FDE reached through GOT slots, relocation-qualified",
            evidence=f"{here}/records.json",
            source=dict(path=f"{here}/bodies.bin", encoding="binary", offset=r["source_offset"],
                        length=r["bytes"], body_sha256=r["source_body_sha256"]),
            relocations=dict(path=f"{here}/records.json", pointer=["records", i, "relocations"])))
    return out


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 verify.py --build', 'two clean builds agree, 8503 compiled bytes', '0x1558050 1383 bytes, 1347 equal outside 9 operands', '0x15585c0 1431 bytes, 1395 equal outside 9 operands', '0x1559270 1359 bytes, 1315 equal outside 11 operands', '0x1559e80 1446 bytes, 1406 equal outside 10 operands', '0x155abb0 1454 bytes, 1414 equal outside 10 operands', '0x155b160 1430 bytes, 1394 equal outside 9 operands', "6 functions, 8503 bytes; {'byte_flips_rejected': 8503, 'omitted_operands_rejected': 58}", '', '$ LK_CODEGEN_UNITS=2 python3 controls.py', '2lk2a1 0x1558050 compiled 1394 target 1383 size differs', '2lk2a2 0x15585c0 compiled 1441 target 1431 size differs', '2lk2a3 0x1559270 compiled 1385 target 1359 size differs', '2lk2a4 0x1559e80 compiled 1445 target 1446 size differs', '2lk2a5 0x155abb0 compiled 1458 target 1454 size differs', '2lk2a6 0x155b160 compiled 1434 target 1430 size differs', '', '$ LK_CODEGEN_UNITS=4 python3 controls.py', '2lk2a1 0x1558050 compiled 1394 target 1383 size differs', '2lk2a2 0x15585c0 compiled 1441 target 1431 size differs', '2lk2a3 0x1559270 compiled 1385 target 1359 size differs', '2lk2a4 0x1559e80 compiled 1445 target 1446 size differs', '2lk2a5 0x155abb0 compiled 1458 target 1454 size differs', '2lk2a6 0x155b160 compiled 1434 target 1430 size differs']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main(argv=None):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    if args.build or args.write:
        bodies = [(b, [clean(r) for r in rows]) for b, rows in build()]
        again = [(b, [clean(r) for r in rows]) for b, rows in build()]
        require(again == bodies, "two builds differ")
        print("two clean builds agree,", sum(len(b) for b, _ in bodies), "compiled bytes")
    else:
        blob = (HERE / "bodies.bin").read_bytes()
        stored = json.loads((HERE / "records.json").read_text())["records"]
        bodies = [(blob[r["source_offset"]:r["source_offset"] + r["bytes"]], r["operands"]) for r in stored]
    document = report(Image(), bodies)
    text = json.dumps(document, indent=1) + "\n"
    blob = b"".join(b for b, _ in bodies)
    if args.write:
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "records.json").write_text(text)
    require((HERE / "bodies.bin").read_bytes() == blob, "bodies.bin differs")
    require((HERE / "records.json").read_text() == text, "records.json differs")
    for r in document["records"]:
        start, size, equal, count = r["start"], r["bytes"], r["equal_outside_operands"], len(r["relocations"])
        print(f"{start:#x} {size} bytes, {equal} equal outside {count} operands")
    print(len(document["records"]), "functions,", sum(r["bytes"] for r in document["records"]), "bytes;",
          document["controls"])


if __name__ == "__main__":
    main()
