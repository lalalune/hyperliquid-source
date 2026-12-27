"""Compare a rebuilt slice drop of error-row vectors with the complete #115 function 0x36d3e10.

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
from functions import DEPENDENCIES, FUNCTIONS, SHA  # noqa: E402

PC32, PLT, GOT = 2, 4, 9


def build():
    """Compile the probe once and read the functions of the static library's own objects."""
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = dict(os.environ, CARGO_HOME=str(Path(out) / "cargo-home"), CARGO_INCREMENTAL="0")
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out],
                       check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
        unpacked = Path(out) / "ar"
        unpacked.mkdir()
        subprocess.run(["ar", "x", Path(out, "release/libnode115_error_drop.a").resolve()], check=True, cwd=unpacked)
        every, shared = dict(), dict()
        for path in sorted(unpacked.glob("node115_error_drop-*.node115_error_drop.*.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), shared):
                every.setdefault(name, (body, rows))
    return [every[f[0]] for f in FUNCTIONS]


def clean(row):
    """Operand without the crate disambiguators and LLVM suffixes, which depend on the checkout path."""
    name = re.sub(r"17h[0-9a-f]{16}E", "17hE", row["symbol"].split(".llvm.")[0])
    out = dict(offset=row["offset"], kind=row["kind"], addend=row["addend"], symbol=name)
    if row["table"] is not None:
        out["table"] = [dict(offset=o, kind=k, addend=a) for o, k, a, s in row["table"]]
        require(all(s.split(".llvm.")[0].endswith(name.removeprefix(".rodata")) for *_, s in row["table"]),
                "jump table entries point into their own function")
        out["size"] = len(row["data"][0])
    elif row["kind"] == PC32:
        # A panic location: 24 bytes whose first word is the address of the source path.
        data, path = row["data"]
        require(len(data) == 24 and path is not None, "location operand")
        out["location"] = dict(tail=data[8:].hex(), path=path.decode())
    return out


def packed(compiled):
    bodies, listed = b"", []
    for (name, *_), (body, rows) in zip(FUNCTIONS, compiled, strict=True):
        listed.append(dict(name=name, offset=len(bodies), length=len(body), body_sha256=digest(body),
                           operands=[clean(r) for r in rows]))
        bodies += body
    return bodies, listed


def one(table, name):
    if name in table:
        return table[name]
    hits = [v for k, v in table.items() if k in name]
    require(len(hits) == 1, "source symbol " + name)
    return hits[0]


def check_operand(image, start, row, dest, slots, calls):
    """Describe the destination of a bound operand, or fail."""
    name, kind = row["symbol"], row["kind"]
    if kind == GOT:
        require(image.dynamic.get(dest) == one(slots, name), "slot value")
        value = image.dynamic[dest]
        return value if isinstance(value, str) else hex(value)
    if kind == PLT:
        require(dest in one(calls, name), "callee")
        if "_Unwind_Resume" in name:
            require(image.plt_target(dest) == "_Unwind_Resume", "PLT stub bound to _Unwind_Resume")
            return "PLT stub of _Unwind_Resume"
        return hex(dest)
    require(kind == PC32 and ("table" in row or "location" in row), "operand kind")
    base = dest - (row["addend"] + 4)
    if "location" in row:
        tail, path = bytes.fromhex(row["location"]["tail"]), row["location"]["path"].encode()
        require(image.read(base + 8, 16) == tail, "location length, line and column")
        where = image.dynamic.get(base)
        require(isinstance(where, int) and image.read(where, len(path)) == path, "location path")
        line, column = struct.unpack("<II", tail[8:])
        return f"panic location at {base:#x}: {path.decode()}:{line}:{column}"
    require(len(row["table"]) * 4 == row["size"], "whole table section relocated")
    for entry in row["table"]:
        require(entry["kind"] == PC32, "table entry kind")
        where = base + entry["offset"]
        case = where + struct.unpack("<i", image.read(where, 4))[0]
        require(case == start + entry["addend"] and start <= case < image.ends[start], "jump table entry")
    return f"jump table at {base:#x}"


def bind(image, start, body, operands, code, slots, calls):
    require(image.ends.get(start) == start + len(body) == start + len(code), "complete FDE")
    masks = [dict(offset=r["offset"], kind=r["kind"], addend=r["addend"], width=4) for r in operands]
    result = compare(body, code, masks)
    require(result["relocation_qualified"], "instructions")
    where = [start + r["offset"] + 4 + struct.unpack_from("<i", code, r["offset"])[0] for r in operands]
    bound = [check_operand(image, start, r, d, slots, calls) for r, d in zip(operands, where, strict=True)]
    return result, [m | dict(destination=hex(d), role=b) for m, d, b in zip(masks, where, bound, strict=True)]


def rejects(*args):
    try:
        bind(*args)
    except (ValueError, KeyError, struct.error):
        return True
    return False


def report(image, bodies, listed):
    records, flips, dropped = [], 0, 0
    for (name, _, component, label, starts, slots, calls), item in zip(FUNCTIONS, listed, strict=True):
        require(item["name"] == name, "order")
        body, operands = bodies[item["offset"]:item["offset"] + item["length"]], item["operands"]
        require(digest(body) == item["body_sha256"], "stored body")
        for start in starts:
            code = image.read(start, len(body))
            result, rows = bind(image, start, body, operands, code, slots, calls)
            for i in range(len(code)):
                bad = bytearray(code)
                bad[i] ^= 1
                require(rejects(image, start, body, operands, bytes(bad), slots, calls),
                        f"accepted flip at {start + i:#x}")
                flips += 1
            for i in range(len(operands)):
                require(rejects(image, start, body, operands[:i] + operands[i + 1:], code, slots, calls),
                        "accepted omission")
                dropped += 1
            tag = {"dependency": DEPENDENCIES[name]} if name in DEPENDENCIES else {}
            records.append(dict(start=start, end=start + len(body), component=component, **tag, name=name, label=label,
                                source_offset=item["offset"], source_body_sha256=item["body_sha256"],
                                target_body_sha256=digest(code), bytes=len(body),
                                equal_outside_operands=result["equal_non_relocation_bytes"], relocations=rows))
    return dict(target_sha256=SHA, rustc="1.95.0", compiled=listed, records=records,
                controls=dict(byte_flips_rejected=flips, omitted_operands_rejected=dropped))


def rows_for_registry(document):
    here, out = HERE.relative_to(ROOT).as_posix(), []
    for i, r in enumerate(document["records"]):
        out.append(dict(
            id=f"node115-i3917-{'order-status-reply' if r['name'] == 'reply' else 'error-row-slice-drop'}-{r['start']:x}",
            component=r["component"],
            **({"dependency": r["dependency"]} if "dependency" in r else {}), target="node115",
            start=r["start"], end=r["end"], label=f"{r['label']} ({r['start']:#x})",
            source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
            boundary_basis=("Complete #115 .eh_frame FDE; first-party status conversion compiled with the 112-byte error "
                            "layout read from #115, relocation-qualified") if r["name"] == "reply" else
                           ("Complete #115 .eh_frame FDE; core drop glue compiled for the 112-byte error row layout read from #115, "
                            "relocation-qualified"),
            evidence=f"{here}/records.json",
            source=dict(path=f"{here}/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=f"{here}/records.json", pointer=["records", i, "relocations"])))
    return out


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 --version', 'rustc 1.95.0 (59807616e 2026-04-14)', 'exit 0', '$ python3 verify.py --build', 'two clean builds agree, 1094 compiled bytes', '0x36d3e10 320 bytes, 288 equal outside 8 operands: drop_in_place::<[Vec<Option<Error>>]>, 112-byte error rows (u16 tag, empty row = niche 0x1a2) [stand-in names]', '0x36d5b50 487 bytes, 447 equal outside 10 operands: drop_in_place::<JobResult<CollectResult<Vec<Option<Error>>>>>, rayon job result of 112-byte error-row vectors [stand-in names]', '0x420ca80 287 bytes, 267 equal outside 5 operands: order status result to reply status: Ok variants copied, Err(e) -> Error(describe(&e, flag)), 112-byte error [stand-in names]', "3 functions, 1094 bytes; {'byte_flips_rejected': 1094, 'omitted_operands_rejected': 23}", 'exit 0', '$ python3 verify.py', '0x36d3e10 320 bytes, 288 equal outside 8 operands: drop_in_place::<[Vec<Option<Error>>]>, 112-byte error rows (u16 tag, empty row = niche 0x1a2) [stand-in names]', '0x36d5b50 487 bytes, 447 equal outside 10 operands: drop_in_place::<JobResult<CollectResult<Vec<Option<Error>>>>>, rayon job result of 112-byte error-row vectors [stand-in names]', '0x420ca80 287 bytes, 267 equal outside 5 operands: order status result to reply status: Ok variants copied, Err(e) -> Error(describe(&e, flag)), 112-byte error [stand-in names]', "3 functions, 1094 bytes; {'byte_flips_rejected': 1094, 'omitted_operands_rejected': 23}", 'exit 0', '$ python3 -c \'import json; r = [x for x in json.load(open("records.json"))["records"] if x["start"] == 0x420ca80][0]; [print(o["offset"], o["destination"], o["role"]) for o in r["relocations"]]\'', '176 0x46de430 0x46de430', '207 0x42320d0 0x42320d0', '269 0x42320d0 0x42320d0', '277 0x63f0a50 PLT stub of _Unwind_Resume', '283 0x64df4c0 0x1680cab', 'exit 0']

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
    require((HERE / "records.json").read_text() == text, "records.json differs")
    for r in document["records"]:
        print(f"{r['start']:#x} {r['bytes']} bytes, {r['equal_outside_operands']} equal outside "
              f"{len(r['relocations'])} operands: {r['label']}")
    print(len(document["records"]), "functions,", sum(r["bytes"] for r in document["records"]), "bytes;",
          document["controls"])


if __name__ == "__main__":
    main()
