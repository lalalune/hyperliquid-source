"""Compare three rebuilt B-tree lower_bound instances with complete #115 functions.

Default: check the committed compiler output against #115. --build: compile the probe twice and require the
committed output. --write: store new output. Equal instructions do not prove type or function names.
"""
import argparse
import json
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
    """Compile the probe once; pick each lower_bound through the call tree of its probe function."""
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = dict(os.environ, CARGO_HOME=str(Path(out) / "cargo-home"))
        subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "--lib", "--target-dir", out,
                        "--", "-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"],
                       check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
        every, shared = dict(), dict()
        for path in sorted(Path(out, "release/deps").glob("lower_bound_keys_probe.*.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), shared):
                every.setdefault(name, (body, rows))

    def lower_bound(marker):
        seen, todo, hits = set(), [marker], set()
        while todo:
            name = todo.pop()
            if name in seen or name not in every:
                continue
            seen.add(name)
            for r in every[name][1]:
                if r["kind"] == PLT and "11lower_bound" in r["symbol"]:
                    hits.add(r["symbol"])
                elif r["kind"] == PLT:
                    todo.append(r["symbol"])
        require(len(hits) == 1, "one lower_bound under " + marker)
        return every[hits.pop()]

    return [lower_bound(f[0]) for f in FUNCTIONS]


def clean(row):
    """Operand without the crate disambiguators and LLVM suffixes, which depend on the checkout path."""
    name = row["symbol"].split(".llvm.")[0]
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
            id=f"node115-i3917-bridge-lower-bound-{r['start']:x}", component=r["component"],
            **({"dependency": r["dependency"]} if "dependency" in r else {}), target="node115",
            start=r["start"], end=r["end"], label=f"{r['label']} ({r['start']:#x})",
            source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
            boundary_basis="Complete #115 .eh_frame FDE; std B-tree generic compiled for the key and value layout read from #115, "
                           "relocation-qualified",
            evidence=f"{here}/records.json",
            source=dict(path=f"{here}/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=f"{here}/records.json", pointer=["records", i, "relocations"])))
    return out


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 --version', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ python3 verify.py --build', 'two clean builds agree, 1771 compiled bytes', '0x35c0bd0 287 bytes, 283 equal outside 1 operands: btree NodeRef::lower_bound, 1-byte fieldless-enum key, 24-byte value [stand-in types]', '0x35c0f20 697 bytes, 693 equal outside 1 operands: btree NodeRef::lower_bound, 1-byte niche-enum key (16 variants, variant 15 holds an 8-value enum), 24-byte value [stand-in types]', '0x35c0a10 437 bytes, 433 equal outside 1 operands: btree NodeRef::lower_bound, 12-byte (i32, u32, u32) time key, 24-byte value [stand-in types]', '0x4d38e70 350 bytes, 346 equal outside 1 operands: btree NodeRef::lower_bound, BTreeSet of 4-byte address references (&Ipv4Addr) [stand-in types]', "4 functions, 1771 bytes; {'byte_flips_rejected': 1771, 'omitted_operands_rejected': 4}", 'exit 0', '$ python3 verify.py', '0x35c0bd0 287 bytes, 283 equal outside 1 operands: btree NodeRef::lower_bound, 1-byte fieldless-enum key, 24-byte value [stand-in types]', '0x35c0f20 697 bytes, 693 equal outside 1 operands: btree NodeRef::lower_bound, 1-byte niche-enum key (16 variants, variant 15 holds an 8-value enum), 24-byte value [stand-in types]', '0x35c0a10 437 bytes, 433 equal outside 1 operands: btree NodeRef::lower_bound, 12-byte (i32, u32, u32) time key, 24-byte value [stand-in types]', '0x4d38e70 350 bytes, 346 equal outside 1 operands: btree NodeRef::lower_bound, BTreeSet of 4-byte address references (&Ipv4Addr) [stand-in types]', "4 functions, 1771 bytes; {'byte_flips_rejected': 1771, 'omitted_operands_rejected': 4}", 'exit 0']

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
