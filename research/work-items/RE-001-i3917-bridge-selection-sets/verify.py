"""Compare the rebuilt BTreeSet collects and the Key insertion sort with complete #115 functions.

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
    """Compile the probe programs; pick each collect through its probe function and the sort through the collect."""
    every = {}
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = {**os.environ, "RUSTC_BOOTSTRAP": "1", "RUSTC_WRAPPER": str(HERE / "share-generics.sh"),
               "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all"}
        for crate, extra in (("sets", ["-Ccodegen-units=5"]), ("addrs", []), ("refs", ["-Ccodegen-units=5"]),
                             ("quads", ["-Ccodegen-units=5"]), ("nrefs", ["-Ccodegen-units=5"]),
                             ("oids", ["-Ccodegen-units=5"]), ("addrs2", ["-Ccodegen-units=3"]),
                             ("pairb", []), ("acopy", ["-Ccodegen-units=5"])):
            subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                            "--manifest-path", HERE / "probe/Cargo.toml", "-p", crate, "--bin", crate,
                            "--target-dir", out, "--", "-Csave-temps", *extra],
                           check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
            every[crate] = {}
            # pairb links the pairl library; ThinLTO writes the optimized pairl units under the program name.
            paths = [*Path(out, "release/deps").glob(f"{crate}-*.{crate}.*.rcgu.o"),
                     *Path(out, "release/deps").glob(f"{crate}-*.pairl-*.rcgu.o.rcgu.o")]
            shared = {}
            for path in sorted(paths):
                for name, body, rows in functions_in(path.read_bytes(), shared):
                    every[crate].setdefault(name, (body, rows))
            # A constant that ThinLTO kept in another unit of the program is found by its name.
            for body, rows in every[crate].values():
                for r in rows:
                    if r["kind"] == PC32 and r["data"] is None and r["table"] is None and r["symbol"] in shared:
                        r["data"] = shared[r["symbol"]]

    def callee(crate, name, mark):
        found = {r["symbol"] for r in every[crate][name][1] if mark in r["symbol"] and r["kind"] == PLT}
        require(len(found) == 1, "one callee " + mark)
        return found.pop()

    def probe(crate, suffix):
        found = [n for n in every[crate] if n.endswith(suffix)]
        require(len(found) == 1, "probe function " + suffix)
        return found[0]

    collect = callee("sets", probe("sets", "4sets5key_a"), "8BTreeSet")
    deficit = callee("pairb", probe("pairb", "5pairl11deficit_set"), "8BTreeSet")
    address = every["addrs"][callee("addrs", probe("addrs", "4sets7addr_80"), "8BTreeSet")]
    refs = every["refs"][callee("refs", probe("refs", "4sets5ref_a"), "8BTreeSet")]
    quads = every["quads"][callee("quads", probe("quads", "4sets5num_a"), "8BTreeSet")]
    nrefs = every["nrefs"][callee("nrefs", probe("nrefs", "4sets6nref_a"), "8BTreeSet")]
    return [every["sets"][collect], every["sets"][callee("sets", collect, "25insertion_sort_shift_left")],
            address, address, refs, refs, quads, quads, nrefs,
            *(every["oids"][callee("oids", probe("oids", mark), "8BTreeSet")]
              for mark in ("4sets5oid_a", "4sets5big_a", "4sets9row_ids_a")),
            every["addrs2"][callee("addrs2", probe("addrs2", "4sets5adr_a"), "8BTreeSet")],
            *(every["pairb"][callee("pairb", probe("pairb", mark), "8BTreeSet")]
              for mark in ("5pairl4pr_a", "5pairl5big_a", "5pairl8addr_map")),
            every["acopy"][callee("acopy", probe("acopy", "4sets8copy_set"), "8BTreeSet")],
            every["pairb"][deficit], every["pairb"][callee("pairb", deficit, "14spec_from_iter")],
            every["pairb"][callee("pairb", probe("pairb", "5pairl9token_set"), "8BTreeSet")]]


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
            id=f"node115-i3917-bridge-selection-set-{r['start']:x}", component=r["component"],
            **({"dependency": r["dependency"]} if "dependency" in r else {}), target="node115",
            start=r["start"], end=r["end"], label=f"{r['label']} ({r['start']:#x})",
            source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
            boundary_basis="Complete #115 .eh_frame FDE; std generic compiled for a first-party key layout, "
                           "relocation-qualified",
            evidence=f"{here}/records.json",
            source=dict(path=f"{here}/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=f"{here}/records.json", pointer=["records", i, "relocations"])))
    return out


EXPECTED_OFFLINE_LOG_SHA256 = '6effe85d298d8283c5e983df7e96101aece2886c17281a246d3aec3bd792c88b'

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
    require((HERE / "records.json").read_text() == text, "records.json differs")
    for r in document["records"]:
        print(f"{r['start']:#x} {r['bytes']} bytes, {r['equal_outside_operands']} equal outside "
              f"{len(r['relocations'])} operands: {r['label']}")
    print(len(document["records"]), "functions,", sum(r["bytes"] for r in document["records"]), "bytes;",
          document["controls"])


if __name__ == "__main__":
    main()
