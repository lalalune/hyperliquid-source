"""Compare the rebuilt EthEventId deserialize visitor with three complete #115 functions.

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
from functions import CALLS, FMT, LABEL, SHA, SLOTS, STARTS  # noqa: E402

PC32, PLT, GOT, ABS64 = 2, 4, 9, 1
VENDORED = b"serde_core-1.0.229/"


def build():
    """Compile the probe and pick the one EthEventId visit_seq body."""
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = {**os.environ, "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all -C save-temps"}
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "-p", "app", "--target-dir", out],
                       check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
        every, shared = {}, {}
        for path in sorted(Path(out, "release/deps").glob("app-*.eth.*.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), shared):
                every.setdefault(name, (body, rows))
    found = [n for n in every if "eth..EthEventId" in n and "9visit_seq" in n]
    require(len(found) == 1, "one EthEventId visit_seq")
    body, rows = every[found[0]]
    return body, [r | dict(data=r["data"] or shared.get(r["symbol"])) if r["kind"] == PC32 else r for r in rows]


def plain(name):
    """Symbol without LLVM suffixes and hashes, which depend on the checkout path."""
    name = name.split(".llvm.")[0]
    if ".Lanon." in name or name.startswith("anon."):
        return "anon"
    at = name.rfind("17h")
    return name[:at + 3] if at >= 0 and len(name) == at + 20 else name


def clean(row):
    out = dict(offset=row["offset"], kind=row["kind"], addend=row["addend"], symbol=plain(row["symbol"]))
    if row["data"] is not None:
        data, path = row["data"]
        out["data"] = data.hex()
        if path is not None:
            require(VENDORED in path, "location in vendored serde_core")
            out["path"] = path.split(VENDORED)[1].decode()
    if row["table"] is not None:
        out["pointers"] = [dict(offset=o, kind=k, addend=a, symbol=plain(s), bytes=b.hex() if b is not None else None)
                           for o, k, a, s, b in row["table"]]
    return out


def one(table, name):
    hits = [v for k, v in table.items() if k in name]
    require(len(hits) == 1, "source symbol " + name)
    return hits[0]


def check_operand(image, copy, row, dest):
    """Describe the destination of a bound operand, or fail."""
    name, kind = row["symbol"], row["kind"]
    if kind == GOT:
        require(image.dynamic.get(dest) == one(SLOTS, name), "slot value")
        return hex(image.dynamic[dest])
    if kind == PLT:
        require(dest == one(CALLS, name)[copy], "callee")
        return hex(dest)
    require(kind == PC32, "operand kind")
    dest -= row["addend"] + 4
    data = bytes.fromhex(row["data"])
    linked = image.read(dest, len(data))
    if "path" in row:
        path = image.read(image.dynamic[dest], struct.unpack_from("<Q", linked, 8)[0])
        require(len(data) == 24 and data[16:] == linked[16:], "line and column")
        require(path.endswith(b"/serde_core/" + row["path"].encode()), "location file")
        return "{}:{}:{}".format(row["path"], *struct.unpack("<II", linked[16:]))
    pointers = row.get("pointers", [])
    covered = set()
    roles = []
    for p in pointers:
        require(p["kind"] == ABS64, "pointer kind")
        target = image.dynamic.get(dest + p["offset"])
        require(isinstance(target, int), "relative pointer")
        if p["bytes"] is None:
            require(target == one(FMT, p["symbol"]), "function pointer")
            roles.append(f"fmt {target:#x}")
        else:
            pointed = bytes.fromhex(p["bytes"])[p["addend"]:]
            require(image.read(target, len(pointed)) == pointed, "pointed bytes")
            roles.append(pointed.decode())
        covered |= set(range(p["offset"], p["offset"] + 8))
    require(all(data[i] == linked[i] for i in range(len(data)) if i not in covered), "data outside pointers")
    return "; ".join(roles) or data.hex()


def bind(image, copy, start, body, operands, code):
    require(image.ends.get(start) == start + len(body) == start + len(code), "complete FDE")
    masks = [dict(offset=r["offset"], kind=r["kind"], addend=r["addend"], width=4) for r in operands]
    result = compare(body, code, masks)
    require(result["relocation_qualified"], "instructions")
    where = [start + r["offset"] + 4 + struct.unpack_from("<i", code, r["offset"])[0] for r in operands]
    bound = [check_operand(image, copy, r, d) for r, d in zip(operands, where, strict=True)]
    return result, [m | dict(destination=hex(d), role=b) for m, d, b in zip(masks, where, bound, strict=True)]


def rejects(*args):
    try:
        bind(*args)
    except (ValueError, KeyError, struct.error, UnicodeDecodeError):
        return True
    return False


def report(image, body, operands):
    records, flips, dropped = [], 0, 0
    for copy, start in enumerate(STARTS):
        code = image.read(start, len(body))
        result, rows = bind(image, copy, start, body, operands, code)
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            require(rejects(image, copy, start, body, operands, bytes(bad)), f"accepted flip at {start + i:#x}")
            flips += 1
        for i in range(len(operands)):
            require(rejects(image, copy, start, body, operands[:i] + operands[i + 1:], code), "accepted omission")
            dropped += 1
        records.append(dict(start=start, end=start + len(body), component="bridge", label=LABEL, source_offset=0,
                            source_body_sha256=digest(body), target_body_sha256=digest(code), bytes=len(body),
                            equal_outside_operands=result["equal_non_relocation_bytes"], relocations=rows))
    return dict(target_sha256=SHA, rustc="1.95.0", operands=operands, records=records,
                controls=dict(byte_flips_rejected=flips, omitted_operands_rejected=dropped))


def rows_for_registry(document):
    here, out = HERE.relative_to(ROOT).as_posix(), []
    for i, r in enumerate(document["records"]):
        start = r["start"]
        out.append(dict(
            id=f"node115-i3917-bridge-eth-event-id-visit-seq-{start:x}", component=r["component"],
            target="node115", start=start, end=r["end"], label=f"{LABEL} ({start:#x})",
            source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
            boundary_basis="Complete #115 .eh_frame FDE; serde derive for a first-party type, relocation-qualified",
            evidence=f"{here}/records.json",
            source=dict(path=f"{here}/body.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=f"{here}/records.json", pointer=["records", i, "relocations"])))
    return out


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 verify.py --build', 'two clean builds agree, 945 compiled bytes', '0x1802900 945 bytes, 885 equal outside 15 operands', '0x2f86dd0 945 bytes, 885 equal outside 15 operands', '0x47d9c10 945 bytes, 885 equal outside 15 operands', "3 functions, 2835 bytes; {'byte_flips_rejected': 2835, 'omitted_operands_rejected': 45}"]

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
        body, rows = build()
        operands = [clean(r) for r in rows]
        again = build()
        require((again[0], [clean(r) for r in again[1]]) == (body, operands), "two builds differ")
        print("two clean builds agree,", len(body), "compiled bytes")
    else:
        body, operands = (HERE / "body.bin").read_bytes(), json.loads((HERE / "records.json").read_text())["operands"]
    document = report(Image(), body, operands)
    text = json.dumps(document, indent=1) + "\n"
    if args.write:
        (HERE / "body.bin").write_bytes(body)
        (HERE / "records.json").write_text(text)
    require((HERE / "body.bin").read_bytes() == body, "body.bin differs")
    require((HERE / "records.json").read_text() == text, "records.json differs")
    for r in document["records"]:
        start, size, equal, count = r["start"], r["bytes"], r["equal_outside_operands"], len(r["relocations"])
        print(f"{start:#x} {size} bytes, {equal} equal outside {count} operands")
    print(len(document["records"]), "functions,", sum(r["bytes"] for r in document["records"]), "bytes;",
          document["controls"])


if __name__ == "__main__":
    main()
