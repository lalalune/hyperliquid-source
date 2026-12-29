"""Compare the rebuilt bool wrapper around the two-kind signature tracker add with #115 0x3f0e460.

Default: check the committed compiler output against #115. --build: compile the probe twice and require the
committed output. --write: store new output. Equal instructions do not prove the type names, the map key/value types or the function name.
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
from functions import SHA  # noqa: E402

START = 0x3F0E460
COMPONENT = "l1-shared"
LABEL = ("l1-shared RawSignatureTracker vote accept (owner from callee and caller, see README Owner): "
         "signature vote accept wrapper: match add(t, signers, weights, set) { Some(_votes) => true, None => false } "
         "around the two-kind signature tracker add 0x368eeb0, dropping both vote maps inline; called by 0x3691520")
NAME = "4wrap6accept"
PLT, GOT = 4, 9
SLOTS = {"je_sdallocx": 104193584, "panic_in_cleanup": 0x1680CAB}
CALLS = {"probe3add": 0x368EEB0, "dying_next": 0x39094E0, "drop_in_place": 0x3F1C650, "_Unwind_Resume": 0x63F0A50}


def build():
    """Compile the probe program and return the wrapper from the ThinLTO output of the probe crate."""
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = {**os.environ, "CARGO_INCREMENTAL": "0", "RUSTFLAGS": "-C save-temps"}
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out],
                       check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
        found = []
        for path in sorted(Path(out, "release/deps").glob("signature_pair_probe-*.signature_pair_probe.*-cgu.*.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), {}):
                if NAME in name:
                    found.append((body, rows))
    require(len(found) == 1, "one wrapper")
    return found[0]


def normal(name):
    """Symbol without LLVM suffixes and crate disambiguators of the probe crate, which depend on the checkout path."""
    name = re.sub(r"Cs[0-9A-Za-z]+_5votes", "Cs_5votes", name.split(".llvm.")[0])
    return re.sub(r"17h[0-9a-f]{16}E", "17h<hash>E", name)


def clean(row):
    return dict(offset=row["offset"], kind=row["kind"], addend=row["addend"], symbol=normal(row["symbol"]))


def one(table, name):
    hits = [v for k, v in table.items() if k in name]
    require(len(hits) == 1, "source symbol " + name)
    return hits[0]


def check_operand(image, row, code):
    """Describe the #115 destination of one operand, or fail."""
    dest = START + row["offset"] + 4 + struct.unpack_from("<i", code, row["offset"])[0]
    if row["kind"] == GOT:
        value = one(SLOTS, row["symbol"])
        require(image.dynamic.get(dest) == value, "slot value")
        return dict(destination=hex(dest), role="GOT slot -> " + (value if isinstance(value, str) else hex(value)))
    require(row["kind"] == PLT, "operand kind")
    require(dest == one(CALLS, row["symbol"]), "callee")
    return dict(destination=hex(dest), role="callee")


def bind(image, body, operands, code):
    require(image.ends.get(START) == START + len(body) == START + len(code), "complete FDE")
    masks = [dict(offset=r["offset"], kind=r["kind"], addend=r["addend"], width=4) for r in operands]
    result = compare(body, code, masks)
    require(result["relocation_qualified"], "instructions")
    return result, [m | check_operand(image, r, code) for m, r in zip(masks, operands, strict=True)]


def rejects(*args):
    try:
        bind(*args)
    except (ValueError, KeyError, struct.error):
        return True
    return False


def report(image, body, operands):
    code = image.read(START, len(body))
    result, rows = bind(image, body, operands, code)
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(rejects(image, body, operands, bytes(bad)), f"accepted flip at {START + i:#x}")
    for i in range(len(operands)):
        require(rejects(image, body, operands[:i] + operands[i + 1:], code), "accepted omission")
    record = dict(start=START, end=START + len(body), component=COMPONENT, name=NAME, label=LABEL, source_offset=0,
                  source_body_sha256=digest(body), target_body_sha256=digest(code), bytes=len(body),
                  equal_outside_operands=result["equal_non_relocation_bytes"],
                  raw_difference_offsets=result["raw_difference_offsets"], relocations=rows)
    return dict(target_sha256=SHA, rustc="1.95.0", operands=operands, records=[record],
                controls=dict(byte_flips_rejected=len(code), omitted_operands_rejected=len(operands)))


def rows_for_registry(document):
    here, r = HERE.relative_to(ROOT).as_posix(), document["records"][0]
    return [dict(id=f"node115-i3917-bridge-signature-accept-{r["start"]:x}", component=r["component"],
                 target="node115", start=r["start"], end=r["end"], label=f"{r["label"]} ({r["start"]:#x})",
                 source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
                 boundary_basis="Complete #115 .eh_frame FDE; relocation-qualified",
                 evidence=f"{here}/records.json",
                 source=dict(path=f"{here}/bodies.bin", encoding="binary", offset=0, length=r["bytes"],
                             body_sha256=r["source_body_sha256"]),
                 relocations=dict(path=f"{here}/records.json", pointer=["records", 0, "relocations"]))]


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    if args.build or args.write:
        body, rows = build()
        operands = [clean(r) for r in rows]
        again, rows2 = build()
        require((body, operands) == (again, [clean(r) for r in rows2]), "two builds differ")
        print("two clean builds agree,", len(body), "compiled bytes")
    else:
        body = (HERE / "bodies.bin").read_bytes()
        operands = json.loads((HERE / "records.json").read_text(encoding="utf-8"))["operands"]
    document = report(Image(), body, operands)
    text = json.dumps(document, indent=1) + "\n"
    if args.write:
        (HERE / "bodies.bin").write_bytes(body)
        (HERE / "records.json").write_text(text, encoding="utf-8")
    require((HERE / "bodies.bin").read_bytes() == body, "bodies.bin differs")
    require((HERE / "records.json").read_text(encoding="utf-8") == text, "records.json differs")
    r = document["records"][0]
    print(f"{r["start"]:#x} {r["bytes"]} bytes, {r["equal_outside_operands"]} equal outside {len(r["relocations"])} "
          f"operands, raw differences at {r["raw_difference_offsets"]}: {r["label"]}")
    print(document["controls"])


if __name__ == "__main__":
    main()
