"""Compare the rebuilt LazyLock initialiser of a parking_lot RwLock<HashMap> with #115 0x154d2a0.

Default: check the committed compiler output against #115. --build: compile the probe twice and require the
committed output. --write: store new output. Equal instructions do not prove the map key or value types.
"""
import argparse
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from objects import HERE, ROOT, Image, functions_in  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402
from functions import SHA  # noqa: E402

START = 0x154D2A0
COMPONENT = "foundation"
LABEL = ("LazyLock initialiser closure returning RwLock::new(HashMap::new()) with std RandomState; static 0x64f00b0, "
         "read by 0x1546aa0 with the parking_lot 0.12 RwLock fast path")
NAME = "_ZN4core3ops8function6FnOnce9call_once"
PC32, PLT, GOTTPOFF = 2, 4, 22
KEYS_TPOFF = -0x450
KEYS_INIT = 0x15D2E70
EMPTY_GROUP = 0x450150


def build():
    """Compile the probe program and return the one 101-byte call_once shim that reads the RandomState keys."""
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = {**os.environ, "CARGO_INCREMENTAL": "0", "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all"}
        subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "--bin", "lazymap", "--target-dir", out,
                        "--", "-Csave-temps"], check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
        found = []
        for path in sorted(Path(out, "release/deps").glob("lazymap-*.lazymap.*.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), {}):
                if name.startswith(NAME) and any("RandomState3new4KEYS" in r["symbol"] for r in rows):
                    found.append((body, rows))
    require(len(found) == 1, "one initialiser shim")
    return found[0]


def normal(name):
    """Symbol without LLVM suffixes, anonymous-constant hashes and legacy hashes, which depend on the checkout path."""
    name = re.sub(r"\.Lanon\.[0-9a-f]+\.[0-9]+", ".Lanon", name.split(".llvm.")[0])
    return re.sub(r"17h[0-9a-f]{16}E$", "17h<hash>E", name)


def clean(row):
    """Operand without crate disambiguators and LLVM suffixes, which depend on the checkout path."""
    out = dict(offset=row["offset"], kind=row["kind"], addend=row["addend"], symbol=normal(row["symbol"]))
    if row["kind"] == PC32:
        data, _ = row["data"]
        out["constant"] = data.hex()
    return out


def masks_for(operands):
    require(len({r["offset"] for r in operands}) == len(operands), "duplicate operand offset")
    return [dict(offset=r["offset"], kind=r["kind"], addend=r["addend"], width=4,
                 **({"relaxation": "gottpoff-ie-le"} if r["kind"] == GOTTPOFF else {})) for r in operands]


def check_operand(image, row, code):
    """Describe the #115 value of one operand, or fail."""
    kind, field = row["kind"], struct.unpack_from("<i", code, row["offset"])[0]
    if kind == GOTTPOFF:
        require("RandomState3new4KEYS" in row["symbol"] and field == KEYS_TPOFF, "thread-local offset of the keys")
        return dict(destination=hex(field & 0xFFFFFFFF), role=f"tp{field:#x}: std RandomState KEYS thread-local")
    dest = START + row["offset"] + 4 + field
    if kind == PLT:
        require("get_or_init_slow" in row["symbol"] and dest == KEYS_INIT and dest in image.ends, "keys initialiser")
        return dict(destination=hex(dest), role="std thread_local lazy Storage::get_or_init_slow for KEYS")
    require(kind == PC32, "operand kind")
    base = dest - (row["addend"] + 4)
    constant = bytes.fromhex(row["constant"])
    require(len(constant) == 32 and constant == bytes(32), "empty table constant in the object")
    require(image.read(base, 32) == bytes(32) and image.dynamic.get(base) == EMPTY_GROUP, "empty table constant")
    require(image.read(EMPTY_GROUP, 16) == bytes([0xFF]) * 16, "hashbrown empty control group")
    return dict(destination=hex(dest), role=f"empty RawTable constant at {base:#x} (ctrl -> {EMPTY_GROUP:#x})")


def bind(image, body, operands, code):
    require(image.ends.get(START) == START + len(body) == START + len(code), "complete FDE")
    masks = masks_for(operands)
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
    flips = 0
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(rejects(image, body, operands, bytes(bad)), f"accepted flip at {START + i:#x}")
        flips += 1
    for i in range(len(operands)):
        require(rejects(image, body, operands[:i] + operands[i + 1:], code), "accepted omission")
    record = dict(start=START, end=START + len(body), component=COMPONENT, name=NAME, label=LABEL, source_offset=0,
                  source_body_sha256=digest(body), target_body_sha256=digest(code), bytes=len(body),
                  equal_outside_operands=result["equal_non_relocation_bytes"],
                  raw_difference_offsets=result["raw_difference_offsets"], relocations=rows)
    return dict(target_sha256=SHA, rustc="1.95.0", operands=operands, records=[record],
                controls=dict(byte_flips_rejected=flips, omitted_operands_rejected=len(operands)))


def rows_for_registry(document):
    here, r = HERE.relative_to(ROOT).as_posix(), document["records"][0]
    return [dict(id=f"node115-i3917-foundation-lazy-lock-map-init-{r["start"]:x}", component=r["component"],
                 target="node115", start=r["start"], end=r["end"], label=f"{r["label"]} ({r["start"]:#x})",
                 source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
                 boundary_basis="Complete #115 .eh_frame FDE; relocation-qualified, TLS IE->LE relaxation checked",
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
        operands = json.loads((HERE / "records.json").read_text())["operands"]
    document = report(Image(), body, operands)
    text = json.dumps(document, indent=1) + "\n"
    if args.write:
        (HERE / "bodies.bin").write_bytes(body)
        (HERE / "records.json").write_text(text)
    require((HERE / "bodies.bin").read_bytes() == body, "bodies.bin differs")
    require((HERE / "records.json").read_text() == text, "records.json differs")
    r = document["records"][0]
    print(f"{r["start"]:#x} {r["bytes"]} bytes, {r["equal_outside_operands"]} equal outside {len(r["relocations"])} "
          f"operands, raw differences at {r["raw_difference_offsets"]}: {r["label"]}")
    print(document["controls"])


if __name__ == "__main__":
    main()
