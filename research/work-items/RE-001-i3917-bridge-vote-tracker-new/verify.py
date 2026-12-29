"""Compare the rebuilt l1_vote_tracker state constructor with #115 0x3f0e380.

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

START = 0x3F0E380
COMPONENT = "l1-shared"
LABEL = ("l1-shared RawSignatureTracker constructor (owner from layout and caller, see README Owner): "
         "l1_vote_tracker state constructor: { name: String (from &str), two f64, L1Map::default() }, map built first "
         "and dropped on unwind; called once by 0x3691520 with the name l1_vote_tracker")
NAME = "7Tracker3new"
PLT, GOT = 4, 9
SLOTS = {"_rjem_malloc": 0x6355830, "handle_error": 0x141E264, "memcpy": "memcpy", "panic_in_cleanup": 0x1680CAB}
CALLS = {"drop_in_place": 0x36D72F0, "_Unwind_Resume": 0x63F0A50}


def build():
    """Compile the probe program and return the constructor from the ThinLTO output of the votes crate."""
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = {**os.environ, "CARGO_INCREMENTAL": "0", "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all"}
        subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "-p", "app", "--bin", "app",
                        "--target-dir", out, "--", "-Csave-temps"], check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
        found = []
        for path in sorted(Path(out, "release/deps").glob("app-*.votes-*.rcgu.o.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), {}):
                if NAME in name:
                    found.append((body, rows))
    require(len(found) == 1, "one constructor")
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
    return [dict(id=f"node115-i3917-bridge-vote-tracker-new-{r["start"]:x}", component=r["component"],
                 target="node115", start=r["start"], end=r["end"], label=f"{r["label"]} ({r["start"]:#x})",
                 source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
                 boundary_basis="Complete #115 .eh_frame FDE; relocation-qualified",
                 evidence=f"{here}/records.json",
                 source=dict(path=f"{here}/bodies.bin", encoding="binary", offset=0, length=r["bytes"],
                             body_sha256=r["source_body_sha256"]),
                 relocations=dict(path=f"{here}/records.json", pointer=["records", 0, "relocations"]))]


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 verify.py --write   (two clean builds of probe/, then compare with #115)', 'two clean builds agree, 224 compiled bytes', '0x3f0e380 224 bytes, 200 equal outside 6 operands, raw differences at [52, 53, 54, 55, 83, 84, 85, 86, 106, 107, 108, 109, 206, 207, 208, 209, 214, 215, 216, 217, 220, 221, 222, 223]: l1_vote_tracker state constructor: { name: String (from &str), two f64, L1Map::default() }, map built first and dropped on unwind; called once by 0x3691520 with the name l1_vote_tracker', "{'byte_flips_rejected': 224, 'omitted_operands_rejected': 6}", '', '$ python3 verify.py', '0x3f0e380 224 bytes, 200 equal outside 6 operands, raw differences at [52, 53, 54, 55, 83, 84, 85, 86, 106, 107, 108, 109, 206, 207, 208, 209, 214, 215, 216, 217, 220, 221, 222, 223]: l1_vote_tracker state constructor: { name: String (from &str), two f64, L1Map::default() }, map built first and dropped on unwind; called once by 0x3691520 with the name l1_vote_tracker', "{'byte_flips_rejected': 224, 'omitted_operands_rejected': 6}", '', '$ readelf -rW artifacts/node/115/hl-node | grep -E "^0*(64df480|64df498|64df4c0|64df508) "', '00000000064df480  0000000000000008 R_X86_64_RELATIVE                         6355830', '00000000064df498  0000000000000008 R_X86_64_RELATIVE                         141e264', '00000000064df4c0  0000000000000008 R_X86_64_RELATIVE                         1680cab', '00000000064df508  0000000700000006 R_X86_64_GLOB_DAT      0000000000000000 memcpy@GLIBC_2.14 + 0', '', '$ objdump -d --no-show-raw-insn -M intel --start-address=0x3691dee --stop-address=0x3691e15 artifacts/node/115/hl-node', '0000000003691dee <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b6642>:', ' 3691dee:\tmovsd  xmm0,QWORD PTR [r12+0x30]', ' 3691df5:\tmovsd  xmm1,QWORD PTR [r12+0x38]', ' 3691dfc:\tlea    rsi,[rip+0xfffffffffd10b579]        # 79d37c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x55ab0b4>', ' 3691e03:\tlea    rdi,[rsp+0x80]', ' 3691e0b:\tmov    edx,0xf', ' 3691e10:\tcall   3f0e380 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e3a0b0>', '', '$ read 15 bytes at VA 0x79d37c (file offset 0x79d37c from readelf -lW LOAD segments)', "b'l1_vote_tracker'", '', '$ python3 research/work-items/RE-001-i3917-bridge-vote-tracker-new/verify.py   (bridge-lead 2026-12-23: component bridge -> l1-shared, label prefix; bodies unchanged)', '0x3f0e380 224 bytes, 200 equal outside 6 operands, raw differences at [52, 53, 54, 55, 83, 84, 85, 86, 106, 107, 108, 109, 206, 207, 208, 209, 214, 215, 216, 217, 220, 221, 222, 223]: l1-shared RawSignatureTracker constructor (owner from layout and caller, see README Owner): l1_vote_tracker state constructor: { name: String (from &str), two f64, L1Map::default() }, map built first and dropped on unwind; called once by 0x3691520 with the name l1_vote_tracker', "{'byte_flips_rejected': 224, 'omitted_operands_rejected': 6}", 'exit 0']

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
