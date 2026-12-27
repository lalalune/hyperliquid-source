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


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 verify.py --write   (two clean builds of probe/, then compare with #115)', 'two clean builds agree, 520 compiled bytes', '0x3f0e460 520 bytes, 488 equal outside 8 operands, raw differences at [47, 48, 49, 50, 224, 225, 226, 227, 279, 280, 281, 282, 397, 398, 399, 400, 455, 456, 457, 458, 502, 503, 510, 511, 512, 513, 516, 517, 518, 519]: signature vote accept wrapper: match add(t, signers, weights, set) { Some(_votes) => true, None => false } around the two-kind signature tracker add 0x368eeb0, dropping both vote maps inline; called by 0x3691520', "{'byte_flips_rejected': 520, 'omitted_operands_rejected': 8}", '', '$ python3 verify.py', '0x3f0e460 520 bytes, 488 equal outside 8 operands, raw differences at [47, 48, 49, 50, 224, 225, 226, 227, 279, 280, 281, 282, 397, 398, 399, 400, 455, 456, 457, 458, 502, 503, 510, 511, 512, 513, 516, 517, 518, 519]: signature vote accept wrapper: match add(t, signers, weights, set) { Some(_votes) => true, None => false } around the two-kind signature tracker add 0x368eeb0, dropping both vote maps inline; called by 0x3691520', "{'byte_flips_rejected': 520, 'omitted_operands_rejected': 8}", '', '$ diff RE-010-node115-signature-tracker-pair-add/probe/src/main.rs probe/src/main.rs', '310a311,325', '> mod wrap {', '>     use super::*;', '>     #[inline(never)]', '>     pub fn accept(', '>         t: &mut AddressPairTracker,', '>         s: Signers<Address, Address>,', '>         q: &Weights,', '>         r: &&BTreeSet<Address>,', '>     ) -> bool {', '>         match add(t, s, q, r) {', '>             Some(_votes) => true,', '>             None => false,', '>         }', '>     }', '> }', '329a345', '>         black_box(wrap::accept(&mut t, black_box(Signers { first: None, second: None }), &weights, &&validators));', '$ diff RE-010-node115-signature-tracker-pair-add/probe/Cargo.toml probe/Cargo.toml', '14a15', '> codegen-units = 64', '', '$ objdump -d --no-show-raw-insn -M intel --start-address=0x3f0e470 --stop-address=0x3f0e493 artifacts/node/115/hl-node', '0000000003f0e470 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e39fc0>:', ' 3f0e470:\tmov    r8,rcx', ' 3f0e473:\tmov    rcx,rdx', ' 3f0e476:\tmov    rdx,rsi', ' 3f0e479:\tmov    rsi,rdi', ' 3f0e47c:\tmovabs r13,0x8000000000000000', ' 3f0e486:\tlea    rdi,[rsp+0xb0]', ' 3f0e48e:\tcall   368eeb0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b9580>', '$ objdump -d --no-show-raw-insn -M intel --start-address=0x3691f46 --stop-address=0x3691f56 artifacts/node/115/hl-node', '0000000003691f46 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b64ea>:', ' 3691f46:\tlea    rcx,[rsp+0x280]', ' 3691f4e:\tmov    rdi,r12', ' 3691f51:\tcall   3f0e460 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e39fd0>', '', 'NEGATIVE RESULTS (scratch variant builds from the RE-010 probe; objdump instruction diff with displacements masked, not part of the packet tools)', 'is_some codegen-units=16: target insns 114 probe 640 equal 28', 'is_some_add_never codegen-units=16: target insns 114 probe 21 equal 13', 'is_some_module codegen-units=16: target insns 114 probe 22 equal 11', 'is_some_module codegen-units=64: target insns 114 probe 106 equal 77', 'match_module codegen-units=16: target insns 114 probe 22 equal 11', 'match_module codegen-units=64: target insns 114 probe 115 equal 111', '', '$ python3 research/work-items/RE-001-i3917-bridge-signature-accept/verify.py   (bridge-lead 2026-12-23: component bridge -> l1-shared, label prefix; bodies unchanged)', '0x3f0e460 520 bytes, 488 equal outside 8 operands, raw differences at [47, 48, 49, 50, 224, 225, 226, 227, 279, 280, 281, 282, 397, 398, 399, 400, 455, 456, 457, 458, 502, 503, 510, 511, 512, 513, 516, 517, 518, 519]: l1-shared RawSignatureTracker vote accept (owner from callee and caller, see README Owner): signature vote accept wrapper: match add(t, signers, weights, set) { Some(_votes) => true, None => false } around the two-kind signature tracker add 0x368eeb0, dropping both vote maps inline; called by 0x3691520', "{'byte_flips_rejected': 520, 'omitted_operands_rejected': 8}", 'exit 0']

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
