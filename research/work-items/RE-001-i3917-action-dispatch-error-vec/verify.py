"""Compare the rebuilt one-element Vec<Error> helper with #115 0x420cba0.

Default: check the committed compiler output against #115. --build: compile the probe twice and require the
committed output. --write: store new output. Equal instructions do not prove the error type or the function name.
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

START = 0x420CBA0
COMPONENT = "action-dispatch"
LABEL = ("vec![error] for the shared 0x70-byte Error: never-inlined helper from another crate, called through the GOT "
         "slot 0x64e7b10 by the action-dispatch function 0x2c28f20")
NAME = "4errs3one"
PLT, GOT = 4, 9
SLOTS = {"_rjem_malloc": 0x6355830, "handle_alloc_error": 0x141E251, "panic_in_cleanup": 0x1680CAB}
CALLS = {"drop_in_place": 0x42320D0, "_Unwind_Resume": 0x63F0A50}


def build():
    """Compile the probe program and return the helper from the ThinLTO output of the errs crate."""
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = {**os.environ, "CARGO_INCREMENTAL": "0", "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all"}
        subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "-p", "app", "--bin", "app",
                        "--target-dir", out, "--", "-Csave-temps"], check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
        found = []
        for path in sorted(Path(out, "release/deps").glob("app-*.errs-*.rcgu.o.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), {}):
                if NAME in name:
                    found.append((body, rows))
    require(len(found) == 1, "one helper")
    return found[0]


def normal(name):
    """Symbol without LLVM suffixes and crate disambiguators of the probe crate, which depend on the checkout path."""
    name = re.sub(r"Cs[0-9A-Za-z]+_4errs", "Cs_4errs", name.split(".llvm.")[0])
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
        return dict(destination=hex(dest), role=f"GOT slot -> {value:#x}")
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
    return [dict(id=f"node115-i3917-action-dispatch-error-vec-{r["start"]:x}", component=r["component"],
                 target="node115", start=r["start"], end=r["end"], label=f"{r["label"]} ({r["start"]:#x})",
                 source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
                 boundary_basis="Complete #115 .eh_frame FDE; relocation-qualified",
                 evidence=f"{here}/records.json",
                 source=dict(path=f"{here}/bodies.bin", encoding="binary", offset=0, length=r["bytes"],
                             body_sha256=r["source_body_sha256"]),
                 relocations=dict(path=f"{here}/records.json", pointer=["records", 0, "relocations"]))]


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 verify.py --write', 'two clean builds agree, 153 compiled bytes', '0x420cba0 153 bytes, 133 equal outside 5 operands, raw differences at [17, 18, 19, 20, 122, 123, 124, 125, 135, 136, 137, 143, 144, 145, 146, 149, 150, 151, 152]: vec![error] for the shared 0x70-byte Error: never-inlined helper from another crate, called through the GOT slot 0x64e7b10 by the action-dispatch function 0x2c28f20', "{'byte_flips_rejected': 153, 'omitted_operands_rejected': 5}", '', '$ python3 verify.py', '0x420cba0 153 bytes, 133 equal outside 5 operands, raw differences at [17, 18, 19, 20, 122, 123, 124, 125, 135, 136, 137, 143, 144, 145, 146, 149, 150, 151, 152]: vec![error] for the shared 0x70-byte Error: never-inlined helper from another crate, called through the GOT slot 0x64e7b10 by the action-dispatch function 0x2c28f20', "{'byte_flips_rejected': 153, 'omitted_operands_rejected': 5}", '', '$ readelf -rW artifacts/node/115/hl-node | grep -E "^0*(64e7b10|64df480|64df490|64df4c0) "', '00000000064df480  0000000000000008 R_X86_64_RELATIVE                         6355830', '00000000064df490  0000000000000008 R_X86_64_RELATIVE                         141e251', '00000000064df4c0  0000000000000008 R_X86_64_RELATIVE                         1680cab', '00000000064e7b10  0000000000000008 R_X86_64_RELATIVE                         420cba0', '', '$ objdump -d --no-show-raw-insn -M intel --start-address=0x2c2991b --stop-address=0x2c29938 artifacts/node/115/hl-node', ' 2c2991b:\tmov    WORD PTR [rsp+0x70],0x6e', ' 2c29922:\tlea    rsi,[rsp+0x70]', ' 2c29927:\tmov    r12,QWORD PTR [rsp+0x220]', ' 2c2992f:\tmov    rdi,r12', ' 2c29932:\tcall   QWORD PTR [rip+0x38be1d8]        # 64e7b10 <__register_atfork@plt+0xf5f80>', '', '$ objdump -d --no-show-raw-insn -M intel --start-address=0x2c29d70 --stop-address=0x2c29d8f artifacts/node/115/hl-node', ' 2c29d70:\tcmp    DWORD PTR [rbp+0x0],0x2', ' 2c29d74:\tjne    2c2a8b7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x311db79>', ' 2c29d7a:\tmov    WORD PTR [rsp+0x70],0x6e', ' 2c29d81:\tlea    rsi,[rsp+0x70]', ' 2c29d86:\tmov    rdi,r12', ' 2c29d89:\tcall   QWORD PTR [rip+0x38bdd81]        # 64e7b10 <__register_atfork@plt+0xf5f80>']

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
