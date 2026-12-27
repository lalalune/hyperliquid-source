"""Compare the rebuilt Error::Bytes(slice.to_vec()) helper with its two #115 copies 0x3be5730 and 0x3ced3b0.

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

STARTS = (0x3BE5730, 0x3CED3B0)
CALLER = 0x3BE5340
SITES = dict([(0x3BE5730, 0x3BE55F7), (0x3CED3B0, 0x3BE558A)])
COMPONENT = "action-wire"
LABEL = ("Error::Bytes(bytes.to_vec()) cold helper of the action-wire byte decoder 0x3be5340: copies a non-empty "
         "slice into the 0x86 variant of the shared 0x70-byte Error")
NAME = "5bytes9bytes_err"
GOT = 9
SLOTS = dict(_rjem_malloc=0x6355830, memcpy="memcpy", handle_error=0x141E264)


def build():
    """Compile the probe program and return the helper from the ThinLTO output of the bytes crate."""
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "-p", "app", "--bin", "app",
                        "--target-dir", out, "--", "-Csave-temps"], check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
        found = []
        for path in sorted(Path(out, "release/deps").glob("app-*.bytes-*.rcgu.o.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), dict()):
                if NAME in name:
                    found.append((body, rows))
    require(len(found) == 1, "one helper")
    return found[0]


def normal(name):
    """Symbol without LLVM suffixes and crate disambiguators, which depend on the toolchain build."""
    name = re.sub(r"Cs[0-9A-Za-z]+_5alloc", "Cs_5alloc", name.split(".llvm.")[0])
    return re.sub(r"17h[0-9a-f]+E", "17h<hash>E", name)


def clean(row):
    return dict(offset=row["offset"], kind=row["kind"], addend=row["addend"], symbol=normal(row["symbol"]))


def one(table, name):
    hits = [v for k, v in table.items() if k in name]
    require(len(hits) == 1, "source symbol " + name)
    return hits[0]


def check_operand(image, start, row, code):
    """Describe the #115 destination of one operand, or fail."""
    require(row["kind"] == GOT, "operand kind")
    dest = start + row["offset"] + 4 + struct.unpack_from("<i", code, row["offset"])[0]
    value = one(SLOTS, row["symbol"])
    require(image.dynamic.get(dest) == value, "slot value")
    role = "GOT slot -> %#x" % value if isinstance(value, int) else "GOT " + value
    return dict(destination=hex(dest), role=role)


def bind(image, start, body, operands, code):
    require(image.ends.get(start) == start + len(body) == start + len(code), "complete FDE")
    masks = [dict(offset=r["offset"], kind=r["kind"], addend=r["addend"], width=4) for r in operands]
    result = compare(body, code, masks)
    require(result["relocation_qualified"], "instructions")
    return result, [m | check_operand(image, start, r, code) for m, r in zip(masks, operands, strict=True)]


def rejects(*args):
    try:
        bind(*args)
    except (ValueError, KeyError, struct.error):
        return True
    return False


def call_site(image, start):
    """The caller's direct call to this copy."""
    site = SITES[start]
    code = image.read(site, 5)
    require(code[0] == 0xE8 and site + 5 + struct.unpack_from("<i", code, 1)[0] == start, "call site")
    return hex(site)


def report(image, body, operands):
    records, flips = [], 0
    for start in STARTS:
        code = image.read(start, len(body))
        result, rows = bind(image, start, body, operands, code)
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            require(rejects(image, start, body, operands, bytes(bad)), "accepted flip at %#x" % (start + i))
        for i in range(len(operands)):
            require(rejects(image, start, body, operands[:i] + operands[i + 1:], code), "accepted omission")
        flips += len(code)
        records.append(dict(start=start, end=start + len(body), component=COMPONENT, name=NAME, label=LABEL,
                            caller=hex(CALLER), call_site=call_site(image, start), source_offset=0,
                            source_body_sha256=digest(body), target_body_sha256=digest(code), bytes=len(body),
                            equal_outside_operands=result["equal_non_relocation_bytes"],
                            raw_difference_offsets=result["raw_difference_offsets"], relocations=rows))
    return dict(target_sha256=SHA, rustc="1.95.0", operands=operands, records=records,
                controls=dict(byte_flips_rejected=flips, omitted_operands_rejected=len(operands) * len(STARTS)))


def rows_for_registry(document):
    here = HERE.relative_to(ROOT).as_posix()
    rows = []
    for i, r in enumerate(document["records"]):
        rows.append(dict(id="node115-i3917-action-wire-bytes-error-%x" % r["start"], component=r["component"],
                         target="node115", start=r["start"], end=r["end"],
                         label="%s (%#x)" % (r["label"], r["start"]),
                         source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
                         boundary_basis="Complete #115 .eh_frame FDE; relocation-qualified",
                         evidence=here + "/records.json",
                         source=dict(path=here + "/bodies.bin", encoding="binary", offset=0, length=r["bytes"],
                                     body_sha256=r["source_body_sha256"]),
                         relocations=dict(path=here + "/records.json", pointer=["records", i, "relocations"])))
    return rows


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 verify.py --write', 'two clean builds agree, 93 compiled bytes', '0x3be5730 93 bytes, 81 equal outside 3 operands, raw differences at [22, 23, 24, 25, 45, 46, 47, 48, 89, 90, 91, 92], called from 0x3be55f7', '0x3ced3b0 93 bytes, 81 equal outside 3 operands, raw differences at [22, 23, 24, 25, 45, 46, 47, 48, 89, 90, 91, 92], called from 0x3be558a', "{'byte_flips_rejected': 186, 'omitted_operands_rejected': 6}", '', '$ python3 verify.py', '0x3be5730 93 bytes, 81 equal outside 3 operands, raw differences at [22, 23, 24, 25, 45, 46, 47, 48, 89, 90, 91, 92], called from 0x3be55f7', '0x3ced3b0 93 bytes, 81 equal outside 3 operands, raw differences at [22, 23, 24, 25, 45, 46, 47, 48, 89, 90, 91, 92], called from 0x3be558a', "{'byte_flips_rejected': 186, 'omitted_operands_rejected': 6}", '', '$ objdump -d --no-show-raw-insn -M intel --start-address=0x3be55f2 --stop-address=0x3be55fc artifacts/node/115/hl-node', ' 3be55f2:\tmov    esi,edi', ' 3be55f4:\tmov    rdx,r14', ' 3be55f7:\tcall   3be5730 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2162d00>', '', '$ objdump -d --no-show-raw-insn -M intel --start-address=0x3be5584 --stop-address=0x3be558f artifacts/node/115/hl-node', ' 3be5584:\tmov    rsi,r15', ' 3be5587:\tmov    rdx,r14', ' 3be558a:\tcall   3ced3b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x205b080>', '', '$ readelf -rW artifacts/node/115/hl-node | grep -E 64df480/64df498/64df508', '00000000064df480  0000000000000008 R_X86_64_RELATIVE                         6355830', '00000000064df498  0000000000000008 R_X86_64_RELATIVE                         141e264', '00000000064df508  0000000700000006 R_X86_64_GLOB_DAT      0000000000000000 memcpy@GLIBC_2.14 + 0']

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
    for r in document["records"]:
        print("%#x %d bytes, %d equal outside %d operands, raw differences at %s, called from %s" % (
            r["start"], r["bytes"], r["equal_outside_operands"], len(r["relocations"]),
            r["raw_difference_offsets"], r["call_site"]))
    print(document["controls"])


if __name__ == "__main__":
    main()
