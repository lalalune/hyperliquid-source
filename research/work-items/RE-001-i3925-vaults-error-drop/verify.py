#!/usr/bin/env python3
"""Verify the address-taking Error drop used at 0x44acb25, without placement."""
import argparse
import hashlib
import io
import json
import os
import re
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


if not __debug__:
    raise SystemExit("Assertions required")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare

copies = runpy.run_path(str(ROOT / "research/work-items/RE-010-node115-error-drop-copies/verify.py"))
d, u, objlib = copies["d"], copies["u"], copies["last"]
OUTER, IO, INNER = 0x42320D0, 0x4232440, 0x4233F10
FREE, RESUME = 0x64DF4A0, 0x63F0A50
TABLES = {32: (0x7C7828, 156), 83: (0x7C7A98, 26),
          367: (0x7C7B90, 7), 429: (0x7C7B00, 36)}
SIZES = {OUTER: 842, IO: 209, INNER: 226}
OFFSETS = {OUTER: [32, 83, 119, 243, 309, 348, 367, 390, 429, 453, 498, 613, 755, 768, 830, 838],
           IO: [107, 134, 181, 197, 205], INNER: [101, 169, 214, 222]}


def extract(objs):
    rows = {}
    for path in objs:
        obj = objlib.Object(path.read_bytes())
        for sym, body, _, cie, cfi, lsda in u.object_frames(obj, set(SIZES.values())):
            start, = [a for a, size in SIZES.items() if size == len(body)]
            assert start not in rows and "drop_in_place" in sym
            if start == OUTER:
                row, = copies["functions"](obj)
                assert bytes.fromhex(row["body"]) == body
                rels = row["relocations"]
                tables = row["data"]
            else:
                section = ".text." + sym
                rels = [dict(offset=p, kind=k, width=4, symbol=s, addend=add)
                        for p, k, s, _, _, add in objlib.relocations(obj, section)]
                tables = {}
            rows[start] = dict(symbol=sym, body=body.hex(), relocations=rels, tables=tables,
                               cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex())
    return rows


def build(control=False):
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        if control:
            cmd += ["--features", "control"]
        print("clean build", *cmd, flush=True)
        run = subprocess.run(cmd, env=env, cwd=HERE, capture_output=True, text=True)
        if run.returncode:
            print(run.stderr, file=sys.stderr)
            run.check_returncode()
        subprocess.run(["ar", "x", "release/libnode115_error_drop.a"], cwd=tmp, check=True)
        return extract(Path(tmp).glob("node115_error_drop-*.node115_error_drop.*.o"))


def bindings(frames):
    elf = ELFFile(io.BytesIO(frames.image.blob))
    got = elf.get_section_by_name(".got")
    assert got["sh_addr"] <= FREE <= got["sh_addr"] + got["sh_size"] - 8
    assert frames.image.relative()[FREE] == 0x635DE30
    branch = frames.read(RESUME, 6)
    assert branch[:2] == b"\xff\x25"
    slot = RESUME + 6 + struct.unpack_from("<i", branch, 2)[0]
    assert slot == 0x64EE178
    plt = elf.get_section_by_name(".rela.plt")
    jump, = [r for r in plt.iter_relocations() if r["r_offset"] == slot]
    assert jump["r_info_type"] == 7
    assert elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
    caller = 0x44AC610
    assert frames.get(caller)["size"] == 1960
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = list(cs.disasm_lite(frames.read(caller, 1960), caller))
    assert (0x44ACB25, 5, "call", hex(OUTER)) in code
    assert (0x44ACB13, 7, "mov", "word ptr [rsp + 0x60], 0xb0") in code
    assert (0x44ACB20, 5, "lea", "rdi, [rsp + 0x60]") in code
    print("0x44acb25 calls", hex(OUTER), "with tag 176, sdallocx GOT and unwind PLT verified")


def verify_operands(row, rows, start, target, frames):
    assert [r["offset"] for r in row["relocations"]] == OFFSETS[start]
    destinations = []
    for r in row["relocations"]:
        p, symbol = r["offset"], r["symbol"]
        dest = start + p + 4 + struct.unpack_from("<i", target, p)[0]
        if start == OUTER and p in TABLES:
            table, count = TABLES[p]
            assert r["kind"] == 2 and dest == table
            assert symbol.startswith(".rodata." + row["symbol"] + "+")
            offsets = row["tables"][str(p)]["table"]
            cells = struct.unpack(f"<{count}i", frames.read(table, 4*count))
            assert offsets == [table + c - start for c in cells]
            assert _strict_all(0 <= label < len(target) for label in offsets)
        else:
            assert r["addend"] == -4
            if p in (309, 390, 453, 498, 768):
                callee = IO if p in (309, 390, 453) else INNER
                assert dest == callee and r["kind"] == 4
                assert symbol.removeprefix(".text.") == rows[callee]["symbol"]
            elif p == len(target) - 4:
                assert (symbol, r["kind"], dest) == ("_Unwind_Resume", 4, RESUME)
            else:
                assert (symbol, r["kind"], dest) == ("_rjem_sdallocx", 9, FREE)
        destinations.append(hex(dest))
    return destinations


def report(rows, control):
    frames = u.Frames(d.read_target(d.NODE.read_bytes()))
    bindings(frames)
    blob = b""
    records = []
    for a, size in SIZES.items():
        native = frames.get(a)
        assert native["size"] == size
        row = rows[a]
        body = bytes.fromhex(row["body"])
        assert len(body) == size
        assert u.compare(native, frames.read, *(bytes.fromhex(row[k]) for k in ("cie", "cfi", "lsda"))) == 0
        target = frames.read(a, size)
        rels = row["relocations"]
        assert _strict_all(body[r["offset"]:r["offset"]+4] == bytes(4) for r in rels)
        comparison = compare(body, target, rels)
        assert comparison["relocation_qualified"]
        dests = verify_operands(row, rows, a, target, frames)
        for i in range(size):
            corrupt = bytearray(target)
            corrupt[i] ^= 1
            if compare(body, corrupt, rels)["relocation_qualified"]:
                try:
                    verify_operands(row, rows, a, corrupt, frames)
                except AssertionError:
                    continue
                raise AssertionError(("missed mutation", a, i))
        print(hex(a), "size", size, "raw", comparison["raw_equal_bytes"], "rejected", size,
              "CIE/CFI/LSDA equal", dests)
        records.append(dict(row, start=a, end=a+size, source_offset=len(blob),
                            source_body_sha256=hashlib.sha256(body).hexdigest(),
                            target_body_sha256=hashlib.sha256(target).hexdigest(),
                            comparison=comparison, destinations=dests, fde=native["fde"],
                            lsda_va=native["lsda"], control_only=a != OUTER))
        blob += body
    bad = control[OUTER]
    result = compare(bytes.fromhex(bad["body"]), frames.read(OUTER, 842), bad["relocations"])
    assert result["non_relocation_difference_offsets"] == [300, 301, 381, 382, 449]
    print("225 jump labels equal. Control without io_drop rejected at",
          result["non_relocation_difference_offsets"])
    return blob, dict(target_sha256=d.SHA, records=records, control=result)


def verify_records(archived, replay):
    """Allow a bijective legacy Rust hash rename at the three declared roles."""
    expected = json.loads(archived)
    actual = json.loads(replay)
    assert (json.dumps(actual, indent=2) + "\n").encode() == replay
    renames = {}
    before_hashes, after_hashes = set(), set()
    for old, new in zip(expected["records"], actual["records"], strict=True):
        assert old["start"] == new["start"]
        a, b = (re.fullmatch(r"(_ZN4core3ptr\d+drop_in_place\$LT\$.+\$GT\$17h)([0-9a-f]{16})E",
                             row["symbol"]) for row in (old, new))
        assert a and b and a[1] == b[1], "changed drop role"
        before_hashes.add(a[2])
        after_hashes.add(b[2])
        renames[new["symbol"]] = old["symbol"]
    assert len(renames) == len(before_hashes) == len(after_hashes) == 3
    for row in actual["records"]:
        row["symbol"] = renames[row["symbol"]]
        for field in row["relocations"]:
            section, plus, suffix = field["symbol"].partition("+")
            for prefix in (".text.", ".rodata."):
                if section.startswith(prefix):
                    name = section.removeprefix(prefix)
                    assert name in renames, "unbound drop reference"
                    field["symbol"] = prefix + renames[name] + plus + suffix
    assert (json.dumps(actual, indent=2) + "\n").encode() == archived
    print("verified three drop symbols and their section references")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(HERE.name, d.SHA, "capstone", capstone.__version__)
    compiled = build()
    assert compiled == build(), "object rebuild differs"
    blob, doc = report(compiled, build(control=True))
    for name, content in [("bodies.bin", blob), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(content)
        if name == "records.json":
            verify_records((HERE / name).read_bytes(), content)
        else:
            assert (HERE / name).read_bytes() == content
    print("two clean builds and negative build verified")
