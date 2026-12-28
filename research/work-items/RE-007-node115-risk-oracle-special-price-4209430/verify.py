#!/usr/bin/env python3
"""RE-007 #3916. Rebuild reference-oracle special-price f64 converter 0x4209430 and compare with node #115. MIT.

verify.py           rebuild twice, run unit tests, compare, and require saved packet files to be reproduced
verify.py --write   write bodies.bin and census.json (maintainer step)
"""
import bisect
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA = 0x4209430
END_VA = 0x42096C9
NEEDLE = "special_price_4209430"

EXPECTED_GOT_CALLER_SITE = 0x366F920
EXPECTED_GOT_CALLER_FDE = (0x366F900, 0x366FBE4)
EXPECTED_SELF_GOT_VA = 0x64E8CC8

EXPECTED_BASE2_OFFSET = 0x0C0
EXPECTED_BASE2_VA = 0x5C43C60
EXPECTED_ZERO_RODATA = {
    0x0F4: (0x4553C4, 8),
    0x0FF: (0x4553CC, 4),
}
EXPECTED_DROP1_OFFSET = 0x134
EXPECTED_DROP1_VA = 0x42320D0
EXPECTED_SCALE_OFFSET = 0x173
EXPECTED_SCALE_GOT_VA = 0x64E6468
EXPECTED_SCALE_VA = 0x421E9D0
EXPECTED_DROP2_OFFSETS = (0x1AA, 0x221)
EXPECTED_DROP2_VA = 0x3D57B80

RUSTC = ["rustc", "+1.95.0"]
ERRM_FLAGS = [
    "--edition=2021",
    "--crate-type=lib",
    "--crate-name=errm",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=16",
    "-Cembed-bitcode=yes",
]
MAIN_FLAGS = [
    "--edition=2021",
    "--crate-type=bin",
    "--crate-name=risk_oracle_special_price",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Clto=thin",
    "-Ccodegen-units=16",
    "--emit=obj",
]

sha = lambda b: hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit("FAILED: " + str(why))


def instructions(record):
    """Call-frame instructions of one FDE record: length, CIE, start, size, augmentation, instructions, padding."""
    need(record[16] < 128, "augmentation length")
    return record[17 + record[16]:].rstrip(b"\0")


class Node:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        need(sha(self.data) == SHA, "node digest")
        self.elf = ELFFile(io.BytesIO(self.data))
        self.secs = [
            s for s in self.elf.iter_sections()
            if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"
        ]
        hdr = self.elf.get_section_by_name(".eh_frame_hdr")
        self.hdr = hdr["sh_addr"]
        raw = hdr.data()
        n = struct.unpack_from("<I", raw, 8)[0]
        rows = [struct.unpack_from("<ii", raw, 12 + 8 * i) for i in range(n)]
        self.starts = [self.hdr + a for a, _ in rows]
        self.fdes = [self.hdr + b for _, b in rows]
        self.rel_dyn = {
            r["r_offset"]: (r["r_info_type"], r["r_addend"])
            for r in self.elf.get_section_by_name(".rela.dyn").iter_relocations()
        }

    def read(self, va, n):
        for s in self.secs:
            if s["sh_addr"] <= va and va + n <= s["sh_addr"] + s["sh_size"]:
                return self.data[s["sh_offset"] + va - s["sh_addr"]:][:n]
        need(False, f"unmapped {va:#x}")

    def fde(self, start):
        i = bisect.bisect_left(self.starts, start)
        need(i < len(self.starts) and self.starts[i] == start, f"no FDE at {start:#x}")
        f = self.fdes[i]
        size, = struct.unpack("<i", self.read(f + 12, 4))
        cie = f + 4 - struct.unpack("<i", self.read(f + 4, 4))[0]
        aug = self.read(cie + 9, 8).split(b"\0")[0]
        lsda = f + 17 + struct.unpack("<i", self.read(f + 17, 4))[0] if b"L" in aug else None
        return dict(start=start, end=start + size, fde=f, cie=cie, lsda=lsda)

    def unwind(self, f):
        size, = struct.unpack("<I", self.read(f, 4))
        return instructions(self.read(f, 4 + size))


def extract_obj(blob):
    e = ELFFile(io.BytesIO(blob))
    syms = e.get_section_by_name(".symtab")
    found = [
        s for s in syms.iter_symbols()
        if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and NEEDLE in s.name
    ]
    need(len(found) == 1, f"expected 1 match for {NEEDLE}, got {len(found)}")
    s = found[0]
    sec = e.get_section(s["st_shndx"])
    need(s["st_value"] == 0 and s["st_size"] == sec.data_size, "one function per section")
    r = e.get_section_by_name(".rela" + sec.name)
    rel = []
    for x in r.iter_relocations() if r else ():
        y = syms.get_symbol(x["r_info_sym"])
        label = y.name or e.get_section(y["st_shndx"]).name
        rel.append((x["r_offset"], x["r_info_type"], x["r_addend"], label))
    rel.sort()
    lsda = e.get_section_by_name(".gcc_except_table." + s.name)
    eh = e.get_section_by_name(".eh_frame")
    unwind = None
    for x in e.get_section_by_name(".rela.eh_frame").iter_relocations():
        y = syms.get_symbol(x["r_info_sym"])
        at = x["r_offset"] - 8
        if y["st_shndx"] == s["st_shndx"] and struct.unpack_from("<I", eh.data(), at + 12)[0] == s["st_size"]:
            unwind = instructions(eh.data()[at:at + 4 + struct.unpack_from("<I", eh.data(), at)[0]])
            break
    need(unwind is not None, "no FDE in object")
    return s.name, sec.data(), rel, lsda.data() if lsda else b"", unwind


def clean_env():
    env = dict(os.environ)
    for k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP"):
        env.pop(k, None)
    return env


def build():
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        for src in ("errm.rs", "dec.rs", "qtys.rs", "main.rs"):
            shutil.copyfile(HERE / "harness/src" / src, work / src)
        objdir = work / "objs"
        objdir.mkdir()
        env = clean_env()
        for cmd in (
            RUSTC + ERRM_FLAGS + ["-o", "liberrm.rlib", "errm.rs"],
            RUSTC + MAIN_FLAGS + ["--extern", "errm=liberrm.rlib", "--out-dir", str(objdir), "main.rs"],
        ):
            proc = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True)
            need(proc.returncode == 0, f"rustc failed ({cmd}):\n" + proc.stderr)
        matches = []
        for p in sorted(objdir.glob("*.o")):
            blob = p.read_bytes()
            e = ELFFile(io.BytesIO(blob))
            syms = e.get_section_by_name(".symtab")
            if any(s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and NEEDLE in s.name for s in syms.iter_symbols()):
                matches.append(blob)
        need(len(matches) == 1, f"expected 1 CGU object containing {NEEDLE}, got {len(matches)}")
        return matches[0]


def run_tests():
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        for src in ("errm.rs", "dec.rs", "qtys.rs", "main.rs"):
            shutil.copyfile(HERE / "harness/src" / src, work / src)
        env = clean_env()
        for cmd in (
            RUSTC + ["--edition=2021", "--crate-type=lib", "--crate-name=errm", "-o", "liberrm.rlib", "errm.rs"],
            RUSTC + ["--test", "--edition=2021", "--extern", "errm=liberrm.rlib", "-o", "unit_tests", "main.rs"],
        ):
            proc = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True)
            need(proc.returncode == 0, "rustc --test failed:\n" + proc.stderr)
        run = subprocess.run([str(work / "unit_tests")], capture_output=True, text=True)
        need(run.returncode == 0, "unit tests failed:\n" + run.stdout + run.stderr)
        return next(l for l in run.stdout.splitlines() if l.startswith("test result: ok.")).split(";")[0]


def fields(rel):
    return [dict(offset=o, kind=k, addend=a) for o, k, a, _ in rel]


def main():
    node = Node()
    rustc_ver = subprocess.check_output(RUSTC + ["-V"], text=True).strip()
    need(rustc_ver.startswith("rustc 1.95.0 "), "unexpected rustc: " + rustc_ver)
    test_summary = run_tests()
    print("tests", test_summary)
    one, two = build(), build()
    need(one == two, "two clean builds differ")
    print(f"2 independent builds identical ({len(one)} B object, sha256={sha(one)[:16]})")

    name, code, rel, lsda, unwind = extract_obj(one)
    frame = node.fde(VA)
    need(frame["end"] == END_VA, f"unexpected FDE end {frame['end']:#x}")
    target = node.read(VA, frame["end"] - VA)
    got = compare(code, target, fields(rel))
    need(got["relocation_qualified"], "comparison failed: " + str(got))
    need(not lsda and frame["lsda"] is None, "expected NO-LSDA in both")
    need(unwind == node.unwind(frame["fde"]), "unwind instructions differ")

    # Verify all 7 relocation targets in node #115
    rows = []
    drop_syms = {}
    for o, k, a, sym in rel:
        need(code[o:o + 4] == bytes(4), f"non-zero reloc field at +{o:#x}")
        disp = struct.unpack("<i", target[o:o + 4])[0]
        dest = VA + o + 4 + disp
        if o == EXPECTED_BASE2_OFFSET:
            need(k == 4 and a == -4 and dest == EXPECTED_BASE2_VA, f"base2_to_decimal mismatch: {dest:#x}")
            node.fde(dest)
            check_note = f"direct call -> FDE {dest:#x} (rust_decimal 1.36.0 base2_to_decimal, node115-ovf-vendor-5c43c60)"
        elif o in EXPECTED_ZERO_RODATA:
            exp_va, width = EXPECTED_ZERO_RODATA[o]
            need(k == 2 and dest == exp_va, f"rodata mismatch at +{o:#x}: {dest:#x} != {exp_va:#x}")
            raw_const = node.read(dest, width)
            need(raw_const == bytes(width), f"expected {width} zero bytes at {dest:#x}, got {raw_const.hex()}")
            check_note = f"rodata {dest:#x} -> {width} zero bytes (Decimal::ZERO tail)"
        elif o == EXPECTED_DROP1_OFFSET:
            need(k == 4 and a == -4 and dest == EXPECTED_DROP1_VA, f"drop1 mismatch: {dest:#x}")
            node.fde(dest)
            drop_syms["drop1"] = sym
            check_note = f"direct call -> FDE {dest:#x} (drop_in_place<Error>, node115-i3925-error-drop-42320d0)"
        elif o == EXPECTED_SCALE_OFFSET:
            need(k in (9, 41, 42) and a == -4 and dest == EXPECTED_SCALE_GOT_VA, f"scale GOT mismatch: {dest:#x}")
            rt, target_va = node.rel_dyn[dest]
            need(rt == 8 and target_va == EXPECTED_SCALE_VA, f"scale target mismatch: {target_va:#x}")
            node.fde(target_va)
            check_note = f"GOT {dest:#x} -> FDE {target_va:#x} (scale_decimal to_units, node115-fp-l1-scale-decimal-421e9d0)"
        elif o in EXPECTED_DROP2_OFFSETS:
            need(k == 4 and a == -4 and dest == EXPECTED_DROP2_VA, f"drop2 mismatch at +{o:#x}: {dest:#x}")
            node.fde(dest)
            drop_syms.setdefault("drop2", set()).add(sym)
            check_note = f"direct call -> FDE {dest:#x} (drop_in_place<Error> qtys CGU, node115-xcopy-3d57b80)"
        else:
            need(False, f"unexpected relocation offset +{o:#x}")
        rows.append(dict(offset=o, kind=k, addend=a, width=4, symbol=sym, target_destination=dest, check=check_note))

    # Confirm the two drop_in_place<Error> CGU copies are distinct symbols (and both qtys drops share one symbol)
    need(len(drop_syms["drop2"]) == 1, f"expected 1 qtys drop symbol, got {drop_syms['drop2']}")
    need(drop_syms["drop1"] != next(iter(drop_syms["drop2"])), "expected distinct CGU drop symbols for 0x42320d0 vs 0x3d57b80")

    # Verify sole GOT caller 0x366f920 in node #115
    cstart, cend = EXPECTED_GOT_CALLER_FDE
    cf = node.fde(cstart)
    need(cf["end"] == cend, f"caller FDE mismatch {cstart:#x}")
    insn = node.read(EXPECTED_GOT_CALLER_SITE, 6)
    need(insn[:2] == b"\xff\x15", f"expected ff 15 at {EXPECTED_GOT_CALLER_SITE:#x}")
    got_va = EXPECTED_GOT_CALLER_SITE + 6 + struct.unpack_from("<i", insn, 2)[0]
    need(got_va == EXPECTED_SELF_GOT_VA, f"unexpected caller GOT {got_va:#x}")
    rt, self_va = node.rel_dyn[got_va]
    need(rt == 8 and self_va == VA, f"GOT {got_va:#x} resolves to {self_va:#x} != {VA:#x}")
    callers = [dict(
        call_site=hex(EXPECTED_GOT_CALLER_SITE),
        caller_fde=f"{cstart:#x}..{cend:#x}",
        call_hex=insn.hex(),
        got_slot=hex(got_va),
        callee=hex(self_va),
    )]

    # Exhaustive negative controls: flip every single non-relocation byte + dropped-relocation check
    mask = {o + i for o, *_ in rel for i in range(4)}
    rejected = 0
    for i in range(len(code)):
        if i not in mask:
            bad = bytearray(code)
            bad[i] ^= 1
            rejected += not compare(bytes(bad), target, fields(rel))["relocation_qualified"]
    need(rejected == len(code) - len(mask), "bit-flip controls failed")
    need(not compare(code, target, [])["relocation_qualified"], "dropped-reloc control accepted")

    record = dict(
        role="risk-oracle-special-price",
        start=VA,
        end=frame["end"],
        frame=frame,
        symbol=name,
        source_offset=0,
        source_body_sha256=sha(code),
        target_body_sha256=sha(target),
        lsda_bytes=len(lsda),
        unwind_instructions=unwind.hex(),
        callers=callers,
        relocations=rows,
        comparison={k: v for k, v in got.items() if not k.endswith("offsets")},
    )

    print(
        f"{VA:#x} risk-oracle-special-price: {got['bytes']} bytes, raw-equal {got['raw_equal_bytes']}, "
        f"outside fields {got['equal_non_relocation_bytes']}/{got['non_relocation_bytes']}, "
        f"{len(rel)} operands, exception table none in both, "
        f"{len(unwind)} bytes of unwind instructions equal, {rejected} bit flips rejected"
    )
    for r in rows:
        print(f"  +{r['offset']:#05x} -> {r['target_destination']:#x} {r['check']}")

    inputs = sorted(p for p in (HERE / "harness").rglob("*") if p.is_file())
    doc = (
        json.dumps(
            dict(
                node_sha256=SHA,
                rustc=rustc_ver,
                build=" ; ".join([
                    " ".join(RUSTC + ERRM_FLAGS + ["harness/src/errm.rs"]),
                    " ".join(RUSTC + MAIN_FLAGS + ["harness/src/main.rs"]),
                ]),
                tests=test_summary,
                records=[record],
                inputs={p.relative_to(HERE / "harness").as_posix(): sha(p.read_bytes()) for p in inputs},
            ),
            indent=1,
        ).encode()
        + b"\n"
    )
    for fname, payload in (("bodies.bin", code), ("census.json", doc)):
        if "--write" in sys.argv:
            (HERE / fname).write_bytes(payload)
        need((HERE / fname).read_bytes() == payload, fname + " not reproduced")
    print("packet reproduced")


if __name__ == "__main__":
    main()
