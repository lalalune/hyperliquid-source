#!/usr/bin/env python3
"""RE-004 #3908. Rebuild spot fill closed-PnL & direction helper 0x3c0fb10 and compare with node #115. MIT.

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
VA = 0x3C0FB10
END_VA = 0x3C0FE7C
NEEDLE = "spot_fill_pnl_dir_3c0fb10"

EXPECTED_GOT_CALLER_SITE = 0x545EF0F
EXPECTED_GOT_CALLER_FDE = (0x545EAF0, 0x545FA29)
EXPECTED_SELF_GOT_VA = 0x64E9618

EXPECTED_GOT_CALLS = {
    0x080: (0x64E4ED8, 0x3C4B1A0, "checked_sz_to_wei"),
    0x0C9: (0x64E7AE8, 0x3C4A040, "quote_token_scale"),
    0x25E: (0x64E7168, 0x3C49360, "usdc_wei_per_base_sz"),
    0x2CC: (0x64E4EA8, 0x4524E40, "overflow_event"),
    0x343: (0x64DF620, 0x1680CBF, "panic_bounds_check"),
    0x368: (0x64DF6A0, 0x1680C30, "unwrap_failed"),
}

EXPECTED_DIRECT_CALLS = {
    0x1F8: (0x39005C0, "btree_get"),
    0x217: (0x45547E0, "binary_search_by"),
    0x279: (0x4217E60, "leg_rounded"),
}

EXPECTED_RODATA_BYTES = {
    0x112: (0x451210, bytes.fromhex("0000304300003045"), "u64_to_f64_magic"),
    0x11E: (0x450170, bytes.fromhex("00000000000030430000000000003045"), "u64_to_f64_bias"),
    0x185: (0x459360, struct.pack("<d", float(1 << 63)), "f64_i64_max_upper"),
    0x193: (0x459360, struct.pack("<d", float(1 << 63)), "f64_i64_max_clamp"),
    0x1A0: (0x458E50, bytes.fromhex("ffffffffffffdf43"), "f64_sat_i64_bound"),
    0x2EE: (0x458CD0, struct.pack("<d", 1e8), "f64_1e8_usdc_scale"),
    0x303: (0x459FC0, b"Sell", "str_Sell"),
    0x30A: (0x7BB4D2, b"Buy", "str_Buy"),
    0x34A: (0x7BC44D, b"called `Result::unwrap()` on an `Err` value", "str_unwrap_failed"),
}

EXPECTED_LOCATIONS = {
    0x2BD: (0x6476738, "l1/src/qtys/impl_ntl.rs", 16, 1),
    0x337: (0x6476678, "l1/src/spot_meta.rs", 590, 25),
    0x358: (0x6476588, "l1/src/qtys/mod.rs", 847, 1),
}

EXPECTED_VTABLE = (0x351, 0x6478138, 0x3B829B0)

SRC_FILES = ("ext.rs", "leg.rs", "map_wrap.rs", "qtys.rs", "spot_meta.rs", "main.rs")
RUSTC = ["rustc", "+1.95.0"]
EXT_FLAGS = [
    "--edition=2021",
    "--crate-type=lib",
    "--crate-name=ext",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=16",
    "-Cembed-bitcode=yes",
]
MAIN_FLAGS = [
    "--edition=2021",
    "--crate-type=bin",
    "--crate-name=spot_fill_pnl",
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
        sh = y["st_shndx"]
        label = y.name or (e.get_section(sh).name if isinstance(sh, int) else str(sh))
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
        for src in SRC_FILES:
            shutil.copyfile(HERE / "harness/src" / src, work / src)
        objdir = work / "objs"
        objdir.mkdir()
        env = clean_env()
        for cmd in (
            RUSTC + EXT_FLAGS + ["-o", "libext.rlib", "ext.rs"],
            RUSTC + MAIN_FLAGS + ["--extern", "ext=libext.rlib", "--out-dir", str(objdir), "main.rs"],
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
        for src in SRC_FILES:
            shutil.copyfile(HERE / "harness/src" / src, work / src)
        env = clean_env()
        for cmd in (
            RUSTC + ["--edition=2021", "--crate-type=lib", "--crate-name=ext", "-o", "libext.rlib", "ext.rs"],
            RUSTC + ["--test", "--edition=2021", "--extern", "ext=libext.rlib", "-o", "unit_tests", "main.rs"],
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
    need(got["relocation_qualified"], f"body mismatch: {got}")
    need(got["non_relocation_bytes"] == got["equal_non_relocation_bytes"] == 788, f"unexpected non-reloc count: {got}")
    need(len(rel) == 22, f"expected 22 relocations, got {len(rel)}")
    need(lsda == b"" and frame["lsda"] is None, "expected NO-LSDA in both object and node #115")
    target_unwind = node.unwind(frame["fde"])
    need(unwind == target_unwind, f"CFI mismatch: {unwind.hex()} vs {target_unwind.hex()}")

    rel_records = []
    for off, kind, addend, sym in rel:
        need(addend == -4, f"unexpected addend {addend} at +{off:#x}")
        disp, = struct.unpack_from("<i", target, off)
        dest = VA + off + 4 + disp
        if off in EXPECTED_GOT_CALLS:
            exp_got, exp_fn, tag = EXPECTED_GOT_CALLS[off]
            need(kind == 9 and dest == exp_got, f"GOT mismatch at +{off:#x}: {kind} {dest:#x}")
            rt, resolved = node.rel_dyn[exp_got]
            need(rt == 8 and resolved == exp_fn and tag in sym, f"GOT target mismatch at +{off:#x}: {resolved:#x} {sym}")
            check_note = f"GOT {exp_got:#x} -> {exp_fn:#x} ({tag})"
        elif off in EXPECTED_DIRECT_CALLS:
            exp_fn, tag = EXPECTED_DIRECT_CALLS[off]
            need(kind == 4 and dest == exp_fn and tag in sym, f"PLT32 mismatch at +{off:#x}: {dest:#x} {sym}")
            check_note = f"direct PLT32 -> {exp_fn:#x} ({tag})"
        elif off in EXPECTED_RODATA_BYTES:
            exp_va, exp_bytes, tag = EXPECTED_RODATA_BYTES[off]
            need(kind == 2 and dest == exp_va, f"rodata VA mismatch at +{off:#x}: {dest:#x}")
            actual = node.read(exp_va, len(exp_bytes))
            need(actual == exp_bytes, f"rodata bytes mismatch at {exp_va:#x}: {actual.hex()} != {exp_bytes.hex()}")
            check_note = f"rodata {exp_va:#x} ({len(exp_bytes)} B {tag})"
        elif off in EXPECTED_LOCATIONS:
            exp_loc, exp_file, exp_line, exp_col = EXPECTED_LOCATIONS[off]
            need(kind == 2 and dest == exp_loc, f"Location VA mismatch at +{off:#x}: {dest:#x}")
            rt, str_va = node.rel_dyn[exp_loc]
            need(rt == 8, f"Location reloc type {rt}")
            slen, line, col = struct.unpack_from("<QII", node.read(exp_loc, 24), 8)
            fname = node.read(str_va, slen).decode("utf-8")
            need((fname, line, col) == (exp_file, exp_line, exp_col), f"Location mismatch: {(fname, line, col)}")
            check_note = f"Location {exp_loc:#x} ({fname}:{line}:{col})"
        elif off == EXPECTED_VTABLE[0]:
            _, exp_vt, exp_fmt = EXPECTED_VTABLE
            need(kind == 2 and dest == exp_vt, f"vtable VA mismatch at +{off:#x}: {dest:#x}")
            rt, fmt_va = node.rel_dyn[exp_vt + 0x18]
            need(rt == 8 and fmt_va == exp_fmt, f"vtable fmt mismatch: {fmt_va:#x}")
            check_note = f"Debug vtable {exp_vt:#x} (TryFromIntError::fmt -> {exp_fmt:#x})"
        else:
            need(False, f"unexpected relocation at +{off:#x} kind={kind} dest={dest:#x} sym={sym}")
        rel_records.append(dict(offset=off, kind=kind, addend=addend, width=4, symbol=sym, target_destination=dest, check=check_note))

    # Verify sole GOT caller 0x545ef0f in node #115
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
    need(rejected == got["non_relocation_bytes"], f"negative control failed: {rejected}/{got['non_relocation_bytes']}")
    need(not compare(code, target, [])["relocation_qualified"], "dropped-relocation negative control failed")

    record = dict(
        symbol=name,
        start=VA,
        end=END_VA,
        size=len(code),
        source_offset=0,
        source_body_sha256=sha(code),
        target_body_sha256=sha(target),
        raw_equal_bytes=got["raw_equal_bytes"],
        non_relocation_bytes=got["non_relocation_bytes"],
        equal_non_relocation_bytes=got["equal_non_relocation_bytes"],
        relocation_qualified=got["relocation_qualified"],
        lsda_bytes=0,
        frame=frame,
        unwind_instructions=unwind.hex(),
        relocations=rel_records,
        callers=callers,
        negative_controls=dict(non_reloc_bit_flips_rejected=rejected, dropped_relocations_rejected=True),
    )

    print(f"MATCH {VA:#x}..{END_VA:#x} ({len(code)} B): non_reloc={got['equal_non_relocation_bytes']}/{got['non_relocation_bytes']} (100.00%), raw_eq={got['raw_equal_bytes']}/{len(code)}, relocs={len(rel)}/{len(rel)}, CFI={len(unwind)}/{len(target_unwind)} B exact, NO-LSDA, bit_flip_controls={rejected}/{got['non_relocation_bytes']} rejected")
    for r in rel_records:
        print(f"  reloc +{r['offset']:#05x} kind={r['kind']} dest={r['target_destination']:#x} {r['check']}")

    inputs = sorted(p for p in (HERE / "harness").rglob("*") if p.is_file())
    doc = (
        json.dumps(
            dict(
                node_sha256=SHA,
                rustc=rustc_ver,
                build=" ; ".join([
                    " ".join(RUSTC + EXT_FLAGS + ["harness/src/ext.rs"]),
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
