#!/usr/bin/env python3
"""RE-001 #3914. Rebuild oracle pretty-serializer 0x46b4230 and compare with node #115. MIT.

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

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA = 0x46B4230
END_VA = 0x46B45B3
NEEDLE = "oracle_pretty_ser_46b4230"

EXPECTED_CALLERS = [
    (0x45EF6AD, 0x45EF2B0, 0x45EFA5B),
    (0x46188DD, 0x4618510, 0x4618C4B),
    (0x4732546, 0x47324F0, 0x47325B4),
]

EXPECTED_GOT_CALLS = {
    0x252: (0x64E0B08, 0x5C54800, "syntax"),
    0x26D: (0x64DF730, 0x1680E60, "panic"),
    0x37F: (0x64DF520, 0x1681DA0, "panic_const_add_overflow"),
}

EXPECTED_DIRECT_CALLS = {
    0x066: (0x4713BA0, "serialize_key"),
    0x0DC: (0x4207110, "OracleMode"),
    0x107: (0x466E880, "serialize_entry_opt_u64"),
    0x128: (0x4713BA0, "serialize_key"),
    0x1C0: (0x46708B0, "format_escaped_str_contents"),
    0x1FB: (0x4651D20, "serialize_entry_opt_bool"),
    0x222: (0x4651D20, "serialize_entry_opt_bool"),
    0x22A: (0x4719120, "compound_end"),
    0x28B: (0x43BD910, "do_reserve_and_handle"),
    0x2B2: (0x43BD910, "do_reserve_and_handle"),
    0x2D6: (0x43BD910, "do_reserve_and_handle"),
    0x2F7: (0x43BD910, "do_reserve_and_handle"),
    0x318: (0x43BD910, "do_reserve_and_handle"),
    0x342: (0x43BD910, "do_reserve_and_handle"),
    0x369: (0x43BD910, "do_reserve_and_handle"),
}

EXPECTED_RODATA_BYTES = {
    0x057: (0x7DA15E, b"m", "key_m"),
    0x0F8: (0x7DA15A, b"n", "key_n"),
    0x119: (0x7DA049, b"r", "key_r"),
    0x1EC: (0x7DA2C5, b"k", "key_k"),
    0x20D: (0x7D9F97, b"c", "key_c"),
    0x25B: (0x7DB8E6, b"internal error: entered unreachable code", "str_unreachable"),
}

EXPECTED_LOCATIONS = {
    0x262: (0x6493AD0, "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 664, 42),
    0x379: (0x6493878, "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 2022, 9),
}

SRC_FILES = ("ext.rs", "main.rs")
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
    "--crate-name=oracle_pretty",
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
    check_manifest()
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
    need(got["non_relocation_bytes"] == got["equal_non_relocation_bytes"] == 795, f"unexpected non-reloc count: {got}")
    need(len(rel) == 26, f"expected 26 relocations, got {len(rel)}")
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
        else:
            need(False, f"unexpected relocation at +{off:#x} kind={kind} dest={dest:#x} sym={sym}")
        rel_records.append(dict(offset=off, kind=kind, addend=addend, width=4, symbol=sym, target_destination=dest, check=check_note))

    callers = []
    for csite, cstart, cend in EXPECTED_CALLERS:
        cf = node.fde(cstart)
        need(cf["end"] == cend, f"caller FDE mismatch {cstart:#x}")
        insn = node.read(csite, 5)
        need(insn[0] == 0xE8, f"expected e8 direct call at {csite:#x}")
        dest = csite + 5 + struct.unpack_from("<i", insn, 1)[0]
        need(dest == VA, f"caller {csite:#x} targets {dest:#x} != {VA:#x}")
        callers.append(dict(
            call_site=hex(csite),
            caller_fde=f"{cstart:#x}..{cend:#x}",
            call_hex=insn.hex(),
            callee=hex(dest),
        ))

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
