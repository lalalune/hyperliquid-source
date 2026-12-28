#!/usr/bin/env python3
"""RE-001 #3914. Rebuild BOLE plain-attempt apply wrapper 0x2a8bc40 and compare with node #115. MIT.

verify.py           rebuild twice, run unit tests, compare, and require saved packet files to be reproduced
verify.py --write   write bodies.bin and census.json (maintainer step)
"""
import bisect
import hashlib
import io
import json
import os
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
        if hashlib.sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA = 0x2A8BC40
END_VA = 0x2A8BDF1
NEEDLE = "bole_apply_2a8bc40"
CALLER_SITES = [
    (0x2A84AF6, 0x2A84990, 0x2A84E5A),
    (0x2A84BE7, 0x2A84990, 0x2A84E5A),
    (0x2A84C70, 0x2A84990, 0x2A84E5A),
    (0x2A84D2D, 0x2A84990, 0x2A84E5A),
    (0x2A884E1, 0x2A88380, 0x2A88641),
    (0x2A885B9, 0x2A88380, 0x2A88641),
]
EXPECTED_CALLEES = {
    0x46: (0x269B140, "spot_available (node115-i3908-spot-available-by-mode-269b140)"),
    0xD5: (0x2761FE0, "plain_attempt (s1226-exchange-03-2761fe0)"),
    0x183: (0x2A892F0, "apply_health_checked (node115-node115-exchange-health-check-2a892f0)"),
}
EXPECTED_GOT_MEMCPY_OFFSETS = (0x10C, 0x147)
EXPECTED_GOT_VA = 0x64DF508

RUSTC = ["rustc", "+1.95.0"]
BUILD_FLAGS = [
    "--edition=2021",
    "--crate-type=bin",
    "--crate-name=bole_apply",
    "-Copt-level=3",
    "-Coverflow-checks=true",
    "-Ccodegen-units=1",
    "-Csymbol-mangling-version=v0",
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
        dynsym = self.elf.get_section_by_name(".dynsym")
        self.rel_dyn = {
            r["r_offset"]: (r["r_info_type"], r["r_addend"], dynsym.get_symbol(r["r_info_sym"]).name)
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


def build():
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "bole_apply.o"
        env = dict(os.environ)
        for k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP"):
            env.pop(k, None)
        proc = subprocess.run(
            RUSTC + BUILD_FLAGS + ["-o", str(out), str(HERE / "harness/src/main.rs")],
            env=env,
            capture_output=True,
            text=True,
        )
        need(proc.returncode == 0, "rustc build failed:\n" + proc.stderr)
        return out.read_bytes()


def run_tests():
    with tempfile.TemporaryDirectory() as d:
        tbin = Path(d) / "unit_tests"
        proc = subprocess.run(
            RUSTC + ["--test", "--edition=2021", "-o", str(tbin), str(HERE / "harness/src/main.rs")],
            capture_output=True,
            text=True,
        )
        need(proc.returncode == 0, "rustc --test failed:\n" + proc.stderr)
        run = subprocess.run([str(tbin)], capture_output=True, text=True)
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
    need(got["relocation_qualified"], "comparison failed: " + str(got))
    need(not lsda and frame["lsda"] is None, "expected NO-LSDA in both")
    need(unwind == node.unwind(frame["fde"]), "unwind instructions differ")

    # Verify all 5 relocation targets in node #115
    rows = []
    for o, k, a, sym in rel:
        need(code[o:o + 4] == bytes(4), f"non-zero reloc field at +{o:#x}")
        dest = VA + o - a + struct.unpack("<i", target[o:o + 4])[0]
        if o in EXPECTED_CALLEES:
            exp_va, desc = EXPECTED_CALLEES[o]
            need(k == 4 and a == -4 and dest == exp_va, f"callee mismatch at +{o:#x}: {dest:#x} != {exp_va:#x}")
            node.fde(dest)
            check_note = f"direct call -> FDE {dest:#x} ({desc})"
        elif o in EXPECTED_GOT_MEMCPY_OFFSETS:
            need(k in (9, 41, 42) and a == -4 and dest == EXPECTED_GOT_VA, f"GOT mismatch at +{o:#x}: {dest:#x}")
            rt, addend, dyn_name = node.rel_dyn[dest]
            need(rt == 6 and addend == 0 and dyn_name == "memcpy", f"GOT target mismatch: {(rt, addend, dyn_name)}")
            check_note = f"GOT {dest:#x} -> R_X86_64_GLOB_DAT memcpy (271-B 0x10f payload copy)"
        else:
            need(False, f"unexpected relocation offset +{o:#x}")
        rows.append(dict(offset=o, kind=k, addend=a, width=4, symbol=sym, target_destination=dest, check=check_note))

    # Verify all 6 direct callers in node #115
    callers = []
    for site, cstart, cend in CALLER_SITES:
        cf = node.fde(cstart)
        need(cf["end"] == cend, f"caller FDE mismatch {cstart:#x}")
        insn = node.read(site, 5)
        need(insn[0] == 0xE8, f"expected E8 at {site:#x}")
        dst = site + 5 + struct.unpack_from("<i", insn, 1)[0]
        need(dst == VA, f"caller {site:#x} targets {dst:#x} != {VA:#x}")
        callers.append(dict(call_site=hex(site), caller_fde=f"{cstart:#x}..{cend:#x}", call_hex=insn.hex(), callee=hex(dst)))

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
        role="bole-apply",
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
        f"{VA:#x} bole-apply: {got['bytes']} bytes, raw-equal {got['raw_equal_bytes']}, "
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
                build=" ".join(RUSTC + BUILD_FLAGS + ["harness/src/main.rs"]),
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
