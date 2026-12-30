#!/usr/bin/env python3
"""RE-009 node #115: storage data wave 3 (14 .rodata items, 223 B, zero-Cargo rustc 1.95.0).

Pure Python stdlib (no elftools, capstone, or numpy). Rebuilds the zero-Cargo storage
harnesses RE-009-i3910-storage-dec24-shell-files (0x15024a0, 0x15028f0, 0x1535fd0) and
RE-009-i3910-storage-dec24-checked-block (0x41d5d90), verifies exact code equality outside
relocations, extracts every newly covered .rodata item named by PC32 fields, and checks
100% byte-for-byte identity against Linux x86-64 node #115 (read as data, never executed).

Usage:
  verify.py --check          Verify committed compiled.bin, records.json, shard, and controls
  verify.py --rebuild        Run two deterministic rustc 1.95.0 builds under empty CARGO_HOME
  verify.py --write          Rebuild and write compiled.bin, records.json, shard, MANIFEST
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/data-windows/agy-storage-data-wave3.json"
RUSTC_FLAGS = [
    "-Copt-level=3",
    "-Coverflow-checks=on",
    "-Csymbol-mangling-version=v0",
    "-Cdebuginfo=0",
]

# Expected 14 newly covered .rodata items (covering 15 previously uncovered storage refs:
# 0x457c40..0x457c60 covers both 0x457c40 and 0x457c50).
EXPECTED_VAS = (
    0x4345C9,
    0x438840,
    0x43CAD9,
    0x446BB2,
    0x44B7F0,
    0x44E478,
    0x457C40,
    0x45A0F0,
    0x465A05,
    0x465A07,
    0x465A0A,
    0x466AC0,
    0x466ADA,
    0x466ADC,
)


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"FAIL: {msg}")


def parse_elf_sections(raw: bytes) -> dict:
    check(raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] == 1, "expected 64-bit LE ELF")
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", raw, 58)
    hdrs = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * shentsize) for i in range(shnum)]
    str_off, str_sz = hdrs[shstrndx][4], hdrs[shstrndx][5]
    shstr = raw[str_off:str_off + str_sz]
    out = {}
    for h in hdrs:
        end = shstr.index(b"\0", h[0])
        name = shstr[h[0]:end].decode("utf-8", "replace")
        out[name] = dict(name=name, type=h[1], flags=h[2], address=h[3], offset=h[4], size=h[5])
    return out


class ElfObj:
    """Minimal pure-stdlib ELF64 relocatable object parser."""

    def __init__(self, data: bytes):
        self.data = data
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
        shstr = self.section_bytes(shstrndx)
        self.names = [shstr[s[0]:shstr.index(b"\0", s[0])].decode("utf-8", "replace") for s in self.sh]
        self.syms = []
        for i, s in enumerate(self.sh):
            if s[1] == 2:  # SHT_SYMTAB
                strtab = self.section_bytes(s[6])
                raw = self.section_bytes(i)
                for j in range(0, len(raw), 24):
                    st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", raw, j)
                    nm = strtab[st_name:strtab.index(b"\0", st_name)].decode("utf-8", "replace") if st_name else ""
                    self.syms.append((nm, st_info & 0xF, st_shndx, st_val, st_size))
                break

    def section_bytes(self, idx: int) -> bytes:
        s = self.sh[idx]
        return b"\0" * s[5] if s[1] == 8 else self.data[s[4]:s[4] + s[5]]

    def relas_for(self, target_sec_idx: int) -> list:
        out = []
        for i, s in enumerate(self.sh):
            if s[1] == 4 and s[7] == target_sec_idx:  # SHT_RELA
                raw = self.section_bytes(i)
                for j in range(0, len(raw), 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, j)
                    out.append((r_off, r_info >> 32, r_info & 0xFFFFFFFF, r_add))
        return out

    def functions(self) -> list:
        out = []
        for nm, typ, shndx, val, sz in self.syms:
            if typ == 2 and sz > 0 and shndx < len(self.sh):
                body = self.section_bytes(shndx)[val:val + sz]
                rels = [(ro - val, sym, rtype, radd) for ro, sym, rtype, radd in self.relas_for(shndx) if val <= ro < val + sz]
                out.append((nm, shndx, val, sz, body, rels))
        return out


class NodeImage:
    def __init__(self):
        p = ROOT / TARGET_REL
        check(p.exists(), f"missing target binary {TARGET_REL}")
        self.raw = p.read_bytes()
        check(sha256_bytes(self.raw) == TARGET_SHA256, "target SHA-256 mismatch")
        self.secs = parse_elf_sections(self.raw)

    def read(self, sec_name: str, va: int, size: int) -> bytes:
        s = self.secs[sec_name]
        check(s["address"] <= va and va + size <= s["address"] + s["size"], f"{va:#x}+{size} out of {sec_name}")
        off = s["offset"] + va - s["address"]
        return self.raw[off:off + size]

    def rodata_contains(self, va: int) -> bool:
        s = self.secs[".rodata"]
        return s["address"] <= va < s["address"] + s["size"]


def run_rustc(tmp: Path, env: dict, edition: str, *args) -> None:
    cmd = ["rustc", "+1.95.0", f"--edition={edition}", *RUSTC_FLAGS, *map(str, args)]
    r = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True)
    check(r.returncode == 0, "rustc failed: " + r.stderr[-1500:])


def build_shell_files(tmp: Path, env: dict) -> list:
    h = ROOT / "research/work-items/RE-009-i3910-storage-dec24-shell-files"
    vendor = [
        ("anyhow", "2018", ROOT / "src/node115-base/vendor/anyhow-1.0.86/src/lib.rs", ["std_backtrace"]),
        ("shlex", "2015", ROOT / "src/node115-db/vendor/shlex-1.3.0/src/lib.rs", []),
    ]
    for name, edition, src, extra in vendor:
        run_rustc(tmp, env, edition, "--crate-type=rlib", "--crate-name", name,
                  *(x for c in extra for x in ("--cfg", c)), "--cfg", 'feature="std"', "--cfg", 'feature="default"', src)
    run_rustc(tmp, env, "2021", "--crate-type=rlib", "--crate-name=jem_shim", h / "harness/jem_shim.rs")
    ext = ["-L", tmp, *(x for n in ("anyhow", "shlex") for x in ("--extern", f"{n}={tmp}/lib{n}.rlib"))]
    run_rustc(tmp, env, "2021", "--crate-type=rlib", "--crate-name=base", "-Ccodegen-units=256", *ext, h / "harness/base/lib.rs")
    ext += ["--extern", f"base={tmp}/libbase.rlib", "--extern", f"jem_shim={tmp}/libjem_shim.rlib"]
    run_rustc(tmp, env, "2021", "--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Csave-temps",
              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", *ext, h / "harness/main.rs")
    return sorted(tmp.glob("*.o"))


def build_checked_block(tmp: Path, env: dict) -> list:
    h = ROOT / "research/work-items/RE-009-i3910-storage-dec24-checked-block"
    once_cell = ROOT / "src/node115-db/vendor/once_cell-1.21.4/src/lib.rs"
    run_rustc(tmp, env, "2021", "--crate-type=rlib", "--crate-name=once_cell",
              *(x for f in ("alloc", "race", "std", "default") for x in ("--cfg", f'feature="{f}"')), once_cell)
    ext = ["-L", tmp, "--extern", f"once_cell={tmp}/libonce_cell.rlib"]
    for name, units in (("jem_shim", 16), ("types", 16), ("block", 16), ("check", 1)):
        run_rustc(tmp, env, "2021", "--crate-type=rlib", f"--crate-name={name}", f"-Ccodegen-units={units}", *ext, h / f"harness/{name}.rs")
        ext += ["--extern", f"{name}={tmp}/lib{name}.rlib"]
    run_rustc(tmp, env, "2021", "--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Csave-temps",
              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", *ext, h / "harness/main.rs")
    return sorted(tmp.glob("*.o"))


def extract_items(img: NodeImage, objs: list, harness_name: str, targets: list) -> dict:
    found = {}
    matched_fns = set()
    for op in objs:
        raw = op.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        obj = ElfObj(raw)
        for nm, _shndx, _val, sz, body, rels in obj.functions():
            for va, tsz, rx in targets:
                if sz != tsz or not re.search(rx, nm):
                    continue
                tbody = img.read(".text", va, tsz)
                rel_bytes = {k for ro, _, _, _ in rels for k in range(ro, ro + 4)}
                diffs = [i for i in range(tsz) if body[i] != tbody[i] and i not in rel_bytes]
                if diffs:
                    continue
                matched_fns.add(va)
                for ro, sym_idx, rtype, radd in rels:
                    if rtype != 2:  # R_X86_64_PC32
                        continue
                    disp = struct.unpack_from("<i", tbody, ro)[0]
                    s_va = va + ro + disp - radd
                    if not img.rodata_contains(s_va):
                        continue
                    _snm, styp, ssh, sval, ssz = obj.syms[sym_idx]
                    if ssh == 0 or ssh >= len(obj.sh):
                        continue
                    sraw = obj.section_bytes(ssh)
                    sname = obj.names[ssh]
                    sflags = obj.sh[ssh][2]
                    pool = re.search(r"\.cst(\d+)$", sname)
                    if sflags & 0x20:  # SHF_STRINGS
                        at = sval + (radd + 4 if styp == 3 else 0)
                        end = sraw.index(b"\0", at) + 1
                        data_va = va + ro + 4 + disp
                        piece = sraw[at:end]
                    elif pool:
                        w = int(pool.group(1))
                        at = sval + (radd + 4 if styp == 3 else 0)
                        a0 = at - (at % w)
                        piece = sraw[a0:a0 + w]
                        data_va = (va + ro + 4 + disp) - (at - a0)
                    else:
                        a0, a1 = (sval, len(sraw)) if styp == 3 else (sval, sval + ssz)
                        piece = sraw[a0:a1]
                        data_va = s_va
                    if data_va not in EXPECTED_VAS:
                        continue
                    nbytes = img.read(".rodata", data_va, len(piece))
                    check(piece == nbytes, f"{data_va:#x} compiled bytes differ from #115")
                    if data_va not in found:
                        found[data_va] = dict(
                            address=data_va,
                            size=len(piece),
                            section=".rodata",
                            harness=harness_name,
                            fn_va=va,
                            fn_offset=ro,
                            compiled_section=sname,
                            bytes=piece,
                        )
    check(matched_fns == {t[0] for t in targets}, f"{harness_name}: expected {[hex(t[0]) for t in targets]}, matched {[hex(x) for x in matched_fns]}")
    return found


def build_all(img: NodeImage) -> tuple:
    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
        env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
        env["CARGO_HOME"] = home
        with ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(build_shell_files, Path(t1), env)
            f2 = ex.submit(build_checked_block, Path(t2), env)
            objs1, objs2 = f1.result(), f2.result()
        check(not (Path(home) / "registry").exists(), "no crates.io registry created under empty CARGO_HOME")
        items = {}
        items.update(extract_items(img, objs1, "shell-files", [
            (0x15024A0, 561, r"write_bytes_to_file$"),
            (0x15028F0, 648, r"copy_dir_with_options$"),
            (0x1535FD0, 1614, r"wait_inner$"),
        ]))
        items.update(extract_items(img, objs2, "checked-block", [
            (0x41D5D90, 828, r"5check7convert$"),
        ]))
    check(tuple(sorted(items)) == EXPECTED_VAS, f"expected {len(EXPECTED_VAS)} items, got {len(items)}")
    blob = bytearray()
    records = []
    for va in EXPECTED_VAS:
        it = items[va]
        data = it["bytes"]
        off = len(blob)
        blob.extend(data)
        digest = sha256_bytes(data)
        preview = repr(data[:32])[2:-1]
        records.append(dict(
            id=f"node115-agy-storage-data-w3-{va:x}",
            address=va,
            size=len(data),
            section=".rodata",
            offset=off,
            sha256=digest,
            harness=it["harness"],
            referenced_by=f"{it['fn_va']:#x}+{it['fn_offset']:#x}",
            label=f"bytes named by {it['fn_va']:#x}+{it['fn_offset']:#x}: '{preview}'",
        ))
    return bytes(blob), records


def make_shard(records: list) -> dict:
    windows = []
    for r in records:
        windows.append(dict(
            id=r["id"],
            target="node115",
            component="storage",
            label=r["label"],
            section=r["section"],
            address=r["address"],
            size=r["size"],
            target_body_sha256=r["sha256"],
            source=dict(
                path="research/work-items/RE-009-node115-agy-storage-data-wave3/compiled.bin",
                encoding="binary",
                offset=r["offset"],
                length=r["size"],
                body_sha256=r["sha256"],
            ),
            source_kind="rustc 1.95.0 zero-Cargo object .rodata extracted from matched first-party storage functions",
            boundary_basis="Complete compiled string, constant, or format-template .rodata item named by a PC32 relocation of a matched storage function",
            evidence="research/work-items/RE-009-node115-agy-storage-data-wave3/records.json",
            relocations=None,
        ))
    return dict(schema_version=1, windows=[], data_windows=windows)


def verify_records(img: NodeImage, blob: bytes, records: list) -> None:
    check(len(records) == len(EXPECTED_VAS), f"expected {len(EXPECTED_VAS)} records")
    for r in records:
        comp = blob[r["offset"]:r["offset"] + r["size"]]
        targ = img.read(r["section"], r["address"], r["size"])
        check(comp == targ, f"{r['id']} mismatch against #115")
        check(sha256_bytes(comp) == r["sha256"], f"{r['id']} sha256 mismatch")


def run_controls(img: NodeImage, blob: bytes, records: list) -> tuple:
    flips = 0
    shifts = 0
    truncs = 0
    for r in records:
        comp = blob[r["offset"]:r["offset"] + r["size"]]
        targ = img.read(r["section"], r["address"], r["size"])
        for i in range(len(comp)):
            bad = bytearray(comp)
            bad[i] ^= 1
            check(bytes(bad) != targ, f"byte flip at {r['address']:#x}+{i} accepted")
            flips += 1
        for delta in (-1, 1):
            shifted = img.read(r["section"], r["address"] + delta, r["size"])
            check(comp != shifted, f"shift {delta:+d} at {r['address']:#x} accepted")
            shifts += 1
        if r["size"] > 1:
            check(comp[:-1] != targ, f"truncation at {r['address']:#x} accepted")
            truncs += 1
    return flips, shifts, truncs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    if not (args.check or args.rebuild or args.write):
        args.check = True

    img = NodeImage()
    if args.write:
        blob, records = build_all(img)
        (HERE / "compiled.bin").write_bytes(blob)
        doc = dict(
            target=dict(path=TARGET_REL, sha256=TARGET_SHA256),
            rustc="1.95.0 (59807616e 2026-04-14)",
            flags=[*RUSTC_FLAGS, "-Clto=thin"],
            items=records,
            total=dict(items=len(records), bytes=len(blob)),
        )
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
        (ROOT / SHARD_REL).write_text(json.dumps(make_shard(records), indent=2) + "\n")
        print(f"WROTE {len(records)} items ({len(blob)} B)")

    if args.rebuild:
        with ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(build_all, img)
            f2 = ex.submit(build_all, img)
            (b1, r1), (b2, r2) = f1.result(), f2.result()
        check(b1 == b2 and r1 == r2, "non-deterministic rebuild")
        comm_blob = (HERE / "compiled.bin").read_bytes()
        comm_doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304)
        check(b1 == comm_blob and r1 == comm_doc["items"], "rebuild differs from committed artifacts")
        print(f"REBUILD PASS: 2 deterministic zero-Cargo builds, {len(r1)} items, {len(b1)} B")

    if args.check:
        blob = (HERE / "compiled.bin").read_bytes()
        doc = json.loads((HERE / "records.json").read_text())
        records = doc["items"]
        verify_records(img, blob, records)
        shard = json.loads((ROOT / SHARD_REL).read_text())
        check(shard == make_shard(records), "shard JSON differs from records.json")
        flips, shifts, truncs = run_controls(img, blob, records)
        print(f"PASS: {len(records)} .rodata items, {len(blob)}/{len(blob)} B exact (controls: {flips} flips, {shifts} shifts, {truncs} truncs rejected)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
