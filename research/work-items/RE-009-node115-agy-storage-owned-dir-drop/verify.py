#!/usr/bin/env python3
"""RE-009 #3910: node #115 0x1696780..0x1696867 (231 B) drop_in_place<ArcInner<OwnedDbDir>>.

Pure Python stdlib verifier (no pyelftools, no capstone).
Reads artifacts/node/115/hl-node statically as data; never executes it.

Modes:
  --check       Verify committed bodies.bin & records.json against node #115 + corruption controls (default)
  --rebuild     Run two deterministic rustc +1.95.0 builds (empty CARGO_HOME), Rust unit tests,
                source-mutation negative control (pub static BUILD_MODE), and verify exact match
  --write       Rebuild and write bodies.bin and records.json
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_PATH = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

START_VA = 0x1696780
END_VA = 0x1696867
WINDOW_LEN = END_VA - START_VA  # 231 bytes

# Verified #115 destinations for all 14 relocation fields of 0x1696780..0x1696867:
EXPECTED_DESTS = {
    0x0e: (2, 20, 0x64f01c0, "BUILD_MODE (+0x18 Once state at 0x64f01d8)"),
    0x27: (9, -4, 0x64df4a0, "GOT _rjem_sdallocx"),
    0x34: (9, -4, 0x64e10a0, "GOT Singleton::drop (0x1570bf0)"),
    0x51: (9, -4, 0x64df4a0, "GOT _rjem_sdallocx (tail-call jmp)"),
    0x62: (2, -4, 0x64f01c0, "BUILD_MODE value"),
    0x75: (2, 20, 0x64f01c0, "BUILD_MODE (+0x18 Once state at 0x64f01d8)"),
    0x7c: (2, -4, 0x63fe250, "LazyLock init closure vtable"),
    0x83: (2, -4, 0x63fe278, "LazyLock panic Location"),
    0x93: (9, -4, 0x64df9f0, "GOT std::sys::sync::once::futex::Once::call"),
    0xb0: (9, -4, 0x64df4a0, "GOT _rjem_sdallocx (unwind)"),
    0xbc: (4, -4, 0x1696730, "drop_in_place<Singleton> (registered FDE)"),
    0xc4: (9, -4, 0x64df4c0, "GOT core::panicking::panic_in_cleanup"),
    0xdb: (9, -4, 0x64df4a0, "GOT _rjem_sdallocx (unwind)"),
    0xe3: (4, -4, 0x63f0a50, "_Unwind_Resume@plt"),
}

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections as elf_sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_relocatable(data: bytes):
    """Minimal pure-stdlib ELF64 ET_REL parser returning functions (name, body, relocs)."""
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not ELF64 LE")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_align, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", data, off)
        )
        secs.append(
            dict(
                index=i, name_off=sh_name, type=sh_type, flags=sh_flags,
                addr=sh_addr, offset=sh_offset, size=sh_size, link=sh_link,
                info=sh_info, align=sh_align, entsize=sh_entsize,
            )
        )
    shstr = data[secs[e_shstrndx]["offset"] : secs[e_shstrndx]["offset"] + secs[e_shstrndx]["size"]]

    def cstr(blob: bytes, off: int) -> str:
        end = blob.find(b"\x00", off)
        return blob[off : end if end >= 0 else len(blob)].decode("utf-8", errors="replace")

    for s in secs:
        s["name"] = cstr(shstr, s["name_off"])

    symtab = next(s for s in secs if s["type"] == 2)  # SHT_SYMTAB
    strtab_s = secs[symtab["link"]]
    strtab = data[strtab_s["offset"] : strtab_s["offset"] + strtab_s["size"]]
    syms = []
    n_syms = symtab["size"] // symtab["entsize"]
    for i in range(n_syms):
        off = symtab["offset"] + i * symtab["entsize"]
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data, off)
        syms.append(
            dict(
                name=cstr(strtab, st_name),
                type=st_info & 0xF,
                shndx=st_shndx,
                value=st_value,
                size=st_size,
            )
        )

    relas_by_sec = {}
    for s in secs:
        if s["type"] == 4:  # SHT_RELA
            entries = []
            for i in range(s["size"] // s["entsize"]):
                off = s["offset"] + i * s["entsize"]
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym = syms[r_sym]
                sym_name = sym["name"] if sym["name"] else secs[sym["shndx"]]["name"]
                entries.append(dict(offset=r_offset, kind=r_type, width=4, addend=r_addend, symbol=sym_name))
            relas_by_sec[s["info"]] = entries

    funcs = []
    for sym in syms:
        if sym["type"] == 2 and sym["size"] > 0 and sym["shndx"] < len(secs):
            sec = secs[sym["shndx"]]
            if not (sec["flags"] & 0x4):  # SHF_EXECINSTR
                continue
            body = data[sec["offset"] + sym["value"] : sec["offset"] + sym["value"] + sym["size"]]
            relocs = []
            for r in relas_by_sec.get(sec["index"], []):
                if sym["value"] <= r["offset"] < sym["value"] + sym["size"]:
                    relocs.append(
                        dict(
                            offset=r["offset"] - sym["value"],
                            width=r["width"],
                            kind=r["kind"],
                            addend=r["addend"],
                            symbol=r["symbol"],
                        )
                    )
            relocs.sort(key=lambda x: x["offset"])
            funcs.append((sym["name"], body, relocs))
    return funcs


def build_once(cfg_flags=()) -> tuple[str, bytes, list[dict]]:
    """Build harness with rustc +1.95.0 using an empty CARGO_HOME."""
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        empty_home = td_path / "empty_cargo_home"
        empty_home.mkdir()
        env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
        env["CARGO_HOME"] = str(empty_home)

        common = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Awarnings"]
        cfg = [x for c in cfg_flags for x in ("--cfg", c)]

        def run_rustc(args):
            r = subprocess.run(["rustc", "+1.95.0", *common, *args], cwd=td_path, env=env, capture_output=True, text=True)
            require(r.returncode == 0, f"rustc failed: {r.stderr[-1500:]}")

        run_rustc(["--crate-type=rlib", "--crate-name=base", "-Clinker-plugin-lto", "-Ccodegen-units=16",
                   *cfg, "-o", str(td_path / "libbase.rlib"), str(HERE / "harness/base.rs")])
        run_rustc(["--crate-type=rlib", "--crate-name=db", "-Clinker-plugin-lto", "-Ccodegen-units=16",
                   "--extern", f"base={td_path}/libbase.rlib", "-o", str(td_path / "libdb.rlib"),
                   str(HERE / "harness/db.rs")])
        run_rustc(["--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Csave-temps",
                   "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "-L", str(td_path),
                   "--extern", f"base={td_path}/libbase.rlib", "--extern", f"db={td_path}/libdb.rlib",
                   "-o", str(td_path / "app"), str(HERE / "harness/app.rs")])

        require(not (empty_home / "registry").exists(), "unexpected registry created in empty CARGO_HOME")

        matches = []
        for obj_path in sorted(td_path.glob("*.o")):
            raw = obj_path.read_bytes()
            if raw[:4] != b"\x7fELF":
                continue
            for name, body, relocs in parse_elf_relocatable(raw):
                if "ArcInner" in name and "OwnedDbDir" in name and "drop_in_place" in name:
                    matches.append((name, body, relocs))
        require(len(matches) == 1, f"expected 1 drop_in_place<ArcInner<OwnedDbDir>>, found {len(matches)}")
        return matches[0]


def run_rust_unit_tests() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        empty_home = td_path / "empty_cargo_home"
        empty_home.mkdir()
        env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
        env["CARGO_HOME"] = str(empty_home)
        r1 = subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--crate-name=base",
             "-o", str(td_path / "libbase.rlib"), str(HERE / "harness/base.rs")],
            env=env, capture_output=True, text=True,
        )
        require(r1.returncode == 0, f"test base compile failed: {r1.stderr}")
        r2 = subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "--test", "--crate-name=db_tests",
             "--extern", f"base={td_path}/libbase.rlib", "-o", str(td_path / "db_tests"),
             str(HERE / "harness/db.rs")],
            env=env, capture_output=True, text=True,
        )
        require(r2.returncode == 0, f"test db compile failed: {r2.stderr}")
        r3 = subprocess.run([str(td_path / "db_tests")], env=env, capture_output=True, text=True)
        require(r3.returncode == 0 and "2 passed; 0 failed" in r3.stdout, f"rust tests failed: {r3.stdout} {r3.stderr}")


def load_target_window():
    raw = TARGET_PATH.read_bytes()
    require(sha256(raw) == TARGET_SHA256, "target SHA-256 mismatch")
    _, ordered, _ = fde_extents(raw)
    fde_match = [e for e in ordered if e["start"] == START_VA and e["end"] == END_VA]
    require(len(fde_match) == 1, f"FDE 0x{START_VA:x}..0x{END_VA:x} not found")
    text = next(s for s in elf_sections(raw) if s["name"] == ".text")
    off = text["offset"] + START_VA - text["address"]
    return raw[off : off + WINDOW_LEN]


def verify_body_and_controls(target_body: bytes, source_body: bytes, relocs: list[dict]) -> dict:
    require(len(source_body) == WINDOW_LEN, f"length {len(source_body)} != {WINDOW_LEN}")
    cmp = byte_progress.compare(source_body, target_body, relocs)
    require(cmp["non_relocation_bytes"] == 175, f"fixed bytes {cmp['non_relocation_bytes']} != 175")
    require(cmp["equal_non_relocation_bytes"] == 175, f"fixed equal {cmp['equal_non_relocation_bytes']} != 175")
    require(cmp["raw_equal_bytes"] == 175, f"raw equal {cmp['raw_equal_bytes']} != 175")
    require(len(relocs) == 14, f"reloc count {len(relocs)} != 14")

    # Verify every relocation field destination in node #115
    seen_offs = set()
    for r in relocs:
        off = r["offset"]
        seen_offs.add(off)
        require(off in EXPECTED_DESTS, f"unexpected reloc offset 0x{off:x}")
        exp_kind, exp_addend, exp_dest, _ = EXPECTED_DESTS[off]
        require(r["kind"] == exp_kind, f"off 0x{off:x}: kind {r['kind']} != {exp_kind}")
        require(r["addend"] == exp_addend, f"off 0x{off:x}: addend {r['addend']} != {exp_addend}")
        disp = struct.unpack_from("<i", target_body, off)[0]
        actual_dest = START_VA + off - exp_addend + disp
        require(actual_dest == exp_dest, f"off 0x{off:x}: dest 0x{actual_dest:x} != 0x{exp_dest:x}")
    require(seen_offs == set(EXPECTED_DESTS), "relocation offset set mismatch")

    # Negative control 1: flip 1 bit in EVERY fixed byte (all 175) -> must fail equality
    reloc_bytes = {k for r in relocs for k in range(r["offset"], r["offset"] + r["width"])}
    flips_rejected = 0
    for idx in range(WINDOW_LEN):
        if idx in reloc_bytes:
            continue
        mut = bytearray(source_body)
        mut[idx] ^= 1
        m = byte_progress.compare(bytes(mut), target_body, relocs)
        require(m["equal_non_relocation_bytes"] == 174, f"flip at {idx} not detected")
        flips_rejected += 1
    require(flips_rejected == 175, f"flips_rejected={flips_rejected}")

    # Negative control 2: drop each relocation -> must fail equality
    for i in range(len(relocs)):
        sub = relocs[:i] + relocs[i + 1 :]
        m = byte_progress.compare(source_body, target_body, sub)
        require(m["equal_non_relocation_bytes"] < m["non_relocation_bytes"], f"dropped reloc {i} not detected")

    # Negative control 3: shift relocation by +1 -> must fail equality
    shifted = copy.deepcopy(relocs)
    shifted[0]["offset"] += 1
    m = byte_progress.compare(source_body, target_body, shifted)
    require(m["equal_non_relocation_bytes"] < m["non_relocation_bytes"], "shifted reloc not detected")

    # Negative control 4: truncated body -> must raise ValueError
    try:
        byte_progress.compare(source_body[:-1], target_body, relocs)
        raise AssertionError("truncated body was not rejected")
    except ValueError:
        pass

    return cmp


def make_records(sym_name: str, source_body: bytes, target_body: bytes, relocs: list[dict], cmp: dict) -> dict:
    # Normalize crate/symbol hash suffix in relocations to keep records deterministic
    clean_relocs = [
        dict(offset=r["offset"], width=r["width"], kind=r["kind"], addend=r["addend"], symbol=r["symbol"])
        for r in relocs
    ]
    rec = dict(
        id="node115-agy-storage-owned-dir-drop-1696780",
        start=START_VA,
        end=END_VA,
        source_offset=0,
        source_length=len(source_body),
        source_body_sha256=sha256(source_body),
        target_body_sha256=sha256(target_body),
        compiled_symbol=sym_name,
        raw_equal=cmp["raw_equal_bytes"],
        equal_outside_relocations=cmp["equal_non_relocation_bytes"],
        bytes_outside_relocations=cmp["non_relocation_bytes"],
        relocations=clean_relocs,
        destinations={f"0x{off:02x}": dict(va=f"0x{dest:x}", role=role) for off, (_, _, dest, role) in sorted(EXPECTED_DESTS.items())},
    )
    return dict(
        schema_version=1,
        target=dict(path="artifacts/node/115/hl-node", sha256=TARGET_SHA256),
        rustc="1.95.0 (59807616e 2026-04-14)",
        flags=["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=16"],
        records=[rec],
        total=dict(windows=1, bytes=len(source_body), relocations=len(clean_relocs)),
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verify committed artifacts against node #115")
    ap.add_argument("--rebuild", action="store_true", help="double deterministic rebuild + rust tests + source control")
    ap.add_argument("--write", action="store_true", help="rebuild and write bodies.bin and records.json")
    args = ap.parse_args(argv)
    if not (args.check or args.rebuild or args.write):
        args.check = True

    target_body = load_target_window()

    if args.write:
        sym, body, relocs = build_once()
        cmp = verify_body_and_controls(target_body, body, relocs)
        (HERE / "bodies.bin").write_bytes(body)
        recs = make_records(sym, body, target_body, relocs, cmp)
        (HERE / "records.json").write_text(json.dumps(recs, indent=2) + "\n")
        print(f"WROTE bodies.bin ({len(body)} B, sha256={sha256(body)[:16]}...) and records.json")

    if args.check or args.write:
        blob = (HERE / "bodies.bin").read_bytes()
        recs = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
        r = recs["records"][0]
        require(r["start"] == START_VA and r["end"] == END_VA, "record VA mismatch")
        require(r["source_offset"] == 0 and r["source_length"] == WINDOW_LEN, "record slice mismatch")
        src_body = blob[r["source_offset"] : r["source_offset"] + r["source_length"]]
        require(sha256(src_body) == r["source_body_sha256"], "source_body_sha256 mismatch")
        require(sha256(target_body) == r["target_body_sha256"], "target_body_sha256 mismatch")
        cmp = verify_body_and_controls(target_body, src_body, r["relocations"])
        print(f"CHECK PASS: 0x{START_VA:x}..0x{END_VA:x} ({WINDOW_LEN} B) raw_eq={cmp['raw_equal_bytes']}/{WINDOW_LEN} "
              f"fixed_eq={cmp['equal_non_relocation_bytes']}/{cmp['non_relocation_bytes']} relocs={len(r['relocations'])} "
              f"controls=175flips+14drop+shift+trunc OK")

    if args.rebuild:
        run_rust_unit_tests()
        sym1, body1, rel1 = build_once()
        sym2, body2, rel2 = build_once()
        require(body1 == body2 and rel1 == rel2, "non-deterministic rebuild")
        blob = (HERE / "bodies.bin").read_bytes()
        require(body1 == blob, "rebuilt body differs from committed bodies.bin")
        verify_body_and_controls(target_body, body1, rel1)
        # Source-mutation negative control: making BUILD_MODE `pub static` forces GOT access and changes length (222 != 231)
        _, neg_body, _ = build_once(cfg_flags=("neg_pub_static",))
        require(len(neg_body) != WINDOW_LEN, f"negative control neg_pub_static unexpectedly matched length {len(neg_body)}")
        print(f"REBUILD PASS: 2 deterministic empty-CARGO_HOME builds equal bodies.bin ({len(body1)} B); "
              f"rust unit tests 2/2 OK; neg_pub_static rejected (len={len(neg_body)} != {WINDOW_LEN})")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
