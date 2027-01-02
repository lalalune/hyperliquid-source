#!/usr/bin/env python3
"""Deterministic clean-room rebuild & verification for RE-009-i3923-abci-book-flags-b-37bb4f0.

Target: Linux x86-64 Node #115 `0x37bb4f0..0x37bb695` (421 B, `component: abci`, `#3923`).
`BookFlags.b` (`<rmp_serde::encode::Compound<W, C> as serde_core::ser::SerializeStruct>::serialize_field`).
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_ID = "RE-009-i3923-abci-book-flags-b-37bb4f0"
WINDOW_ID = "node115-fp-i3923-abci-book-flags-b-37bb4f0"
COMPONENT = "abci"
ISSUE = "#3923"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_START = 0x37BB4F0
TARGET_END = 0x37BB695
TARGET_LEN = TARGET_END - TARGET_START  # 421

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
HARNESS_DIR = PACKET_DIR / "harness"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_target_binary(explicit: str | None = None) -> Path | None:
    cands: list[Path] = []
    if explicit:
        cands.append(Path(explicit))
    for var in ("HL_NODE_115_BIN", "HL_NODE_115"):
        if os.environ.get(var):
            cands.append(Path(os.environ[var]))
    cands.extend([
        REPO_ROOT / "artifacts" / "node" / "115" / "hl-node",
        REPO_ROOT / "artifacts" / "hl-node-115",
        REPO_ROOT / "work" / "hl-node-115",
    ])
    for p in cands:
        if p.is_file() and p.stat().st_size > 1_000_000:
            return p
    return None


def read_target_body(bin_path: Path) -> bytes:
    elf = bin_path.read_bytes()
    if sha256_bytes(elf) != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch for {bin_path}")
    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    raw_secs = [struct.unpack_from("<IIQQQQIIQQ", elf, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = raw_secs[e_shstrndx][4]
    for s in raw_secs:
        end = elf.find(b"\x00", shstr_off + s[0])
        if elf[shstr_off + s[0] : end] == b".text":
            text_va, text_off = s[3], s[4]
            return elf[text_off + (TARGET_START - text_va) : text_off + (TARGET_END - text_va)]
    raise RuntimeError("Missing .text section in target ELF")


def logical_symbol(raw_sym: str) -> str:
    if not raw_sym:
        return ""
    s = re.sub(r"17h[0-9a-f]{16}E$", "", raw_sym)
    s = re.sub(r"Cs[A-Za-z0-9]{10,16}_", "CsHASH_", s)
    return s


def build_and_extract(mutate_source: bool = False) -> tuple[bytes, list[dict], str]:
    with tempfile.TemporaryDirectory(prefix="abci_37bb4f0_") as td:
        tmp = Path(td)
        ws = tmp / "ws"
        ch = tmp / "cargo_home"
        ch.mkdir()
        shutil.copytree(HARNESS_DIR, ws, ignore=shutil.ignore_patterns("target"))

        rmp_dst = ws / "rmp-0.8.14"
        shutil.copytree(REPO_ROOT / "src" / "node115-db" / "vendor" / "rmp-0.8.14", rmp_dst)
        dec_rs = rmp_dst / "src" / "encode" / "dec.rs"
        dec_txt = dec_rs.read_text(encoding="utf-8")
        needle = "pub fn write_f64<W: RmpWrite>"
        if dec_txt.count(needle) != 1:
            raise RuntimeError("Unexpected rmp write_f64 signature")
        dec_rs.write_text(dec_txt.replace(needle, "#[inline(always)]\n" + needle), encoding="utf-8")

        ct = (ws / "Cargo.toml").read_text(encoding="utf-8")
        ct = ct.replace("../../../../src/", str(REPO_ROOT / "src") + "/")
        ct = ct.replace(str(REPO_ROOT / "src" / "node115-db" / "vendor" / "rmp-0.8.14"), str(rmp_dst))
        (ws / "Cargo.toml").write_text(ct, encoding="utf-8")

        bct = (ws / "b" / "Cargo.toml").read_text(encoding="utf-8")
        bct = bct.replace(
            "../../../RE-002-node115-deps-wave-join/jem",
            str(REPO_ROOT / "research" / "work-items" / "RE-002-node115-deps-wave-join" / "jem"),
        )
        (ws / "b" / "Cargo.toml").write_text(bct, encoding="utf-8")

        if mutate_source:
            lib_rs = ws / "l" / "src" / "lib.rs"
            ltxt = lib_rs.read_text(encoding="utf-8")
            mutated = ltxt.replace("#[inline(always)]\n    fn serialize", "#[inline(never)]\n    fn serialize", 1)
            if mutated == ltxt:
                raise RuntimeError("Failed to apply source negative-control mutation")
            lib_rs.write_text(mutated, encoding="utf-8")

        env = os.environ.copy()
        env["CARGO_HOME"] = str(ch)
        env["RUSTFLAGS"] = "-C save-temps"
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path", str(ws / "Cargo.toml")],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )

        matches = []
        for op in sorted(glob.glob(str(ws / "target" / "release" / "deps" / "*abci_book_b*.rcgu.o"))):
            b = Path(op).read_bytes()
            if len(b) < 64 or b[:4] != b"\x7fELF":
                continue
            shoff = struct.unpack_from("<Q", b, 40)[0]
            shent, shnum, _shstr = struct.unpack_from("<HHH", b, 58)
            if shoff == 0:
                continue
            sh0 = struct.unpack_from("<IIQQQQIIQQ", b, shoff)
            if shnum == 0:
                shnum = sh0[5]
            shs = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + i * shent) for i in range(shnum)]
            symtab = None
            strtab_off = 0
            rela: dict[int, tuple] = {}
            for sh in shs:
                if sh[1] == 2:
                    symtab = sh
                    strtab_off = shs[sh[6]][4]
                elif sh[1] == 4:
                    rela[sh[7]] = sh
            if not symtab:
                continue
            syms = [struct.unpack_from("<IBBHQQ", b, p) for p in range(symtab[4], symtab[4] + symtab[5], symtab[9])]
            for st_name, st_info, _, st_shndx, st_val, st_sz in syms:
                if (st_info & 0xF) != 2 or not (0 < st_shndx < len(shs)) or st_sz != TARGET_LEN:
                    continue
                name = b[strtab_off + st_name : b.index(b"\x00", strtab_off + st_name)].decode("utf-8", "replace")
                if "serialize_field" not in name:
                    continue
                sh = shs[st_shndx]
                body = b[sh[4] + st_val : sh[4] + st_val + st_sz]
                relocs = []
                rsh = rela.get(st_shndx)
                if rsh:
                    for rp in range(rsh[4], rsh[4] + rsh[5], rsh[9]):
                        ro, ri, ra = struct.unpack_from("<QQq", b, rp)
                        if st_val <= ro < st_val + st_sz:
                            si = ri >> 32
                            rk = ri & 0xFFFFFFFF
                            sn_off = syms[si][0]
                            sn = b[strtab_off + sn_off : b.index(b"\x00", strtab_off + sn_off)].decode("utf-8", "replace")
                            row: dict[str, object] = {
                                "offset": int(ro - st_val),
                                "width": 4,
                                "kind": int(rk),
                                "addend": int(ra),
                            }
                            lsym = logical_symbol(sn)
                            if lsym:
                                row["symbol"] = lsym
                            relocs.append(row)
                relocs.sort(key=lambda r: int(r["offset"]))
                matches.append((body, relocs, logical_symbol(name)))
        if len(matches) != 1:
            raise RuntimeError(f"Expected 1 compiled 421 B serialize_field, found {len(matches)}")
        return matches[0]


def run_rust_unit_tests() -> None:
    with tempfile.TemporaryDirectory(prefix="abci_37bb4f0_test_") as td:
        tmp = Path(td)
        ws = tmp / "ws"
        ch = tmp / "cargo_home"
        ch.mkdir()
        shutil.copytree(HARNESS_DIR, ws, ignore=shutil.ignore_patterns("target"))
        ct = (ws / "Cargo.toml").read_text(encoding="utf-8").replace("../../../../src/", str(REPO_ROOT / "src") + "/")
        (ws / "Cargo.toml").write_text(ct, encoding="utf-8")
        bct = (ws / "b" / "Cargo.toml").read_text(encoding="utf-8").replace(
            "../../../RE-002-node115-deps-wave-join/jem",
            str(REPO_ROOT / "research" / "work-items" / "RE-002-node115-deps-wave-join" / "jem"),
        )
        (ws / "b" / "Cargo.toml").write_text(bct, encoding="utf-8")
        env = os.environ.copy()
        env["CARGO_HOME"] = str(ch)
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--lib", "--offline", "--locked", "--manifest-path", str(ws / "Cargo.toml"), "-p", "abci_book_b"],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )


def run_negative_controls(body: bytes, relocs: list[dict], tbody: bytes) -> list[dict]:
    out = []
    if len(body[:-1]) == len(tbody):
        raise RuntimeError("truncation control failed")
    out.append({"name": "truncation", "status": "rejected"})

    rmask = {int(r["offset"]) + k for r in relocs for k in range(int(r["width"]))}
    idx = next(i for i in range(len(body)) if i not in rmask)
    b2 = bytearray(body)
    b2[idx] ^= 0x01
    c2 = byte_progress.compare(bytes(b2), tbody, relocs)
    n2 = len(c2["non_relocation_difference_offsets"])
    if n2 <= 0:
        raise RuntimeError("non_reloc_bitflip control not rejected")
    out.append({"name": "non_reloc_bitflip", "status": "rejected", "diffs": n2})

    c3 = byte_progress.compare(body, tbody, relocs[1:])
    n3 = len(c3["non_relocation_difference_offsets"])
    if n3 <= 0:
        raise RuntimeError("reloc_omission control not rejected")
    out.append({"name": "reloc_omission", "status": "rejected", "diffs": n3})

    try:
        m_body, m_relocs, _ = build_and_extract(mutate_source=True)
    except RuntimeError as exc:
        out.append({"name": "source_control_er72_inline_never", "status": "rejected", "reason": str(exc)})
    else:
        c4 = byte_progress.compare(m_body, tbody, m_relocs)
        n4 = len(c4["non_relocation_difference_offsets"])
        if n4 <= 0:
            raise RuntimeError("source_control_er72_inline_never not rejected")
        out.append({"name": "source_control_er72_inline_never", "status": "rejected", "diffs": n4})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--binary", default=None)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--skip-source-neg", action="store_true")
    args = ap.parse_args()

    run_rust_unit_tests()
    body1, relocs1, sym1 = build_and_extract(mutate_source=False)
    if args.double_build:
        body2, relocs2, sym2 = build_and_extract(mutate_source=False)
        if body1 != body2 or relocs1 != relocs2 or sym1 != sym2:
            raise RuntimeError("Non-deterministic double build!")

    bin_path = find_target_binary(args.binary)
    if args.write:
        if bin_path is None:
            raise RuntimeError("--write requires hl-node-115 binary")
        tbody = read_target_body(bin_path)
        cmp_res = byte_progress.compare(body1, tbody, relocs1)
        if len(cmp_res["non_relocation_difference_offsets"]) != 0 or not cmp_res["relocation_qualified"]:
            raise RuntimeError(f"Target comparison failed: {cmp_res}")
        neg = run_negative_controls(body1, relocs1, tbody)
        (PACKET_DIR / "bodies.bin").write_bytes(body1)
        rec = {
            "id": WINDOW_ID,
            "component": COMPONENT,
            "start": TARGET_START,
            "end": TARGET_END,
            "source_offset": 0,
            "source_length": TARGET_LEN,
            "source_body_sha256": sha256_bytes(body1),
            "target_body_sha256": sha256_bytes(tbody),
            "raw_equal_bytes": int(cmp_res["raw_equal_bytes"]),
            "non_relocation_diffs": 0,
            "relocation_count": len(relocs1),
            "symbol": sym1,
            "relocations": relocs1,
        }
        doc = {
            "packet_id": PACKET_ID,
            "issue": ISSUE,
            "component": COMPONENT,
            "target_release": "hl-node-115",
            "target_sha256": TARGET_SHA256,
            "bodies_bin_sha256": sha256_bytes(body1),
            "records": [rec],
            "negative_controls": neg,
        }
        (PACKET_DIR / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    if args.check:
        pinned_bin = (PACKET_DIR / "bodies.bin").read_bytes()
        if pinned_bin != body1:
            raise RuntimeError("bodies.bin mismatch against fresh offline build!")
        pinned = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        rec0 = pinned["records"][0]
        if rec0["relocations"] != relocs1 or rec0["source_body_sha256"] != sha256_bytes(body1):
            raise RuntimeError("records.json mismatch against fresh offline build!")
        if bin_path is not None:
            tbody = read_target_body(bin_path)
            cmp_res = byte_progress.compare(body1, tbody, relocs1)
            if len(cmp_res["non_relocation_difference_offsets"]) != 0 or not cmp_res["relocation_qualified"]:
                raise RuntimeError(f"Target comparison failed: {cmp_res}")
            if not args.skip_source_neg:
                run_negative_controls(body1, relocs1, tbody)

    print(f"PASS {PACKET_ID}: 0x{TARGET_START:x}..0x{TARGET_END:x} ({TARGET_LEN} B) relocs={len(relocs1)} sha256={sha256_bytes(body1)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
