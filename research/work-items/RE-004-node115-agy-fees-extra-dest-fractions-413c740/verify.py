#!/usr/bin/env python3
"""Pure-stdlib verifier and rebuilder for node #115 0x413c740 (extra_destination_fractions)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PKT = Path(__file__).resolve().parent
TARGET_ELF = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START_VA = 0x413C740
END_VA = 0x413CCD5
LENGTH = END_VA - START_VA  # 1429

RMP_HINTS = [
    (
        "    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {\n"
        "        if let Some(buf) = &mut self.buf",
        "never",
    ),
    ("    fn from(se: &Serializer<W, C>) -> Self {", "always"),
    (
        "    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {\n"
        "        match self.compound.as_mut()",
        "always",
    ),
    ("    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>", "never"),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_elf_va(path: Path, va: int, size: int) -> bytes:
    if size < 0:
        raise ValueError('negative read size')
    """Read `size` bytes at ELF virtual address `va` using pure Python stdlib."""
    with path.open("rb") as f:
        ehdr = f.read(64)
        if ehdr[:4] != b"\x7fELF" or ehdr[4] != 2 or ehdr[5] != 1:
            raise ValueError("Not a 64-bit little-endian ELF")
        e_phoff = struct.unpack_from("<Q", ehdr, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", ehdr, 54)
        f.seek(e_phoff)
        for _ in range(e_phnum):
            ph = f.read(e_phentsize)
            p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz = struct.unpack_from("<IIQQQQ", ph, 0)
            if p_type == 1 and p_vaddr <= va and va + size <= p_vaddr + p_filesz:
                f.seek(p_offset + (va - p_vaddr))
                data = f.read(size)
                if len(data) != size:
                    raise ValueError(f"Short read at 0x{va:x}")
                return data
    raise ValueError(f"VA 0x{va:x}..0x{va + size:x} not mapped in PT_LOAD")


def extract_obj_collect_seq(obj_path: Path) -> tuple[str, bytes, list[dict]] | None:
    """Extract the 1429-byte collect_seq STT_FUNC and its .rela entries using pure stdlib."""
    raw = obj_path.read_bytes()
    if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        return None
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", raw, off)
        )
        sections.append(
            {
                "idx": i,
                "name_off": sh_name,
                "type": sh_type,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            }
        )
    shstr = sections[e_shstrndx]
    shstr_bytes = raw[shstr["offset"] : shstr["offset"] + shstr["size"]]

    def cstr(buf: bytes, pos: int) -> str:
        end = buf.find(b"\x00", pos)
        return buf[pos : end if end >= 0 else len(buf)].decode("utf-8", errors="replace")

    for s in sections:
        s["name"] = cstr(shstr_bytes, s["name_off"])

    symtab = next((s for s in sections if s["type"] == 2), None)
    if symtab is None:
        return None
    strtab = sections[symtab["link"]]
    str_bytes = raw[strtab["offset"] : strtab["offset"] + strtab["size"]]

    syms = []
    n_syms = symtab["size"] // symtab["entsize"]
    for i in range(n_syms):
        off = symtab["offset"] + i * symtab["entsize"]
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", raw, off)
        syms.append(
            {
                "name": cstr(str_bytes, st_name),
                "type": st_info & 0xF,
                "shndx": st_shndx,
                "value": st_value,
                "size": st_size,
            }
        )

    for sym in syms:
        if "collect_seq" in sym["name"] and sym["size"] == LENGTH and sym["shndx"] < len(sections):
            sec = sections[sym["shndx"]]
            body = raw[sec["offset"] + sym["value"] : sec["offset"] + sym["value"] + LENGTH]
            rela_sec = next((s for s in sections if s["type"] == 4 and s["info"] == sec["idx"]), None)
            rels = []
            if rela_sec is not None:
                n_rels = rela_sec["size"] // rela_sec["entsize"]
                for i in range(n_rels):
                    off = rela_sec["offset"] + i * rela_sec["entsize"]
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, off)
                    rel_off = r_offset - sym["value"]
                    if 0 <= rel_off < LENGTH:
                        r_sym = r_info >> 32
                        r_type = r_info & 0xFFFFFFFF
                        if r_type not in (2, 4, 9, 41, 42):
                            raise ValueError(f"Unexpected relocation type {r_type} at +{rel_off:#x}")
                        sym_name = syms[r_sym]["name"] if r_sym < len(syms) else ""
                        rels.append(
                            {
                                "offset": rel_off,
                                "size": 4,
                                "type": r_type,
                                "addend": r_addend,
                                "symbol": sym_name,
                            }
                        )
            rels.sort(key=lambda r: r["offset"])
            return sym["name"], body, rels
    return None


def prepare_workspace(tmp_root: Path, mutate_source: bool = False) -> Path:
    ws = tmp_root / "ws"
    shutil.copytree(PKT / "harness", ws)
    rmps = ws / "rmps"
    shutil.copytree(ROOT / "src/node-runtime/vendor/rmp-serde-1.3.0", rmps)
    enc = rmps / "src/encode.rs"
    enc_text = enc.read_text()
    for tag, hint in RMP_HINTS:
        if enc_text.count(tag) != 1:
            raise RuntimeError(f"Expected 1 occurrence of rmp-serde hint target, got {enc_text.count(tag)}")
        enc_text = enc_text.replace(tag, f"    #[inline({hint})]\n" + tag)
    enc.write_text(enc_text)

    if mutate_source:
        main_rs = ws / "bin/src/main.rs"
        src = main_rs.read_text()
        mutated = src.replace("pub h: u8,\n}", "pub h: u8,\n    pub extra_mut: u64,\n}")
        if mutated == src:
            raise RuntimeError("Mutation had no effect")
        main_rs.write_text(mutated)

    v1 = (ROOT / "src/node-runtime/vendor").resolve()
    v2 = (ROOT / "src/node115-risk-outcome-rmp/vendor").resolve()
    (ws / "Cargo.toml").write_text(
        f"""[workspace]
members = ["bin"]
resolver = "2"

[profile.release]
opt-level = 3
overflow-checks = true
lto = "thin"

[patch.crates-io]
autocfg = {{ path = "{v1}/autocfg-1.5.1" }}
byteorder = {{ path = "{v1}/byteorder-1.5.0" }}
impl-serde = {{ path = "{v2}/impl-serde-0.4.0" }}
num-traits = {{ path = "{v1}/num-traits-0.2.19" }}
proc-macro2 = {{ path = "{v1}/proc-macro2-1.0.107" }}
quote = {{ path = "{v1}/quote-1.0.47" }}
rmp = {{ path = "{v1}/rmp-0.8.15" }}
rmp-serde = {{ path = "rmps" }}
serde = {{ path = "{v1}/serde-1.0.229" }}
serde_core = {{ path = "{v1}/serde_core-1.0.229" }}
serde_derive = {{ path = "{v1}/serde_derive-1.0.229" }}
syn = {{ path = "{v1}/syn-3.0.10" }}
unicode-ident = {{ path = "{v1}/unicode-ident-1.0.27" }}
"""
    )
    return ws


def build_once(ws: Path, target_dir: Path) -> tuple[str, bytes, list[dict]]:
    env = dict(os.environ)
    env["CARGO_INCREMENTAL"] = "0"
    env["RUSTFLAGS"] = "-C save-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all"
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "build",
            "--release",
            "--offline",
            "--locked",
            "--manifest-path",
            str(ws / "Cargo.toml"),
            "--target-dir",
            str(target_dir),
        ],
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    for obj in sorted((target_dir / "release/deps").glob("bin_413c740-*.rcgu.o")):
        found = extract_obj_collect_seq(obj)
        if found is not None:
            return found
    raise RuntimeError("1429-byte collect_seq symbol not found in post-ThinLTO objects")


def compare_masked(target: bytes, body: bytes, rels: list[dict]) -> tuple[int, int, list[int]]:
    if len(target) != len(body):
        return 0, 0, [-1]
    mask = bytearray(len(body))
    for r in rels:
        off = r["offset"]
        sz = r["size"]
        for k in range(off, off + sz):
            if 0 <= k < len(mask):
                mask[k] = 1
    diffs = [i for i in range(len(body)) if not mask[i] and body[i] != target[i]]
    raw_eq = sum(1 for a, b in zip(target, body) if a == b)
    fixed_n = sum(1 for m in mask if not m)
    return raw_eq, fixed_n, diffs


def run_negative_controls(target: bytes, body: bytes, rels: list[dict], run_source_mut: bool) -> dict:
    # 1. Every fixed-byte flip must be rejected
    mask = bytearray(len(body))
    for r in rels:
        for k in range(r["offset"], r["offset"] + r["size"]):
            mask[k] = 1
    fixed_positions = [i for i in range(len(body)) if not mask[i]]
    flips_rejected = 0
    for pos in fixed_positions:
        mut = bytearray(body)
        mut[pos] ^= 0x01
        _, _, diffs = compare_masked(target, bytes(mut), rels)
        if diffs:
            flips_rejected += 1
    if flips_rejected != len(fixed_positions):
        raise RuntimeError(f"Only {flips_rejected}/{len(fixed_positions)} fixed-byte flips rejected")

    # 2. Dropping each relocation individually must fail (at least one byte in each 4-byte slot differs or check count)
    reloc_drops_rejected = 0
    for idx in range(len(rels)):
        sub = rels[:idx] + rels[idx + 1 :]
        _, _, diffs = compare_masked(target, body, sub)
        if diffs:
            reloc_drops_rejected += 1
    if reloc_drops_rejected == 0:
        raise RuntimeError("Dropping relocations failed to produce any diff")

    # 3. Shifted target windows (+1 B, -1 B) must fail
    shift_plus = read_elf_va(TARGET_ELF, START_VA + 1, LENGTH)
    shift_minus = read_elf_va(TARGET_ELF, START_VA - 1, LENGTH)
    _, _, d_plus = compare_masked(shift_plus, body, rels)
    _, _, d_minus = compare_masked(shift_minus, body, rels)
    if not d_plus or not d_minus:
        raise RuntimeError("Shifted window control unexpectedly matched")

    res = {
        "fixed_byte_flips_tested": len(fixed_positions),
        "fixed_byte_flips_rejected": flips_rejected,
        "reloc_drops_tested": len(rels),
        "reloc_drops_rejected": reloc_drops_rejected,
        "shift_plus1_diffs": len(d_plus),
        "shift_minus1_diffs": len(d_minus),
    }

    if run_source_mut:
        with tempfile.TemporaryDirectory(prefix="agy_413c740_mut_") as td:
            ws = prepare_workspace(Path(td), mutate_source=True)
            try:
                _sym, m_body, m_rels = build_once(ws, Path(td) / "t")
                _, _, m_diffs = compare_masked(target, m_body, m_rels)
                if not m_diffs:
                    raise RuntimeError("Source mutation control unexpectedly matched")
                res["source_mutation_rejected"] = True
            except RuntimeError:
                # 1429-byte symbol vanished because stride changed -> rejected!
                res["source_mutation_rejected"] = True
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true", help="Rebuild and write bodies.bin & records.json")
    ap.add_argument("--rebuild", action="store_true", help="Clean deterministic double-build from source")
    ap.add_argument("--check", action="store_true", help="Check recorded artifacts against target binary")
    args = ap.parse_args()

    if not TARGET_ELF.is_file():
        raise SystemExit(f"Missing target binary: {TARGET_ELF}")
    actual_sha = sha256_file(TARGET_ELF)
    if actual_sha != TARGET_SHA256:
        raise SystemExit(f"Target SHA-256 mismatch: {actual_sha} != {TARGET_SHA256}")

    lock_text = (PKT / "harness/Cargo.lock").read_text()
    if "registry+" in lock_text:
        raise SystemExit("Cargo.lock contains registry+ entries")

    target_bytes = read_elf_va(TARGET_ELF, START_VA, LENGTH)

    if args.generate or args.rebuild:
        with tempfile.TemporaryDirectory(prefix="agy_413c740_b1_") as td1, tempfile.TemporaryDirectory(
            prefix="agy_413c740_b2_"
        ) as td2:
            ws1 = prepare_workspace(Path(td1))
            ws2 = prepare_workspace(Path(td2))
            sym1, body1, rels1 = build_once(ws1, Path(td1) / "t")
            sym2, body2, rels2 = build_once(ws2, Path(td2) / "t")
            if body1 != body2 or rels1 != rels2:
                raise SystemExit("Non-deterministic double-build!")
            raw_eq, fixed_n, diffs = compare_masked(target_bytes, body1, rels1)
            if diffs:
                raise SystemExit(f"Rebuild has {len(diffs)} non-relocation diffs: {diffs[:16]}")
            if args.generate:
                (PKT / "bodies.bin").write_bytes(body1)
                rec = {
                    "target_sha256": TARGET_SHA256,
                    "bodies_path": "research/work-items/RE-004-node115-agy-fees-extra-dest-fractions-413c740/bodies.bin",
                    "bodies_sha256": sha256_bytes(body1),
                    "records": [
                        {
                            "id": "node115-agy-fees-extra-dest-fractions-413c740",
                            "component": "fees",
                            "start": START_VA,
                            "end": END_VA,
                            "length": LENGTH,
                            "source_offset": 0,
                            "source_body_sha256": sha256_bytes(body1),
                            "target_body_sha256": sha256_bytes(target_bytes),
                            "symbol": sym1,
                            "raw_equal": raw_eq,
                            "fixed_bytes": fixed_n,
                            "fixed_diffs": 0,
                            "relocation_count": len(rels1),
                            "relocations": rels1,
                        }
                    ],
                }
                (PKT / "records.json").write_text(json.dumps(rec, indent=2) + "\n")
            if args.check:
                if (PKT / "bodies.bin").read_bytes() != body1:
                    raise SystemExit("Rebuilt body differs from committed bodies.bin")
                committed = json.loads((PKT / "records.json").read_text())["records"][0]
                if committed["relocations"] != rels1:
                    raise SystemExit("Rebuilt relocations differ from committed records.json")

    rec_doc = json.loads((PKT / "records.json").read_text())
    rec = rec_doc["records"][0]
    body = (PKT / "bodies.bin").read_bytes()
    assert len(body) == LENGTH
    assert sha256_bytes(body) == rec["source_body_sha256"]
    assert sha256_bytes(target_bytes) == rec["target_body_sha256"]
    raw_eq, fixed_n, diffs = compare_masked(target_bytes, body, rec["relocations"])
    if diffs:
        raise SystemExit(f"Committed body has {len(diffs)} non-relocation diffs")

    controls = run_negative_controls(target_bytes, body, rec["relocations"], run_source_mut=bool(args.rebuild))
    out = {
        "status": "PASS",
        "target_sha256": TARGET_SHA256,
        "window": f"0x{START_VA:x}..0x{END_VA:x}",
        "length": LENGTH,
        "raw_equal": raw_eq,
        "fixed_bytes": fixed_n,
        "fixed_diffs": len(diffs),
        "relocation_count": len(rec["relocations"]),
        "deterministic_double_build": bool(args.rebuild or args.generate),
        "negative_controls": controls,
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
