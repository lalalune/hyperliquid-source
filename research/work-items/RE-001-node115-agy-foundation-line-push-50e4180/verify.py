#!/usr/bin/env python3
"""Static verifier & clean-room deterministic rebuild check for RE-001-node115-agy-foundation-line-push-50e4180.

Pure Python stdlib (no pyelftools, no capstone, no numpy). Never executes hl-node. MIT.
Usage:
  verify.py --self-test            verify committed rebuilt.bin, placed.bin, records.json & 7 static negative controls
  verify.py --rebuild --self-test  also run deterministic double-build (empty CARGO_HOME, --offline --locked) + source-mutation control
  verify.py --write --self-test    (maintainer) rebuild, write rebuilt.bin/placed.bin/records.json, then run --self-test
"""
import argparse
import bisect
import copy
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START_VA = 0x50E4180
END_VA = 0x50E46C7
SIZE = END_VA - START_VA
PKG = "line_push_50e4180"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
SHARD_REL = "research/byte-windows/agy-foundation-line-push-50e4180.json"
WINDOW_ID = "node115-agy-foundation-line-push-50e4180"

R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_GOTPCREL = 9
R_X86_64_GOTPCRELX = 41
R_X86_64_REX_GOTPCRELX = 42


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def uleb128(buf: bytes, off: int) -> tuple[int, int]:
    val = shift = 0
    while True:
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, off
        shift += 7


def sleb128(buf: bytes, off: int) -> tuple[int, int]:
    val = shift = 0
    while True:
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if b & 0x40:
                val -= 1 << shift
            return val, off


class NodeImage:
    """Minimal pure-stdlib ELF64 reader for node #115."""

    def __init__(self, path: Path = ROOT / TARGET_REL) -> None:
        self.data = path.read_bytes()
        if sha256_bytes(self.data) != TARGET_SHA256:
            raise ValueError("node #115 SHA-256 mismatch")
        shoff, = struct.unpack_from("<Q", self.data, 40)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", self.data, 58)
        shs = [struct.unpack_from("<IIQQQQIIQQ", self.data, shoff + i * shentsize) for i in range(shnum)]
        str_off = shs[shstrndx][4]
        self.sections: dict[str, dict] = {}
        self.alloc_sections: list[dict] = []
        for s in shs:
            end = self.data.index(b"\0", str_off + s[0])
            name = self.data[str_off + s[0]:end].decode("ascii", "replace")
            info = {"name": name, "type": s[1], "flags": s[2], "addr": s[3], "offset": s[4], "size": s[5]}
            self.sections[name] = info
            if (s[2] & 2) and s[1] != 8:
                self.alloc_sections.append(info)
        self.text = self.sections[".text"]
        self.rodata = self.sections[".rodata"]
        self.got = self.sections[".got"]
        self.plt = self.sections.get(".plt")

        # .eh_frame_hdr lookup table
        hdr = self.sections[".eh_frame_hdr"]
        raw = self.data[hdr["offset"]:hdr["offset"] + hdr["size"]]
        count, = struct.unpack_from("<I", raw, 8)
        rows = [struct.unpack_from("<ii", raw, 12 + 8 * i) for i in range(count)]
        self.fde_starts = [hdr["addr"] + a for a, _ in rows]
        self.fde_addrs = [hdr["addr"] + b for _, b in rows]
        self.fde_set = set(self.fde_starts)

        # .rela.dyn GOT slots
        rd = self.sections[".rela.dyn"]
        self.rela_dyn: set[int] = set()
        for off, info, _add in struct.iter_unpack("<QQq", self.data[rd["offset"]:rd["offset"] + rd["size"]]):
            self.rela_dyn.add(off)

    def read_va(self, va: int, n: int) -> bytes:
        for s in self.alloc_sections:
            if s["addr"] <= va and va + n <= s["addr"] + s["size"]:
                fo = s["offset"] + (va - s["addr"])
                return self.data[fo:fo + n]
        raise ValueError(f"unmapped VA {va:#x}..{va+n:#x}")

    def func_info(self, start: int) -> tuple[bytes, bytes, bytes, bytes]:
        i = bisect.bisect_left(self.fde_starts, start)
        if i >= len(self.fde_starts) or self.fde_starts[i] != start:
            raise ValueError(f"no FDE at {start:#x}")
        fva = self.fde_addrs[i]
        flen, cie_off = struct.unpack("<Ii", self.read_va(fva, 8))
        raw_fde = self.read_va(fva, 4 + flen)
        size, = struct.unpack_from("<i", raw_fde, 12)
        cie_va = fva + 4 - cie_off
        clen, = struct.unpack("<I", self.read_va(cie_va, 4))
        raw_cie = self.read_va(cie_va, 4 + clen)
        aug = raw_cie[9:raw_cie.index(b"\0", 9)]
        pos = 16
        lsda_va = None
        if b"z" in aug:
            alen, pos = uleb128(raw_fde, pos)
            if b"L" in aug and alen >= 4:
                rel, = struct.unpack_from("<i", raw_fde, pos)
                if rel:
                    lsda_va = fva + pos + rel
            pos += alen
        cfi = raw_fde[pos:].rstrip(b"\x00")
        body = self.read_va(start, size)
        lsda = b""
        if lsda_va is not None:
            # Parse LSDA header to compute exact byte length
            lsda = self._read_lsda(lsda_va)
        return body, cfi, lsda, aug

    def _read_lsda(self, va: int) -> bytes:
        buf = self.read_va(va, 512)
        lp_enc = buf[0]
        p = 1
        if lp_enc != 0xFF:
            raise ValueError(f"unexpected LPStart encoding {lp_enc:#x}")
        tt_enc = buf[p]
        p += 1
        if tt_enc != 0xFF:
            tt_off, p = uleb128(buf, p)
            end = p + tt_off
            return buf[:end]
        cs_enc = buf[p]
        p += 1
        cs_len, p = uleb128(buf, p)
        cs_end = p + cs_len
        max_action = 0
        q = p
        while q < cs_end:
            if cs_enc == 0x01:
                _, q = uleb128(buf, q)
                _, q = uleb128(buf, q)
                _, q = uleb128(buf, q)
                act, q = uleb128(buf, q)
            else:
                raise ValueError(f"unexpected call-site encoding {cs_enc:#x}")
            if act > max_action:
                max_action = act
        end = cs_end
        if max_action:
            a = cs_end + max_action - 1
            while True:
                _, a = sleb128(buf, a)
                nxt, a2 = sleb128(buf, a)
                end = max(end, a2)
                if nxt == 0:
                    break
                a = a + nxt
        return buf[:end]

    def valid_code_target(self, target: int) -> bool:
        if target in self.fde_set:
            return True
        if self.plt and self.plt["addr"] <= target < self.plt["addr"] + self.plt["size"]:
            return True
        return False


def parse_obj_func(obj_path: Path, name_substr: str = "Liner") -> dict | None:
    """Pure-stdlib ELF64 relocatable object parser for the target Liner::push function."""
    data = obj_path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2:
        return None
    shoff, = struct.unpack_from("<Q", data, 40)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    shs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    str_off = shs[shstrndx][4]
    names = []
    for s in shs:
        end = data.index(b"\0", str_off + s[0])
        names.append(data[str_off + s[0]:end].decode("ascii", "replace"))

    sym_idx = next((i for i, s in enumerate(shs) if s[1] == 2), None)
    if sym_idx is None:
        return None
    sym_sh = shs[sym_idx]
    sym_str_off = shs[sym_sh[6]][4]
    syms = []
    for off in range(sym_sh[4], sym_sh[4] + sym_sh[5], 24):
        st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", data, off)
        end = data.index(b"\0", sym_str_off + st_name)
        sname = data[sym_str_off + st_name:end].decode("ascii", "replace")
        syms.append((sname, st_info, st_shndx, st_val, st_size))

    # Find matching function symbol
    match = None
    for sname, st_info, st_shndx, st_val, st_size in syms:
        if (st_info & 0xF) == 2 and name_substr in sname and "4push" in sname and st_size > 0:
            match = (sname, st_shndx, st_val, st_size)
            break
    if match is None:
        return None
    sname, sec_idx, val, size = match
    sec = shs[sec_idx]
    body = data[sec[4] + val:sec[4] + val + size]

    # Relocations for sec_idx
    rels = []
    for i, s in enumerate(shs):
        if s[1] == 4 and s[7] == sec_idx:  # SHT_RELA targeting sec_idx
            for off in range(s[4], s[4] + s[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, off)
                if val <= r_off < val + size:
                    rsym = syms[r_info >> 32][0]
                    rels.append({
                        "offset": r_off - val,
                        "width": 4,
                        "kind": r_info & 0xFFFFFFFF,
                        "addend": r_add,
                        "symbol": rsym,
                    })
    rels.sort(key=lambda r: r["offset"])

    # Extract CFI & LSDA from .eh_frame for sec_idx
    cfi = b""
    aug = b""
    lsda = b""
    eh_idx = next((i for i, n in enumerate(names) if n == ".eh_frame"), None)
    if eh_idx is not None:
        eh_sh = shs[eh_idx]
        eh_data = data[eh_sh[4]:eh_sh[4] + eh_sh[5]]
        eh_rels = {}
        for s in shs:
            if s[1] == 4 and s[7] == eh_idx:
                for off in range(s[4], s[4] + s[5], 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", data, off)
                    sym_t = syms[r_info >> 32]
                    eh_rels[r_off] = (sym_t[2], sym_t[3] + r_add)
        pos = 0
        cies = {}
        while pos + 4 <= len(eh_data):
            length, = struct.unpack_from("<I", eh_data, pos)
            if length == 0:
                break
            cid, = struct.unpack_from("<I", eh_data, pos + 4)
            rec_end = pos + 4 + length
            if cid == 0:
                cies[pos] = eh_data[pos + 9:eh_data.index(b"\0", pos + 9)]
            else:
                cie_pos = pos + 4 - cid
                pc_ref = eh_rels.get(pos + 8)
                if pc_ref == (sec_idx, val):
                    aug = cies[cie_pos]
                    q = pos + 16
                    if b"z" in aug:
                        alen, q = uleb128(eh_data, q)
                        if b"L" in aug and alen >= 4 and (q in eh_rels):
                            lsec, loff = eh_rels[q]
                            lsh = shs[lsec]
                            lsda = data[lsh[4] + loff:lsh[4] + lsh[5]]
                        q += alen
                    cfi = eh_data[q:rec_end].rstrip(b"\x00")
                    break
            pos = rec_end

    return {"symbol": sname, "body": body, "relocations": rels, "cfi": cfi, "lsda": lsda, "augmentation": aug.decode("ascii")}


def audit_and_place(node: NodeImage, start: int, rebuilt: bytes, rels: list[dict], target: bytes) -> tuple[bytes, list[dict]]:
    """Verify non-relocation byte equality and audit every 4-byte relocation placement against node #115."""
    if len(rebuilt) != len(target):
        raise ValueError(f"size mismatch {len(rebuilt)} != {len(target)}")
    cmp = byte_progress.compare(rebuilt, target, [{"offset": r["offset"], "width": 4, "kind": r["kind"], "addend": r["addend"]} for r in rels])
    if cmp["non_relocation_difference_offsets"]:
        raise ValueError(f"non-relocation diffs at {cmp['non_relocation_difference_offsets'][:10]}")
    placed = bytearray(rebuilt)
    audited = []
    for r in rels:
        off = r["offset"]
        kind = r["kind"]
        addend = r["addend"]
        disp, = struct.unpack_from("<i", target, off)
        p = start + off
        dest = p + disp - addend
        if kind == R_X86_64_PLT32:
            if off < 1 or rebuilt[off - 1] not in (0xE8, 0xE9):
                raise ValueError(f"PLT32 at {off:#x} not E8/E9")
            if not node.valid_code_target(dest):
                raise ValueError(f"PLT32 at {off:#x} dest {dest:#x} not FDE/PLT")
        elif kind in (R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX):
            if off < 2 or rebuilt[off - 2:off] not in (b"\xff\x15", b"\xff\x25"):
                raise ValueError(f"GOT reloc at {off:#x} unexpected opcode {rebuilt[off-2:off].hex()}")
            slot = p + 4 + disp
            if slot not in node.rela_dyn and not (node.got["addr"] <= slot < node.got["addr"] + node.got["size"]):
                raise ValueError(f"GOT reloc at {off:#x} slot {slot:#x} outside .got/.rela.dyn")
            dest = slot
        elif kind == R_X86_64_PC32:
            if not (node.rodata["addr"] <= dest < node.rodata["addr"] + node.rodata["size"]):
                raise ValueError(f"PC32 at {off:#x} dest {dest:#x} outside .rodata")
        else:
            raise ValueError(f"unsupported relocation kind {kind} at {off:#x}")
        placed[off:off + 4] = target[off:off + 4]
        audited.append({
            "offset": off,
            "width": 4,
            "kind": kind,
            "addend": addend,
            "symbol": r["symbol"],
            "placed_disp": disp,
            "resolved_va": f"{dest:#x}",
        })
    placed_bytes = bytes(placed)
    if placed_bytes != target:
        raise ValueError("placed bytes still differ from target")
    return placed_bytes, audited


def build_once(harness_dir: Path, target_dir: Path, cargo_home: Path, jem_archive: Path) -> dict:
    env = dict(os.environ)
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_NET_OFFLINE"] = "true"
    env["CARGO_INCREMENTAL"] = "0"
    env["JEMALLOC_OVERRIDE"] = str(jem_archive)
    cmd = [
        "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
        "--manifest-path", str(harness_dir / "Cargo.toml"),
        "--target-dir", str(target_dir),
        "--target", TARGET_TRIPLE,
        "-p", PKG,
        "--",
        "-C", "symbol-mangling-version=v0",
        "-C", "save-temps",
        "-C", "linker=true",
    ]
    r = subprocess.run(cmd, cwd=harness_dir, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("cargo rustc failed:\n" + (r.stdout + r.stderr)[-3000:])
    deps = target_dir / TARGET_TRIPLE / "release" / "deps"
    for o in sorted(deps.glob("*.rcgu.o")):
        if "no-opt" in o.name:
            continue
        rec = parse_obj_func(o)
        if rec is not None:
            return rec
    raise RuntimeError(f"Liner::push symbol not found in {deps}")


def run_rebuild_checks(node: NodeImage, expected_rebuilt: bytes, expected_records: dict) -> None:
    lock_txt = (HERE / "harness/Cargo.lock").read_text()
    if "registry+" in lock_txt or "source = " in lock_txt:
        raise ValueError("Cargo.lock contains external registry/source entries")
    for rs in (HERE / "harness").rglob("*.rs"):
        txt = rs.read_text()
        for banned in ("asm!", "global_asm!", "include_bytes!", "unsafe "):
            if banned in txt:
                raise ValueError(f"forbidden token {banned!r} in {rs}")

    with tempfile.TemporaryDirectory(prefix="agy-50e4180-rebuild-") as td:
        tmp = Path(td)
        ch = tmp / "empty-cargo-home"
        ch.mkdir()
        jem = tmp / "libjemalloc.a"
        jem.write_bytes(b"!<arch>\n")

        # Build 1 and Build 2 in completely separate target dirs for determinism
        b1 = build_once(HERE / "harness", tmp / "t1", ch, jem)
        b2 = build_once(HERE / "harness", tmp / "t2", ch, jem)
        if b1["body"] != b2["body"] or b1["cfi"] != b2["cfi"] or b1["lsda"] != b2["lsda"]:
            raise ValueError("double-build determinism check failed")
        if b1["body"] != expected_rebuilt:
            raise ValueError("rebuilt body differs from committed rebuilt.bin")
        t_body, t_cfi, t_lsda, t_aug = node.func_info(START_VA)
        if b1["cfi"] != t_cfi or b1["lsda"] != t_lsda or b1["augmentation"].encode() != t_aug:
            raise ValueError("CFI/LSDA/augmentation mismatch against node #115")

        # Source-mutation negative control: change `[0u8; 66]` -> `[0u8; 68]` (or drop Option) in copy
        mut_harness = tmp / "mut-harness"
        shutil.copytree(HERE / "harness", mut_harness)
        # Fix relative vendor paths in Cargo.toml since mut_harness is in /tmp
        ct = mut_harness / "Cargo.toml"
        ct.write_text(ct.read_text().replace("../../../../", str(ROOT) + "/"))
        rep = mut_harness / "b/src/report.rs"
        rep.write_text(rep.read_text().replace("Option<Status>", "Status"))
        bm = build_once(mut_harness, tmp / "tm", ch, jem)
        if bm["body"] == expected_rebuilt:
            raise ValueError("source-mutation control unexpectedly matched rebuilt.bin")
    print("REBUILD PASS: deterministic double-build + source-mutation control rejected")


def run_static_self_test(node: NodeImage) -> None:
    records = json.loads((HERE / "records.json").read_text())
    rebuilt = (HERE / "rebuilt.bin").read_bytes()
    placed = (HERE / "placed.bin").read_bytes()
    t_body, t_cfi, t_lsda, t_aug = node.func_info(START_VA)

    if len(rebuilt) != SIZE or len(placed) != SIZE or len(t_body) != SIZE:
        raise ValueError("body length mismatch")
    rec = records["record"]
    if rec["start"] != START_VA or rec["end"] != END_VA:
        raise ValueError("address bounds mismatch")
    if sha256_bytes(rebuilt) != rec["rebuilt_body_sha256"]:
        raise ValueError("rebuilt.bin digest mismatch")
    if sha256_bytes(placed) != rec["placed_body_sha256"] or placed != t_body:
        raise ValueError("placed.bin raw-equal mismatch")
    if bytes.fromhex(rec["cfi_hex"]) != t_cfi or bytes.fromhex(rec["lsda_hex"]) != t_lsda or rec["augmentation"].encode() != t_aug:
        raise ValueError("unwind metadata mismatch")

    re_placed, _ = audit_and_place(node, START_VA, rebuilt, rec["relocations"], t_body)
    if re_placed != placed:
        raise ValueError("re-derived placed bytes mismatch")

    # 7 static negative controls
    rels = rec["relocations"]
    rel_mask = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    non_rel = next(i for i in range(SIZE) if i not in rel_mask)

    controls = [
        ("flip-non-reloc-byte", lambda: audit_and_place(node, START_VA, rebuilt[:non_rel] + bytes([rebuilt[non_rel] ^ 1]) + rebuilt[non_rel + 1:], rels, t_body)),
        ("drop-reloc", lambda: audit_and_place(node, START_VA, rebuilt, rels[:-1], t_body)),
        ("truncate-body", lambda: audit_and_place(node, START_VA, rebuilt[:-1], rels, t_body)),
        ("wrong-plt32-dest", lambda: audit_and_place(node, START_VA, rebuilt, rels, t_body[:rels[1]["offset"]] + struct.pack("<i", 1) + t_body[rels[1]["offset"] + 4:])),
        ("wrong-got-slot", lambda: audit_and_place(node, START_VA, rebuilt, rels, t_body[:rels[0]["offset"]] + struct.pack("<i", 0) + t_body[rels[0]["offset"] + 4:])),
        ("wrong-reloc-kind", lambda: audit_and_place(node, START_VA, rebuilt, [dict(rels[0], kind=99), *rels[1:]], t_body)),
        ("wrong-start-va", lambda: audit_and_place(node, START_VA + 1, rebuilt, rels, t_body)),
    ]
    rejected = 0
    for name, fn in controls:
        try:
            fn()
        except Exception:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was not rejected!")
    print(f"SELF-TEST PASS: 1 window ({SIZE}/{SIZE} B raw-equal, {len(rels)} relocations audited, cfi=True, lsda=True, {rejected}/{len(controls)} static controls rejected)")


EXPECTED_README_MD_EXACT = ['# RE-001 node #115: clean-room Rust `Liner::push` (`0x50e4180`, 1,351 B)', '', 'Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '', '## Summary', '', "- **Function**: `0x50e4180..0x50e46c7` (`1,351 B`, first-party `foundation`), `base::Liner::push` instantiated for `(NaiveDateTime, &(&'static str, Hash, Range, Option<Status>))`.", '- **Clean-room build**: `#![forbid(unsafe_code)]` Rust 1.95.0 (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=5`), 100% repo-vendored crates (`0` `registry+` / `source =` entries in `harness/Cargo.lock`), verified offline with an empty `CARGO_HOME`.', '- **Exact match**: `0` non-relocation byte diffs (`1,351/1,351 B`), exact `.eh_frame` CFI (`cfi=True`), exact LSDA (`lsda=True`), exact augmentation (`aug=True`), `27/27` audited ELF relocation placements -> `1,351/1,351 B` raw-equal in `placed.bin` (with compiled `rebuilt.bin` + 27 relocations preserved in `prior_candidate`).', '', '## Reproduction (pure Python stdlib, static only)', '', '```sh', '(cd research/work-items/RE-001-node115-agy-foundation-line-push-50e4180 && sha256sum -c MANIFEST.sha256)', 'PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-001-node115-agy-foundation-line-push-50e4180/verify.py --rebuild --self-test', 'PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_agy_foundation_line_push_50e4180_115.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main() -> None:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    node = NodeImage()
    if args.write:
        with tempfile.TemporaryDirectory(prefix="agy-50e4180-write-") as td:
            tmp = Path(td)
            ch = tmp / "empty-cargo-home"
            ch.mkdir()
            jem = tmp / "libjemalloc.a"
            jem.write_bytes(b"!<arch>\n")
            built = build_once(HERE / "harness", tmp / "t", ch, jem)
        t_body, t_cfi, t_lsda, t_aug = node.func_info(START_VA)
        if built["cfi"] != t_cfi or built["lsda"] != t_lsda or built["augmentation"].encode() != t_aug:
            raise ValueError("built unwind metadata does not match node #115")
        placed, audited = audit_and_place(node, START_VA, built["body"], built["relocations"], t_body)
        (HERE / "rebuilt.bin").write_bytes(built["body"])
        (HERE / "placed.bin").write_bytes(placed)
        records = {
            "target": TARGET_REL,
            "target_sha256": TARGET_SHA256,
            "component": "foundation",
            "record": {
                "id": WINDOW_ID,
                "start": START_VA,
                "end": END_VA,
                "size": SIZE,
                "symbol": built["symbol"],
                "rebuilt_body_sha256": sha256_bytes(built["body"]),
                "placed_body_sha256": sha256_bytes(placed),
                "target_body_sha256": sha256_bytes(t_body),
                "cfi_hex": built["cfi"].hex(),
                "lsda_hex": built["lsda"].hex(),
                "augmentation": built["augmentation"],
                "relocations": audited,
            },
        }
        (HERE / "records.json").write_text(json.dumps(records, indent=2) + "\n")
        print(f"WROTE 1 window ({SIZE} B, {len(audited)} relocations audited)")

    if args.rebuild:
        run_rebuild_checks(node, (HERE / "rebuilt.bin").read_bytes(), json.loads((HERE / "records.json").read_text()))

    if args.self_test or (not args.write and not args.rebuild):
        run_static_self_test(node)


if __name__ == "__main__":
    main()
