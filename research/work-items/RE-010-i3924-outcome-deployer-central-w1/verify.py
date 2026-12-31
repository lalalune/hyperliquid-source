#!/usr/bin/env python3
"""Clean-room verification for RE-010-i3924-outcome-deployer-central-w1.

Reconstructs and verifies Node #115 action-dispatch (#3924) central private callee
0x2c5f370..0x2c5f64f (735 B, Exchange<SimAux>::register_outcome_deployer) against
hl-node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
"""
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

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

FDE_START = 0x2C5F370
FDE_END = 0x2C5F64F
FDE_LEN = FDE_END - FDE_START  # 735
WINDOW_ID = "node115-i3924-outcome-deployer-central-w1-2c5f370"

# Zero-peeking external targets (established in registered windows / dynamic tables, never read from target .text)
KNOWN_DUP_VENUE_VA = 0x446A8E0      # node115-i3924-label-collision-446a8e0
KNOWN_SDALLOCX_VA = 0x635DE30       # node115-native-w3-tls-0320
RODATA_UNIQUE_LITERALS = [
    b"already activated",
    b"invalid outcome deployer",
    b"duplicate venue name",
    b"invalid deployer",
]

R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_GOTPCREL = 9
R_X86_64_GOTPCRELX = 41
R_X86_64_REX_GOTPCRELX = 42
SUPPORTED_TYPES = {R_X86_64_PC32, R_X86_64_PLT32, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX}


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def parse_elf_sections(data: bytes) -> list[dict]:
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not ELF64 LE")
    e_shoff, = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off, shstr_sz = struct.unpack_from("<QQ", data, e_shoff + e_shstrndx * e_shentsize + 24)
    shstr = data[shstr_off:shstr_off + shstr_sz]

    def cstr(tab: bytes, idx: int) -> str:
        end = tab.find(b"\x00", idx)
        return tab[idx:end].decode("utf-8", errors="replace")

    secs = []
    for i in range(e_shnum):
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, sh_link, sh_info, _, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, e_shoff + i * e_shentsize
        )
        secs.append({
            "idx": i, "name": cstr(shstr, sh_name), "type": sh_type, "flags": sh_flags,
            "addr": sh_addr, "off": sh_off, "size": sh_size,
            "link": sh_link, "info": sh_info, "entsize": sh_entsize,
        })
    return secs


def sec_by_name(secs: list[dict], name: str) -> dict:
    for s in secs:
        if s["name"] == name:
            return s
    raise KeyError(name)


def read_va(raw: bytes, secs: list[dict], va: int, length: int) -> bytes:
    for s in secs:
        if s["addr"] and s["addr"] <= va and va + length <= s["addr"] + s["size"]:
            off = s["off"] + (va - s["addr"])
            return raw[off:off + length]
    raise KeyError(f"VA 0x{va:x} not mapped")


def resolve_got_slot(raw: bytes, secs: list[dict], target_va: int) -> int:
    rd = sec_by_name(secs, ".rela.dyn")
    hits = []
    for pos in range(rd["off"], rd["off"] + rd["size"], rd["entsize"]):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend == target_va:  # R_X86_64_RELATIVE
            hits.append(r_offset)
    require(len(hits) == 1, f"expected unique GOT slot for 0x{target_va:x}, got {hits}")
    return hits[0]


def resolve_plt_slot(raw: bytes, secs: list[dict], sym_name: str) -> int:
    rp = sec_by_name(secs, ".rela.plt")
    dynsym = secs[rp["link"]]
    dynstr = secs[dynsym["link"]]
    plt = sec_by_name(secs, ".plt")
    strtab = raw[dynstr["off"]:dynstr["off"] + dynstr["size"]]

    def cstr(idx: int) -> str:
        end = strtab.find(b"\x00", idx)
        return strtab[idx:end].decode("utf-8", errors="replace")

    for i, pos in enumerate(range(rp["off"], rp["off"] + rp["size"], rp["entsize"])):
        _, r_info, _ = struct.unpack_from("<QQq", raw, pos)
        sym_idx = r_info >> 32
        st_name, = struct.unpack_from("<I", raw, dynsym["off"] + sym_idx * dynsym["entsize"])
        if cstr(st_name) == sym_name:
            return plt["addr"] + (i + 1) * 16
    raise KeyError(f"PLT symbol {sym_name} not found")


def resolve_unique_rodata(raw: bytes, secs: list[dict]) -> dict[bytes, int]:
    ro = sec_by_name(secs, ".rodata")
    blob = raw[ro["off"]:ro["off"] + ro["size"]]
    out = {}
    for lit in RODATA_UNIQUE_LITERALS:
        pos = blob.find(lit)
        require(pos >= 0 and blob.find(lit, pos + 1) == -1, f"literal not unique in .rodata: {lit!r}")
        out[lit] = ro["addr"] + pos
    return out


def extract_from_objs(deps_dir: Path) -> dict:
    matches = []
    for obj in sorted(deps_dir.glob("exch*.rcgu.o")):
        raw = obj.read_bytes()
        secs = parse_elf_sections(raw)
        symtab = next((s for s in secs if s["type"] == 2), None)
        if not symtab:
            continue
        strtab_sec = secs[symtab["link"]]
        strtab = raw[strtab_sec["off"]:strtab_sec["off"] + strtab_sec["size"]]

        def cstr(idx: int) -> str:
            end = strtab.find(b"\x00", idx)
            return strtab[idx:end].decode("utf-8", errors="replace")

        syms = []
        for idx in range(symtab["size"] // symtab["entsize"]):
            st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", raw, symtab["off"] + idx * symtab["entsize"]
            )
            syms.append((cstr(st_name), st_info, st_shndx, st_value, st_size))

        for name, st_info, shndx, val, sz in syms:
            if "register_outcome_deployer" not in name or sz == 0:
                continue
            sec = secs[shndx]
            body = raw[sec["off"] + val:sec["off"] + val + sz]
            rela_sec = next((s for s in secs if s["type"] == 4 and s["info"] == shndx), None)
            relocs = []
            if rela_sec:
                for pos in range(rela_sec["off"], rela_sec["off"] + rela_sec["size"], rela_sec["entsize"]):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, pos)
                    if not (val <= r_off < val + sz):
                        continue
                    rtype = r_info & 0xFFFFFFFF
                    sidx = r_info >> 32
                    sname, _, sshndx, sval, _ = syms[sidx]
                    rodata_snippet = b""
                    if 0 < sshndx < len(secs):
                        tsec = secs[sshndx]
                        if ".rodata" in tsec["name"]:
                            t_off = tsec["off"] + sval
                            rodata_snippet = raw[t_off:t_off + 64]
                    relocs.append({
                        "offset": int(r_off - val),
                        "width": 4,
                        "type": int(rtype),
                        "addend": int(r_add),
                        "symbol": sname,
                        "rodata_prefix": rodata_snippet.hex(),
                    })
            relocs.sort(key=lambda r: r["offset"])
            matches.append({"symbol": name, "body": body, "relocs": relocs})
    # Select SimAux monomorphization (checks is_halted at +0x42ac: bytes ac 42 00 00, vs LiveAux +0x4e1c: 1c 4e 00 00)
    sim = [m for m in matches if b"\x80\xbe\xac\x42\x00\x00\x00" in m["body"]]
    require(len(sim) == 1, f"expected 1 SimAux register_outcome_deployer, got {len(sim)} of {len(matches)}")
    return sim[0]


def build_variant(target_dir: Path, extra_rustc: list[str] | None = None) -> tuple[dict, str]:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    deps_dir = target_dir / "release" / "deps"
    if deps_dir.is_dir():
        for p in deps_dir.glob("exch*"):
            if p.is_file():
                p.unlink()
    cmd = [
        "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
        "-p", "exch", "--manifest-path", str(HERE / "Cargo.toml"),
        "--", "-C", "save-temps",
    ]
    if extra_rustc:
        cmd.extend(extra_rustc)
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    require(proc.returncode == 0, f"cargo rustc failed:\n{proc.stderr}")
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    return extract_from_objs(deps_dir), ver


def place_zero_peeking(
    body: bytes, relocs: list[dict], got_dup: int, got_sdallocx: int, plt_unwind: int, ro_map: dict[bytes, int]
) -> tuple[bytes, list[dict], list[dict]]:
    buf = bytearray(body)
    placed, surviving = [], []
    for r in relocs:
        off, rtype, addend, sym = r["offset"], r["type"], r["addend"], r["symbol"]
        require(rtype in SUPPORTED_TYPES, f"unsupported reloc type {rtype} at +0x{off:x}")
        target_va = None
        reason = None
        if "is_dup_venue" in sym:
            target_va, reason = got_dup, "got:node115-i3924-label-collision-446a8e0"
        elif "sdallocx" in sym:
            target_va, reason = got_sdallocx, "got:node115-native-w3-tls-0320"
        elif sym == "_Unwind_Resume":
            target_va, reason = plt_unwind, "plt:_Unwind_Resume"
        elif r["rodata_prefix"]:
            blob = bytes.fromhex(r["rodata_prefix"])
            for lit, va in ro_map.items():
                if blob.startswith(lit):
                    target_va, reason = va, f"rodata:{lit.decode()}"
                    break
        if target_va is not None:
            disp = target_va + addend - (FDE_START + off)
            struct.pack_into("<i", buf, off, disp)
            placed.append({"offset": off, "type": rtype, "addend": addend, "target_va": hex(target_va), "reason": reason})
        else:
            surviving.append({"offset": off, "width": 4, "type": rtype, "addend": addend})
    return bytes(buf), placed, surviving


def non_reloc_diffs(a: bytes, b: bytes, relocs: list[dict]) -> list[int]:
    masked = set()
    for r in relocs:
        for k in range(r["width"]):
            masked.add(r["offset"] + k)
    return [i for i in range(min(len(a), len(b))) if i not in masked and a[i] != b[i]]


def verify_all(write_outputs: bool) -> dict:
    require(TARGET_BIN.is_file(), f"missing target binary: {TARGET_BIN}")
    raw = TARGET_BIN.read_bytes()
    require(sha256_hex(raw) == TARGET_SHA256, "target binary SHA-256 mismatch")
    secs = parse_elf_sections(raw)

    target_body = read_va(raw, secs, FDE_START, FDE_LEN)
    got_dup = resolve_got_slot(raw, secs, KNOWN_DUP_VENUE_VA)
    got_sdallocx = resolve_got_slot(raw, secs, KNOWN_SDALLOCX_VA)
    plt_unwind = resolve_plt_slot(raw, secs, "_Unwind_Resume")
    ro_map = resolve_unique_rodata(raw, secs)

    with tempfile.TemporaryDirectory(prefix="re010_outcome_central_a_") as ta, \
         tempfile.TemporaryDirectory(prefix="re010_outcome_central_b_") as tb:
        ta_p, tb_p = Path(ta), Path(tb)
        b1, ver1 = build_variant(ta_p)
        b2, ver2 = build_variant(tb_p)
        require(ver1 == ver2, "rustc version mismatch across double build")
        require(b1["body"] == b2["body"] and b1["relocs"] == b2["relocs"], "non-deterministic double build")

        # Rust unit tests
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(ta_p)
        tproc = subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked", "-p", "exch", "--manifest-path", str(HERE / "Cargo.toml")],
            env=env, capture_output=True, text=True,
        )
        require(tproc.returncode == 0, f"cargo test failed:\n{tproc.stdout}\n{tproc.stderr}")

        # Negative source control: wrong tier comparison order
        b_ctl, _ = build_variant(ta_p, extra_rustc=["--cfg", "ctl_wrong_tier_cmp"])

    placed_body, placed, surviving = place_zero_peeking(
        b1["body"], b1["relocs"], got_dup, got_sdallocx, plt_unwind, ro_map
    )
    require(len(placed_body) == FDE_LEN, f"length mismatch: {len(placed_body)} != {FDE_LEN}")
    diffs = non_reloc_diffs(placed_body, target_body, surviving)
    require(len(diffs) == 0, f"non-relocation diffs at {diffs[:20]}")

    raw_eq = sum(1 for a, b in zip(placed_body, target_body) if a == b)

    # Negative source control must differ
    ctl_body, _, ctl_surv = place_zero_peeking(
        b_ctl["body"], b_ctl["relocs"], got_dup, got_sdallocx, plt_unwind, ro_map
    )
    ctl_rejected = (len(ctl_body) != FDE_LEN) or (len(non_reloc_diffs(ctl_body, target_body, ctl_surv)) > 0)
    require(ctl_rejected, "source negative control ctl_wrong_tier_cmp was not rejected")

    # Non-relocation byte-flip negative controls (8 positions)
    masked = {r["offset"] + k for r in surviving for k in range(r["width"])}
    unmasked = [i for i in range(FDE_LEN) if i not in masked]
    step = max(1, len(unmasked) // 8)
    flip_sites = unmasked[::step][:8]
    for pos in flip_sites:
        mut = bytearray(placed_body)
        mut[pos] ^= 0xFF
        require(len(non_reloc_diffs(bytes(mut), target_body, surviving)) == 1, f"bitflip at {pos} missed")

    rec_obj = {
        "schema_version": 1,
        "work_item": "RE-010-i3924-outcome-deployer-central-w1",
        "target": "node115",
        "target_sha256": TARGET_SHA256,
        "compiler": ver1,
        "deterministic_double_build": True,
        "total_bytes": FDE_LEN,
        "total_raw_equal_bytes": raw_eq,
        "total_placed_relocations": len(placed),
        "total_relocations": len(surviving),
        "controls": {
            "source_ctl_wrong_tier_cmp_rejected": ctl_rejected,
            "byte_flip_controls_passed": len(flip_sites),
        },
        "records": [
            {
                "id": WINDOW_ID,
                "component": "action-dispatch",
                "start": FDE_START,
                "end": FDE_END,
                "start_hex": hex(FDE_START),
                "end_hex": hex(FDE_END),
                "source_offset": 0,
                "source_length": FDE_LEN,
                "source_body_sha256": sha256_hex(placed_body),
                "target_body_sha256": sha256_hex(target_body),
                "raw_equal_bytes": raw_eq,
                "non_relocation_diffs": 0,
                "placed_relocations": placed,
                "relocations": surviving,
            }
        ],
    }

    if write_outputs:
        (HERE / "bodies.bin").write_bytes(placed_body)
        (HERE / "records.json").write_text(json.dumps(rec_obj, indent=2, sort_keys=True) + "\n")
        log_txt = (
            f"target_sha256={TARGET_SHA256}\n"
            f"compiler={ver1}\n"
            f"window={WINDOW_ID} 0x{FDE_START:x}..0x{FDE_END:x} ({FDE_LEN} B)\n"
            f"deterministic_double_build=True\n"
            f"placed_relocations={len(placed)} surviving_relocations={len(surviving)}\n"
            f"raw_equal_bytes={raw_eq}/{FDE_LEN} non_relocation_diffs=0\n"
            f"source_ctl_wrong_tier_cmp_rejected={ctl_rejected}\n"
            f"byte_flip_controls_passed={len(flip_sites)}/{len(flip_sites)}\n"
        )
        (HERE / "offline.log").write_text(log_txt)
        manifest_files = [
            "Cargo.toml", "Cargo.lock", "README.md",
            "exch/Cargo.toml", "exch/src/main.rs",
            "ext/Cargo.toml", "ext/src/lib.rs",
            "verify.py", "bodies.bin", "records.json", "offline.log",
        ]
        lines = []
        for rel in manifest_files:
            p = HERE / rel
            if p.is_file():
                lines.append(f"{sha256_hex(p.read_bytes())}  {rel}")
        (HERE / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")
    else:
        require((HERE / "bodies.bin").read_bytes() == placed_body, "bodies.bin drift")
        committed = json.loads((HERE / "records.json").read_text())
        require(committed["records"][0]["source_body_sha256"] == sha256_hex(placed_body), "records.json hash drift")
        require(committed["records"][0]["relocations"] == surviving, "records.json relocs drift")

    return {
        "status": "ok",
        "total_bytes": FDE_LEN,
        "raw_equal_bytes": raw_eq,
        "total_placed_relocations": len(placed),
        "total_relocations": len(surviving),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    res = verify_all(write_outputs=args.write)
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
