#!/usr/bin/env python3
"""Clean-room verification for RE-010-i3924-claim-rewards-central-w1.

Reconstructs and verifies Node #115 action-dispatch (#3924) central router entry
0x2bfb830..0x2bfbe1a (1,514 B, central claim_rewards) against hl-node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HARNESS = HERE / "harness"
ROOT = HERE.parents[2]
TARGET_BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

FDE_START = 0x2BFB830
FDE_END = 0x2BFBE1A
FDE_LEN = FDE_END - FDE_START  # 1514
WINDOW_ID = "node115-i3924-claim-rewards-central-w1-2bfb830"

SUPPORTED_TYPES = {2, 4, 9, 41, 42}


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


def read_va(raw: bytes, secs: list[dict], va: int, length: int) -> bytes:
    for s in secs:
        if s["addr"] and s["addr"] <= va and va + length <= s["addr"] + s["size"]:
            off = s["off"] + (va - s["addr"])
            return raw[off:off + length]
    raise KeyError(f"VA 0x{va:x} not mapped")


def extract_from_objs(deps_dir: Path) -> dict:
    matches = []
    for obj in sorted(deps_dir.glob("hl_re004_moves_bin*.rcgu.o")):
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

        for name, _, shndx, val, sz in syms:
            if "claim_2bfb830" not in name or sz == 0:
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
                    require(rtype in SUPPORTED_TYPES, f"unsupported reloc type {rtype} at +0x{r_off - val:x}")
                    relocs.append({
                        "offset": int(r_off - val),
                        "width": 4,
                        "type": int(rtype),
                        "addend": int(r_add),
                    })
            relocs.sort(key=lambda r: r["offset"])
            matches.append({"symbol": name, "body": body, "relocs": relocs})
    require(len(matches) == 1, f"expected 1 claim_2bfb830 symbol in post-LTO objs, got {len(matches)}")
    return matches[0]


def build_variant(target_dir: Path, extra_rustflags: str = "") -> tuple[dict, str]:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    rf = "-C save-temps"
    if extra_rustflags:
        rf = f"{rf} {extra_rustflags}"
    env["RUSTFLAGS"] = rf
    deps_dir = target_dir / "release" / "deps"
    if deps_dir.is_dir():
        for p in sorted(deps_dir.glob("hl_re004_moves_bin*")):
            if p.is_file():
                p.unlink()
    cmd = [
        "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
        "--manifest-path", str(HARNESS / "Cargo.toml"),
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    require(proc.returncode == 0, f"cargo build failed:\n{proc.stderr}")
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    return extract_from_objs(deps_dir), ver


def non_reloc_diffs(a: bytes, b: bytes, relocs: list[dict]) -> list[int]:
    masked = {r["offset"] + k for r in relocs for k in range(r["width"])}
    return [i for i in range(min(len(a), len(b))) if i not in masked and a[i] != b[i]]


def verify_all(write_outputs: bool) -> dict:
    require(TARGET_BIN.is_file(), f"missing target binary: {TARGET_BIN}")
    raw = TARGET_BIN.read_bytes()
    require(sha256_hex(raw) == TARGET_SHA256, "target binary SHA-256 mismatch")
    secs = parse_elf_sections(raw)
    target_body = read_va(raw, secs, FDE_START, FDE_LEN)

    with tempfile.TemporaryDirectory(prefix="re010_claim_central_a_") as ta, \
         tempfile.TemporaryDirectory(prefix="re010_claim_central_b_") as tb:
        ta_p, tb_p = Path(ta), Path(tb)
        b1, ver1 = build_variant(ta_p)
        b2, ver2 = build_variant(tb_p)
        require(ver1 == ver2, "rustc version mismatch")
        require(b1["body"] == b2["body"] and b1["relocs"] == b2["relocs"], "non-deterministic double build")

        # Rust unit test
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(ta_p)
        tproc = subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked", "-p", "hl_re004_moves_l1",
             "--manifest-path", str(HARNESS / "Cargo.toml")],
            env=env, capture_output=True, text=True,
        )
        require(tproc.returncode == 0, f"cargo test failed:\n{tproc.stdout}\n{tproc.stderr}")

        # Negative source control: None instead of Some(SignedNtl(0))
        b_ctl, _ = build_variant(ta_p, extra_rustflags="--cfg ctl_wrong_net_override")

    body = b1["body"]
    relocs = b1["relocs"]
    require(len(body) == FDE_LEN, f"length mismatch: {len(body)} != {FDE_LEN}")
    diffs = non_reloc_diffs(body, target_body, relocs)
    require(len(diffs) == 0, f"non-relocation diffs at {diffs[:20]}")

    raw_eq = sum(1 for a, b in zip(body, target_body) if a == b)
    ctl_rejected = (len(b_ctl["body"]) != FDE_LEN) or (len(non_reloc_diffs(b_ctl["body"], target_body, b_ctl["relocs"])) > 0)
    require(ctl_rejected, "source negative control ctl_wrong_net_override was not rejected")

    masked = {r["offset"] + k for r in relocs for k in range(r["width"])}
    unmasked = [i for i in range(FDE_LEN) if i not in masked]
    step = max(1, len(unmasked) // 8)
    flip_sites = unmasked[::step][:8]
    for pos in flip_sites:
        mut = bytearray(body)
        mut[pos] ^= 0xFF
        require(len(non_reloc_diffs(bytes(mut), target_body, relocs)) == 1, f"bitflip at {pos} missed")

    rec_obj = {
        "schema_version": 1,
        "work_item": "RE-010-i3924-claim-rewards-central-w1",
        "target": "node115",
        "target_sha256": TARGET_SHA256,
        "compiler": ver1,
        "deterministic_double_build": True,
        "total_bytes": FDE_LEN,
        "total_raw_equal_bytes": raw_eq,
        "total_relocations": len(relocs),
        "controls": {
            "source_ctl_wrong_net_override_rejected": ctl_rejected,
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
                "source_body_sha256": sha256_hex(body),
                "target_body_sha256": sha256_hex(target_body),
                "raw_equal_bytes": raw_eq,
                "non_relocation_diffs": 0,
                "relocations": relocs,
            }
        ],
    }

    if write_outputs:
        (HERE / "bodies.bin").write_bytes(body)
        (HERE / "records.json").write_text(json.dumps(rec_obj, indent=2) + "\n")
        log_txt = (
            f"target_sha256={TARGET_SHA256}\n"
            f"compiler={ver1}\n"
            f"window={WINDOW_ID} 0x{FDE_START:x}..0x{FDE_END:x} ({FDE_LEN} B)\n"
            f"deterministic_double_build=True\n"
            f"relocations={len(relocs)} raw_equal_bytes={raw_eq}/{FDE_LEN} non_relocation_diffs=0\n"
            f"source_ctl_wrong_net_override_rejected={ctl_rejected}\n"
            f"byte_flip_controls_passed={len(flip_sites)}/{len(flip_sites)}\n"
        )
        (HERE / "offline.log").write_text(log_txt)
        manifest_files = sorted(
            str(p.relative_to(HERE))
            for p in sorted(HERE.rglob("*"))
            if p.is_file() and p.name != "MANIFEST.sha256" and "target" not in p.parts
        )
        lines = [f"{sha256_hex((HERE / rel).read_bytes())}  {rel}" for rel in manifest_files]
        (HERE / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")
    else:
        require((HERE / "bodies.bin").read_bytes() == body, "bodies.bin drift")
        committed = json.loads((HERE / "records.json").read_text())
        require(committed["records"][0]["source_body_sha256"] == sha256_hex(body), "records.json hash drift")
        require(committed["records"][0]["relocations"] == relocs, "records.json relocs drift")

    return {
        "status": "ok",
        "total_bytes": FDE_LEN,
        "raw_equal_bytes": raw_eq,
        "total_relocations": len(relocs),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    res = verify_all(write_outputs=args.write)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
