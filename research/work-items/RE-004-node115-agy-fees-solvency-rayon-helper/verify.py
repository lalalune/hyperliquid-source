#!/usr/bin/env python3
"""Pure-stdlib offline verifier for Node #115 fees solvency rayon helper (0x3ebfdb0)."""
import argparse
import glob
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START_VA = 0x3EBFDB0
LENGTH = 1185
END_VA = START_VA + LENGTH
WIN_ID = "node115-agy-fees-solvency-rayon-helper-3ebfdb0"
PKT = pathlib.Path(__file__).resolve().parent
ROOT = PKT.parents[2]
TARGET = ROOT / "artifacts/node/115/hl-node"
MANIFEST_FILES = [
    "Cargo.toml",
    "Cargo.lock",
    "hl_base/Cargo.toml",
    "hl_base/src/lib.rs",
    "src/main.rs",
    "README.md",
    "verify.py",
    "bodies.bin",
    "records.json",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_target_slice(path: pathlib.Path, va: int, length: int) -> bytes:
    data = path.read_bytes()
    digest = sha256_bytes(data)
    if digest != TARGET_SHA256:
        raise RuntimeError(f"target sha256 mismatch: {digest} != {TARGET_SHA256}")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1 and p_vaddr <= va and va + length <= p_vaddr + p_filesz:
            fo = p_offset + (va - p_vaddr)
            return data[fo : fo + length]
    raise RuntimeError(f"VA {hex(va)}..{hex(va + length)} not found in PT_LOAD")


def extract_helper_from_target_dir(tdir: pathlib.Path) -> tuple[str, bytes, list[dict]]:
    objs = sorted(glob.glob(str(tdir / "release/deps/solvency_rayon_helper*.o")))
    matches = []
    for o in objs:
        data = pathlib.Path(o).read_bytes()
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", data, 58)
        shs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        symtab = next((s for s in shs if s[1] == 2), None)
        if not symtab:
            continue
        strtab = shs[symtab[6]]
        sdata = data[strtab[4] : strtab[4] + strtab[5]]
        for idx in range(symtab[5] // 24):
            st_name, _, _, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data, symtab[4] + idx * 24)
            nm = sdata[st_name : sdata.find(b"\0", st_name)].decode("utf-8", "ignore")
            if st_size > 200 and nm.startswith("_RINvNvNtNt") and "24bridge_producer_consumer6helperINtNt" in nm and "5range12IterProducer" in nm:
                sec = shs[st_shndx]
                body = data[sec[4] + st_value : sec[4] + st_value + st_size]
                relocs = []
                for s in shs:
                    if s[1] == 4 and s[7] == st_shndx:
                        for ri in range(s[5] // 24):
                            r_off, r_info, r_add = struct.unpack_from("<QQq", data, s[4] + ri * 24)
                            if st_value <= r_off < st_value + st_size:
                                rsym = r_info >> 32
                                rtype = r_info & 0xFFFFFFFF
                                sn_off = struct.unpack_from("<I", data, symtab[4] + rsym * 24)[0]
                                sn = sdata[sn_off : sdata.find(b"\0", sn_off)].decode("utf-8", "ignore")
                                relocs.append(
                                    {
                                        "offset": int(r_off - st_value),
                                        "size": 4,
                                        "type": int(rtype),
                                        "addend": int(r_add),
                                        "symbol": sn,
                                    }
                                )
                relocs.sort(key=lambda r: r["offset"])
                matches.append((nm, body, relocs))
    if len(matches) != 1:
        raise RuntimeError(f"expected 1 helper symbol, found {len(matches)}")
    return matches[0]


def build_once(tdir: pathlib.Path, cargo_home: pathlib.Path) -> tuple[str, bytes, list[dict]]:
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["RUSTFLAGS"] = (
        "-Csymbol-mangling-version=v0 -Cllvm-args=-threads=4 -Csave-temps "
        "-C link-arg=-Wl,--unresolved-symbols=ignore-all"
    )
    proc = subprocess.run(
        ["cargo", "build", "--release", "--offline", "--locked", "--target-dir", str(tdir)],
        cwd=PKT,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{proc.stdout}\n{proc.stderr}")
    return extract_helper_from_target_dir(tdir)


def compare_bytes(src: bytes, tgt: bytes, relocs: list[dict]) -> tuple[int, int, list[int]]:
    if len(src) != len(tgt):
        raise RuntimeError(f"length mismatch: {len(src)} != {len(tgt)}")
    mask = [False] * len(src)
    for r in relocs:
        off, sz = r["offset"], r["size"]
        if off < 0 or sz < 0 or off + sz > len(src):
            raise RuntimeError(f"relocation out of bounds: {r}")
        for i in range(off, off + sz):
            if mask[i]:
                raise RuntimeError(f"overlapping relocation at byte {i}")
            mask[i] = True
    raw_eq = sum(1 for a, b in zip(src, tgt) if a == b)
    fixed_bytes = sum(1 for m in mask if not m)
    fixed_diffs = [i for i in range(len(src)) if not mask[i] and src[i] != tgt[i]]
    return raw_eq, fixed_bytes, fixed_diffs


def run_negative_controls(src: bytes, tgt: bytes, relocs: list[dict]) -> dict:
    mask = [False] * len(src)
    for r in relocs:
        for i in range(r["offset"], r["offset"] + r["size"]):
            mask[i] = True
    fixed_flips_rejected = 0
    for i in range(len(src)):
        if mask[i]:
            continue
        mut = bytearray(src)
        mut[i] ^= 0x01
        _, _, diffs = compare_bytes(bytes(mut), tgt, relocs)
        if diffs == [i]:
            fixed_flips_rejected += 1
    reloc_drops_rejected = 0
    for idx in range(len(relocs)):
        reduced = relocs[:idx] + relocs[idx + 1 :]
        _, _, diffs = compare_bytes(src, tgt, reduced)
        if len(diffs) > 0:
            reloc_drops_rejected += 1
    trunc_rejected = False
    try:
        compare_bytes(src[:-1], tgt, relocs)
    except RuntimeError:
        trunc_rejected = True
    return {
        "fixed_byte_flips_rejected": fixed_flips_rejected,
        "reloc_drops_rejected": reloc_drops_rejected,
        "truncation_rejected": trunc_rejected,
    }


def write_manifest() -> None:
    lines = []
    for rel in MANIFEST_FILES:
        digest = sha256_bytes((PKT / rel).read_bytes())
        lines.append(f"{digest}  {rel}")
    (PKT / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if not args.rebuild and not args.check:
        args.check = True

    tgt = read_target_slice(TARGET, START_VA, LENGTH)

    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="agy-3ebfdb0-build-") as tmp:
            tmp_p = pathlib.Path(tmp)
            ch = tmp_p / "empty-cargo-home"
            ch.mkdir()
            sym1, body1, rel1 = build_once(tmp_p / "b1", ch)
            sym2, body2, rel2 = build_once(tmp_p / "b2", ch)
            if body1 != body2 or rel1 != rel2 or sym1 != sym2:
                raise RuntimeError("non-deterministic rebuild detected")
        raw_eq, fixed_bytes, fixed_diffs = compare_bytes(body1, tgt, rel1)
        if len(fixed_diffs) != 0:
            raise RuntimeError(f"rebuild had {len(fixed_diffs)} fixed diffs: {fixed_diffs[:10]}")
        (PKT / "bodies.bin").write_bytes(body1)
        rec = {
            "target_sha256": TARGET_SHA256,
            "bodies_path": "research/work-items/RE-004-node115-agy-fees-solvency-rayon-helper/bodies.bin",
            "bodies_sha256": sha256_bytes(body1),
            "deterministic_double_build": True,
            "records": [
                {
                    "id": WIN_ID,
                    "component": "fees",
                    "start": START_VA,
                    "end": END_VA,
                    "length": LENGTH,
                    "source_offset": 0,
                    "source_body_sha256": sha256_bytes(body1),
                    "target_body_sha256": sha256_bytes(tgt),
                    "symbol": sym1,
                    "raw_equal": raw_eq,
                    "fixed_bytes": fixed_bytes,
                    "fixed_diffs": 0,
                    "relocation_count": len(rel1),
                    "relocations": rel1,
                }
            ],
        }
        (PKT / "records.json").write_text(json.dumps(rec, indent=2) + "\n")
        write_manifest()

    # Always run --check verification on committed artifacts
    bodies = (PKT / "bodies.bin").read_bytes()
    rec = json.loads((PKT / "records.json").read_text())
    r0 = rec["records"][0]
    if sha256_bytes(bodies) != rec["bodies_sha256"] or sha256_bytes(bodies) != r0["source_body_sha256"]:
        raise RuntimeError("bodies.bin sha256 mismatch vs records.json")
    if sha256_bytes(tgt) != r0["target_body_sha256"]:
        raise RuntimeError("target_body_sha256 mismatch vs hl-node")
    raw_eq, fixed_bytes, fixed_diffs = compare_bytes(bodies, tgt, r0["relocations"])
    if len(fixed_diffs) != 0:
        raise RuntimeError(f"fixed_diffs != 0: {fixed_diffs[:10]}")
    neg = run_negative_controls(bodies, tgt, r0["relocations"])
    if neg["fixed_byte_flips_rejected"] != fixed_bytes or neg["reloc_drops_rejected"] != len(r0["relocations"]) or not neg["truncation_rejected"]:
        raise RuntimeError(f"negative controls failed: {neg}")
    out = {
        "status": "PASS",
        "id": WIN_ID,
        "start": hex(START_VA),
        "end": hex(END_VA),
        "length": len(bodies),
        "raw_equal": raw_eq,
        "fixed_bytes": fixed_bytes,
        "fixed_diffs": len(fixed_diffs),
        "relocation_count": len(r0["relocations"]),
        "negative_controls": neg,
    }
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
