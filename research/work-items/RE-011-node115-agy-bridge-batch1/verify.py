#!/usr/bin/env python3
"""Offline verifier and deterministic builder for Bridge Batch 1 (node #115).

Pure Python stdlib + repository tools/ (no pyelftools/capstone).
Matches two complete first-party bridge .text FDEs on Linux x86-64 node #115:
  - 0x154ad50..0x154af9d (589 B): cached bridge address lookup (LazyLock<Mutex<BTreeMap>>)
  - 0x3675e90..0x3676389 (1,273 B): ValidatorSet -> ValidatorSetUpdate converter
"""

from __future__ import annotations

import argparse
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

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
NODE_PATH = ROOT / "artifacts" / "node" / "115" / "hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import fde_extents  # noqa: E402

TARGETS = [
    {
        "id": "node115-agy-bridge-b1-cache-lookup-154ad50",
        "key": "0x154ad50",
        "start": 0x154AD50,
        "end": 0x154AF9D,
        "size": 589,
        "symbol_sub": "lookup_cached_bridge_address",
        "kind": "cache_lookup",
        "label": "Bridge cached address lookup via LazyLock<parking_lot::Mutex<BTreeMap<Chain, BTreeMap<u128, [u8; 20]>>>> (0x154ad50)",
    },
    {
        "id": "node115-agy-bridge-b1-validator-set-update-3675e90",
        "key": "0x3675e90",
        "start": 0x3675E90,
        "end": 0x3676389,
        "size": 1273,
        "symbol_sub": "validator_set_to_update",
        "kind": "vsu",
        "label": "Bridge ValidatorSet::to_update descending-power converter (0x3675e90)",
    },
]

RELOC_NAMES = {2: "R_X86_64_PC32", 4: "R_X86_64_PLT32", 9: "R_X86_64_GOTPCREL", 41: "R_X86_64_GOTPCRELX", 42: "R_X86_64_REX_GOTPCRELX"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf64_sections(raw: bytes) -> dict[str, dict[str, int]]:
    if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise ValueError("Expected ELF64 little-endian input")
    (e_shoff,) = struct.unpack_from("<Q", raw, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shs = [
        struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    strtab_off, strtab_sz = shs[e_shstrndx][4], shs[e_shstrndx][5]
    strtab = raw[strtab_off : strtab_off + strtab_sz]

    def sname(idx: int) -> str:
        return strtab[idx : strtab.index(0, idx)].decode("utf-8", "replace")

    out: dict[str, dict[str, int]] = {}
    for idx, sh in enumerate(shs):
        out[sname(sh[0])] = {
            "index": idx,
            "type": sh[1],
            "flags": sh[2],
            "addr": sh[3],
            "offset": sh[4],
            "size": sh[5],
            "link": sh[6],
            "info": sh[7],
        }
    return out


def extract_obj_symbol(obj_path: Path, symbol_sub: str) -> tuple[bytes, list[dict], bytes | None, str]:
    raw = obj_path.read_bytes()
    (e_shoff,) = struct.unpack_from("<Q", raw, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shs = [
        struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    strtab = raw[shs[e_shstrndx][4] : shs[e_shstrndx][4] + shs[e_shstrndx][5]]

    def sname(idx: int) -> str:
        return strtab[idx : strtab.index(0, idx)].decode("utf-8", "replace")

    symtab_sh = next(s for s in shs if s[1] == 2)
    symstr_sh = shs[symtab_sh[6]]
    symstr = raw[symstr_sh[4] : symstr_sh[4] + symstr_sh[5]]

    syms: list[tuple[str, int, int, int]] = []
    for o in range(symtab_sh[4], symtab_sh[4] + symtab_sh[5], 24):
        st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", raw, o)
        if st_name:
            nm = symstr[st_name : symstr.index(0, st_name)].decode("utf-8", "replace")
        elif st_shndx < len(shs):
            nm = sname(shs[st_shndx][0])
        else:
            nm = ""
        syms.append((nm, st_shndx, st_val, st_size))

    matched = [
        (nm, shndx, val, sz)
        for nm, shndx, val, sz in syms
        if symbol_sub in nm and sz > 0 and shndx < len(shs) and sname(shs[shndx][0]).startswith(".text")
    ]
    if len(matched) != 1:
        raise RuntimeError(f"Expected 1 match for {symbol_sub} in {obj_path}, got {len(matched)}: {matched}")
    sym_name, sec_idx, sym_val, sym_size = matched[0]
    text_sh = shs[sec_idx]
    text_name = sname(text_sh[0])
    body = raw[text_sh[4] + sym_val : text_sh[4] + sym_val + sym_size]

    relocs: list[dict] = []
    rela_name = ".rela" + text_name
    for sh in shs:
        if sname(sh[0]) == rela_name:
            for o in range(sh[4], sh[4] + sh[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", raw, o)
                if sym_val <= r_off < sym_val + sym_size:
                    r_type = r_info & 0xFFFFFFFF
                    r_sym = syms[r_info >> 32][0]
                    relocs.append(
                        {
                            "offset": r_off - sym_val,
                            "width": 4,
                            "type": r_type,
                            "type_name": RELOC_NAMES.get(r_type, f"R_X86_64_{r_type}"),
                            "addend": r_add,
                            "symbol": r_sym,
                        }
                    )

    lsda = None
    lsda_name = ".gcc_except_table" + text_name[len(".text") :]
    for sh in shs:
        if sname(sh[0]) == lsda_name:
            lsda = raw[sh[4] : sh[4] + sh[5]]
            break
    return body, relocs, lsda, sym_name


def build_cache_lookup(build_dir: Path, mutate: bool = False) -> tuple[bytes, list[dict], bytes | None, str]:
    work = build_dir / "cache_lookup"
    shutil.copytree(PACKET / "cache_lookup", work)
    if mutate:
        lib_rs = work / "src" / "lib.rs"
        txt = lib_rs.read_text(encoding="utf-8")
        lib_rs.write_text(txt.replace("Chain::Mainnet", "Chain::Mainnet").replace("get(&key).copied()", "get(&key).map(|v| *v).or(Some([0u8; 20]))"), encoding="utf-8")
    # Rewrite relative vendor paths so copytree in /tmp resolves to repo vendors
    cargo_toml = work / "Cargo.toml"
    cargo_toml.write_text(
        cargo_toml.read_text(encoding="utf-8").replace("../../../../src/", str(ROOT / "src") + "/")
    , encoding="utf-8")
    target_dir = build_dir / "cache_target"
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    subprocess.run(
        [
            "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--lib",
            "--manifest-path", str(cargo_toml),
            "--", "-Csave-temps",
        ],
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    objs = sorted(glob.glob(str(target_dir / "release" / "deps" / "*cache*.rcgu.o")))
    for o in objs:
        p = Path(o)
        try:
            return extract_obj_symbol(p, "lookup_cached_bridge_address")
        except RuntimeError:
            continue
    raise RuntimeError(f"lookup_cached_bridge_address not found in {objs}")


def build_vsu(build_dir: Path, mutate: bool = False) -> tuple[bytes, list[dict], bytes | None, str]:
    work = build_dir / "vsu"
    shutil.copytree(PACKET / "vsu", work)
    if mutate:
        vsu_rs = work / "vsu.rs"
        vsu_rs.write_text(vsu_rs.read_text(encoding="utf-8").replace(".iter().rev()", ".iter()"), encoding="utf-8")
    dep_rlib = work / "libdep.rlib"
    vsu_obj = work / "vsu.o"
    subprocess.run(
        [
            "rustc", "+1.95.0", "--edition=2024", "--crate-type=rlib", "--crate-name=dep",
            "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "relocation-model=pic",
            str(work / "dep.rs"), "-o", str(dep_rlib),
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            "rustc", "+1.95.0", "--edition=2024", "--crate-type=rlib", "--crate-name=vsu",
            "--cfg", "jemalloc_shim",
            "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "relocation-model=pic",
            "--extern", f"dep={dep_rlib}",
            "--emit=obj",
            str(work / "vsu.rs"), "-o", str(vsu_obj),
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return extract_obj_symbol(vsu_obj, "validator_set_to_update")


def run_rust_unit_tests(tmp_dir: Path) -> None:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(tmp_dir / "unit_cache_target")
    subprocess.run(
        [
            "cargo", "+1.95.0", "test", "--offline", "--locked",
            "--manifest-path", str(PACKET / "cache_lookup" / "Cargo.toml"),
        ],
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    vsu_dir = tmp_dir / "unit_vsu"
    vsu_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "rustc", "+1.95.0", "--edition=2024", "--crate-type=rlib", "--crate-name=dep",
            str(PACKET / "vsu" / "dep.rs"), "-o", str(vsu_dir / "libdep.rlib"),
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    test_bin = vsu_dir / "vsu_test"
    subprocess.run(
        [
            "rustc", "+1.95.0", "--edition=2024", "--test",
            "--extern", f"dep={vsu_dir}/libdep.rlib",
            str(PACKET / "vsu" / "vsu.rs"), "-o", str(test_bin),
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    subprocess.run([str(test_bin)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def read_target_info(hl: bytes) -> tuple[dict[str, dict[str, int]], dict[int, dict]]:
    secs = parse_elf64_sections(hl)
    _cie, fdes, _gaps = fde_extents.fde_extents(hl)
    fde_map = {r["start"]: r for r in fdes}
    return secs, fde_map


def read_va(hl: bytes, secs: dict[str, dict[str, int]], va: int, size: int) -> bytes:
    for s in secs.values():
        if s["addr"] <= va < s["addr"] + s["size"]:
            off = s["offset"] + (va - s["addr"])
            return hl[off : off + size]
    return b""


def verify_against_node(
    hl: bytes,
    secs: dict[str, dict[str, int]],
    fde_map: dict[int, dict],
    bodies_map: dict[str, tuple[bytes, list[dict], bytes | None, str]],
) -> tuple[bytes, dict]:
    text = secs[".text"]
    blob = bytearray()
    functions: dict[str, dict] = {}
    total_flips = 0

    for t in TARGETS:
        key = t["key"]
        body, relocs, lsda, sym_name = bodies_map[key]
        fde = fde_map.get(t["start"])
        if not fde or fde["end"] != t["end"]:
            raise RuntimeError(f"FDE mismatch for {key}: {fde}")
        if len(body) != t["size"]:
            raise RuntimeError(f"Size mismatch for {key}: got {len(body)}, expected {t["size"]}")

        t_off = text["offset"] + (t["start"] - text["addr"])
        target_bytes = hl[t_off : t_off + t["size"]]
        cmp_res = byte_progress.compare(body, target_bytes, relocs)
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Non-relocation mismatch for {key}: {cmp_res}")

        # Negative control 1: flip every fixed byte (100% rejection)
        reloc_mask = set()
        for r in relocs:
            reloc_mask.update(range(r["offset"], r["offset"] + r["width"]))
        for idx in range(len(body)):
            if idx in reloc_mask:
                continue
            mut = bytearray(body)
            mut[idx] ^= 1
            if byte_progress.compare(bytes(mut), target_bytes, relocs)["relocation_qualified"]:
                raise RuntimeError(f"Fixed-byte flip at {key}+{idx} was NOT rejected")
            total_flips += 1

        # Negative control 2: drop any relocation
        if relocs:
            if byte_progress.compare(body, target_bytes, relocs[:-1])["relocation_qualified"]:
                raise RuntimeError(f"Relocation drop for {key} was NOT rejected")

        # Negative control 3: shift target window by +1 byte
        shifted = hl[t_off + 1 : t_off + 1 + t["size"]]
        if byte_progress.compare(body, shifted, relocs)["relocation_qualified"]:
            raise RuntimeError(f"Shifted window for {key} was NOT rejected")

        # Bind relocation targets in hl-node
        bound_relocs = []
        for r in relocs:
            (disp,) = struct.unpack_from("<i", target_bytes, r["offset"])
            tgt_va = t["start"] + r["offset"] + 4 + disp
            entry = {
                "offset": r["offset"],
                "width": r["width"],
                "type": r["type"],
                "type_name": r["type_name"],
                "addend": r["addend"],
                "symbol": r["symbol"],
                "target_va": hex(tgt_va),
            }
            bound_relocs.append(entry)

        # Check LSDA equality if present
        lsda_status = "none"
        if fde.get("lsda") is not None and lsda is not None:
            hl_lsda = read_va(hl, secs, fde["lsda"], len(lsda))
            if hl_lsda != lsda:
                raise RuntimeError(f"LSDA mismatch for {key}: target={hl_lsda.hex()} vs built={lsda.hex()}")
            lsda_status = f"equal ({len(lsda)} B at {hex(fde["lsda"])})"

        offset = len(blob)
        blob.extend(body)
        functions[key] = {
            "id": t["id"],
            "label": t["label"],
            "start": t["start"],
            "end": t["end"],
            "size": t["size"],
            "offset": offset,
            "body_sha256": sha256_bytes(body),
            "target_body_sha256": sha256_bytes(target_bytes),
            "symbol": sym_name,
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "non_relocation_bytes": cmp_res["non_relocation_bytes"],
            "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
            "relocation_count": len(bound_relocs),
            "relocation_qualified": True,
            "fde": {"start": fde["start"], "end": fde["end"], "lsda": fde.get("lsda")},
            "lsda_check": lsda_status,
            "relocations": bound_relocs,
        }

    records = {
        "schema_version": 1,
        "target_artifact": "artifacts/node/115/hl-node",
        "target_sha256": NODE_SHA256,
        "bodies_sha256": sha256_bytes(bytes(blob)),
        "bodies_size": len(blob),
        "total_fixed_byte_flip_controls": total_flips,
        "functions": functions,
    }
    return bytes(blob), records


def write_manifest() -> None:
    files = sorted(
        p.relative_to(PACKET).as_posix()
        for p in PACKET.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    )
    lines = [f"{sha256_bytes((PACKET / f).read_bytes())}  {f}" for f in files]
    (PACKET / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def check_committed() -> None:
    hl = NODE_PATH.read_bytes()
    if sha256_bytes(hl) != NODE_SHA256:
        raise RuntimeError("Target hl-node SHA-256 mismatch")
    secs, fde_map = read_target_info(hl)
    blob = (PACKET / "bodies.bin").read_bytes()
    records = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    if records["bodies_sha256"] != sha256_bytes(blob):
        raise RuntimeError("bodies.bin SHA-256 mismatch vs records.json")

    bodies_map = {}
    for t in TARGETS:
        rec = records["functions"][t["key"]]
        body = blob[rec["offset"] : rec["offset"] + rec["size"]]
        if sha256_bytes(body) != rec["body_sha256"]:
            raise RuntimeError(f"Body SHA-256 mismatch for {t["key"]}")
        bodies_map[t["key"]] = (body, rec["relocations"], None, rec["symbol"])

    _b, checked = verify_against_node(hl, secs, fde_map, bodies_map)
    print(
        f"CHECK PASS: {len(TARGETS)} FDEs, {len(blob)} B, "
        f"{checked["total_fixed_byte_flip_controls"]} fixed-byte flips rejected, "
        f"{len(TARGETS)} reloc-drop & {len(TARGETS)} shift-window controls rejected."
    )


def do_rebuild(write_out: bool) -> None:
    hl = NODE_PATH.read_bytes()
    if sha256_bytes(hl) != NODE_SHA256:
        raise RuntimeError("Target hl-node SHA-256 mismatch")
    secs, fde_map = read_target_info(hl)

    with tempfile.TemporaryDirectory(prefix="agy_bridge_b1_") as td:
        tmp = Path(td)
        # Deterministic double-build
        runs = []
        for idx in (1, 2):
            bdir = tmp / f"run{idx}"
            bdir.mkdir()
            c_res = build_cache_lookup(bdir, mutate=False)
            v_res = build_vsu(bdir, mutate=False)
            runs.append({"0x154ad50": c_res, "0x3675e90": v_res})

        for key in ("0x154ad50", "0x3675e90"):
            if runs[0][key][0] != runs[1][key][0]:
                raise RuntimeError(f"Non-deterministic build for {key}")

        # Source-mutation negative controls
        mut_dir = tmp / "mut"
        mut_dir.mkdir()
        mut_c = build_cache_lookup(mut_dir, mutate=True)
        mut_v = build_vsu(mut_dir, mutate=True)
        if mut_c[0] == runs[0]["0x154ad50"][0]:
            raise RuntimeError("Source mutation negative control for 0x154ad50 did not change bytes")
        if mut_v[0] == runs[0]["0x3675e90"][0]:
            raise RuntimeError("Source mutation negative control for 0x3675e90 did not change bytes")

        # Run Rust unit tests
        run_rust_unit_tests(tmp)

        blob, records = verify_against_node(hl, secs, fde_map, runs[0])
        if write_out:
            (PACKET / "bodies.bin").write_bytes(blob)
            (PACKET / "records.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
            write_manifest()
            print(
                f"WRITE PASS: 2 deterministic builds, 2 source-mutation controls, 3/3 Rust unit tests, "
                f"{len(TARGETS)} FDEs, {len(blob)} B, bodies.bin={records["bodies_sha256"]}"
            )
        else:
            committed_blob = (PACKET / "bodies.bin").read_bytes()
            if committed_blob != blob:
                raise RuntimeError("Rebuilt bodies.bin differs from committed bodies.bin")
            print(
                f"REBUILD PASS: 2 deterministic builds matched committed bodies.bin "
                f"({records["bodies_sha256"]}), 2 source-mutation controls, 3/3 Rust unit tests, "
                f"{records["total_fixed_byte_flip_controls"]} fixed-byte flip controls rejected."
            )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    if args.write:
        do_rebuild(write_out=True)
    elif args.rebuild:
        do_rebuild(write_out=False)
    else:
        check_committed()


if __name__ == "__main__":
    main()
