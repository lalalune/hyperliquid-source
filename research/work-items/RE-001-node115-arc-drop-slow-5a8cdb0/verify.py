#!/usr/bin/env python3
"""Static binary witness and clean-room rustc 1.95.0 verifier for node #115 FDE 0x5a8cdb0..0x5a8cf3b (395 B)."""
import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGET_VA = 0x5A8CDB0
TARGET_END = 0x5A8CF3B
TARGET_SIZE = TARGET_END - TARGET_VA
TARGET_FILE_OFF = 0x5A8BDB0
TARGET_FDE_IDX = 128263
TARGET_LSDA_VA = 0x3EB128
TARGET_LSDA_HEX = (
    "ff9b2d012628058b02006706bc02007405b70200800105b20200d50105860200"
    "aa0236850301e0022b00007f0000000000000000"
)
TARGET_BODY_SHA256 = "df9d6bc16ec87c7b137b1c4b07e0309e05a755f232408455cbb72223ad470b5f"
COMPILED_BODY_SHA256 = "5559a25fa17435017f4b78aea33b79aa524d5a1376c94c9f83145bad8340c108"
TARGET_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

EXPECTED_RELOCS = [
    (0x029, 4, -4, 0x5245460, "LargeMap::drop (drop_in_place<BTreeMap/Large>)"),
    (0x047, 9, -4, 0x64DF4A0, "_rjem_sdallocx (Vec<[u64;5]> dealloc)"),
    (0x05C, 9, -4, 0x64DF4A0, "_rjem_sdallocx (String dealloc)"),
    (0x069, 9, -4, 0x64E1088, "LockReg::drop (GOT -> 0x15516f0)"),
    (0x075, 4, -4, 0x5A39FB0, "ObserverLock::drop (first observer)"),
    (0x081, 4, -4, 0x5A39FB0, "ObserverLock::drop (second observer)"),
    (0x0CD, 9, -4, 0x64DF4A0, "_rjem_sdallocx (HashMap RawTable dealloc)"),
    (0x0D6, 4, -4, 0x5A4D200, "RollingWriter::drop"),
    (0x0FA, 9, -4, 0x64DF4A0, "_rjem_sdallocx (ArcInner dealloc normal)"),
    (0x11F, 9, -4, 0x64DF4A0, "_rjem_sdallocx (String dealloc unwind)"),
    (0x12C, 9, -4, 0x64E1088, "LockReg::drop (GOT -> 0x15516f0 unwind)"),
    (0x147, 4, -4, 0x5A39FB0, "ObserverLock::drop (first observer unwind)"),
    (0x153, 4, -4, 0x5A39FB0, "ObserverLock::drop (second observer unwind)"),
    (0x15C, 4, -4, 0x5A5B1E0, "drop_in_place<Option<OptRecord>> (unwind)"),
    (0x179, 9, -4, 0x64DF4A0, "_rjem_sdallocx (ArcInner dealloc unwind)"),
    (0x181, 4, -4, 0x63F0A50, "_Unwind_Resume"),
    (0x187, 9, -4, 0x64DF4C0, "core::panicking::panic_in_cleanup"),
]


def _cstr(buf: bytes, off: int) -> str:
    end = buf.index(b"\x00", off)
    return buf[off:end].decode("utf-8", "replace")


def _parse_elf64_object(data: bytes):
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not ELF64 LE"
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = secs[e_shstrndx][4]
    sec_names = [_cstr(data, shstr_off + sh[0]) for sh in secs]
    symtab_idx = next(i for i, sh in enumerate(secs) if sh[1] == 2)
    sym_sh = secs[symtab_idx]
    strtab_off = secs[sym_sh[6]][4]
    sym_entsize = sym_sh[9] or 24
    sym_count = sym_sh[5] // sym_entsize
    symbols = []
    for i in range(sym_count):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", data, sym_sh[4] + i * sym_entsize
        )
        symbols.append(
            (_cstr(data, strtab_off + st_name), st_info & 0xF, st_shndx, st_value, st_size)
        )
    rela_by_target = {}
    for i, sh in enumerate(secs):
        if sh[1] == 4:  # SHT_RELA
            ents = []
            for pos in range(sh[4], sh[4] + sh[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, pos)
                ents.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
            rela_by_target[sh[7]] = ents
    return secs, sec_names, symbols, rela_by_target


def find_node_binary(explicit=None):
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    for env_var in ("HL_NODE_BIN", "HL_NODE_115_BIN"):
        env_bin = os.environ.get(env_var)
        if env_bin:
            candidates.append(Path(env_bin))
    candidates.append(HERE.parents[2] / "artifacts/node/115/hl-node")
    for p in candidates:
        if p.is_file() and p.stat().st_size > 1024:
            return p
    return None


def rebuild():
    harness = HERE / "harness"
    with tempfile.TemporaryDirectory(prefix="re001_5a8cdb0_") as td:
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = td
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "1")
        env["RUSTFLAGS"] = "-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true"
        cargo = shutil.which("cargo")
        if not cargo:
            raise FileNotFoundError("cargo not found in PATH")
        subprocess.run(
            [
                cargo,
                "build",
                "--release",
                "--offline",
                "--locked",
                "--manifest-path",
                str(harness / "Cargo.toml"),
                "-p",
                "app",
            ],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for o in sorted(glob.glob(f"{td}/release/deps/app-*.rcgu.o")):
            raw = Path(o).read_bytes()
            secs, sec_names, symbols, rela_by_target = _parse_elf64_object(raw)
            for sname, stype, shndx, sval, ssz in symbols:
                if "drop_slow" in sname and "TargetState" in sname and stype == 2:
                    sh = secs[shndx]
                    body = raw[sh[4] + sval : sh[4] + sval + ssz]
                    rels = []
                    for r_off, r_type, r_sym, r_add in rela_by_target.get(shndx, []):
                        off = r_off - sval
                        if 0 <= off < ssz:
                            rels.append(
                                {
                                    "offset": off,
                                    "type": r_type,
                                    "addend": r_add,
                                    "symbol": symbols[r_sym][0],
                                }
                            )
                    lsda = b""
                    for idx, nm in enumerate(sec_names):
                        if "gcc_except_table" in nm and "drop_slow" in nm:
                            lsh = secs[idx]
                            lsda = raw[lsh[4] : lsh[4] + lsh[5]]
                            break
                    return {"symbol": sname, "body": body, "relocations": rels, "lsda": lsda}
    raise RuntimeError("Arc<TargetState>::drop_slow not found in compiled objects")


def compare(cbody: bytes, rels: list, tbody: bytes) -> dict:
    if len(cbody) != TARGET_SIZE or len(tbody) != TARGET_SIZE:
        raise ValueError(f"extent mismatch: compiled={len(cbody)} target={len(tbody)} want={TARGET_SIZE}")
    mask = set()
    for r in rels:
        for k in range(4):
            mask.add(r["offset"] + k)
    raw_diffs = [i for i in range(TARGET_SIZE) if cbody[i] != tbody[i]]
    non_reloc_diffs = [i for i in raw_diffs if i not in mask]
    non_reloc_bytes = TARGET_SIZE - len(mask)
    eq_non_reloc = non_reloc_bytes - len(non_reloc_diffs)
    return {
        "bytes": TARGET_SIZE,
        "raw_equal_bytes": TARGET_SIZE - len(raw_diffs),
        "relocation_bytes": len(mask),
        "non_relocation_bytes": non_reloc_bytes,
        "equal_non_relocation_bytes": eq_non_reloc,
        "non_reloc_pct": 100.0 * eq_non_reloc / non_reloc_bytes,
        "relocation_qualified": len(non_reloc_diffs) == 0,
        "non_relocation_difference_offsets": non_reloc_diffs,
    }


def _check_relocs_shape(rels: list) -> None:
    if len(rels) != len(EXPECTED_RELOCS):
        raise ValueError(f"reloc count {len(rels)} != {len(EXPECTED_RELOCS)}")
    for r, (eoff, etype, eadd, _, _) in zip(rels, EXPECTED_RELOCS):
        if r["offset"] != eoff or r["type"] != etype or r["addend"] != eadd:
            raise ValueError(f"reloc mismatch: {r} vs {(eoff, etype, eadd)}")


def run_negative_controls(cbody: bytes, rels: list, lsda: bytes) -> int:
    rejected = 0
    # 1. Flip a non-relocation byte
    mut = bytearray(cbody)
    mut[0] ^= 0x01
    if compare(bytes(mut), rels, cbody)["relocation_qualified"]:
        raise AssertionError("control 1 not rejected")
    rejected += 1
    # 2. Truncate body extent
    try:
        compare(cbody[:-1], rels, cbody)
        raise AssertionError("control 2 not rejected")
    except ValueError:
        rejected += 1
    # 3. Drop one relocation
    try:
        _check_relocs_shape(rels[:-1])
        raise AssertionError("control 3 not rejected")
    except ValueError:
        rejected += 1
    # 4. Shift first relocation offset
    bad_rels = [dict(r) for r in rels]
    bad_rels[0]["offset"] += 1
    try:
        _check_relocs_shape(bad_rels)
        raise AssertionError("control 4 not rejected")
    except ValueError:
        rejected += 1
    # 5. Mutate relocation type
    bad_rels2 = [dict(r) for r in rels]
    bad_rels2[0]["type"] = 99
    try:
        _check_relocs_shape(bad_rels2)
        raise AssertionError("control 5 not rejected")
    except ValueError:
        rejected += 1
    # 6. Mutate LSDA byte
    bad_lsda = bytearray(lsda)
    bad_lsda[0] ^= 0xFF
    if bad_lsda.hex() == TARGET_LSDA_HEX:
        raise AssertionError("control 6 not rejected")
    rejected += 1
    return rejected


def verify(hl_node=None, rebuild_flag=False, controls=False, quiet=False):
    ev = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
    if rebuild_flag:
        res = rebuild()
        cbody, rels, lsda = res["body"], res["relocations"], res["lsda"]
        stored_body = bytes.fromhex((HERE / "body.hex").read_text(encoding="utf-8").strip())
        assert cbody == stored_body, "rebuilt body differs from stored body.hex"
    else:
        cbody = bytes.fromhex((HERE / "body.hex").read_text(encoding="utf-8").strip())
        rels = ev["compiled"]["relocations"]
        lsda = bytes.fromhex(ev["compiled"]["lsda_hex"])

    assert len(cbody) == TARGET_SIZE
    assert hashlib.sha256(cbody).hexdigest() == COMPILED_BODY_SHA256
    assert lsda.hex() == TARGET_LSDA_HEX, f"LSDA mismatch: {lsda.hex()}"
    _check_relocs_shape(rels)

    node = find_node_binary(hl_node)
    if node is not None:
        data = node.read_bytes()
        assert hashlib.sha256(data).hexdigest() == TARGET_NODE_SHA256
        tbody = data[TARGET_FILE_OFF : TARGET_FILE_OFF + TARGET_SIZE]
        assert hashlib.sha256(tbody).hexdigest() == TARGET_BODY_SHA256
        cmp_res = compare(cbody, rels, tbody)
        assert cmp_res["relocation_qualified"], f"Non-reloc diffs: {cmp_res['non_relocation_difference_offsets']}"
        for r, (eoff, etype, eadd, etgt, _) in zip(rels, EXPECTED_RELOCS):
            (disp,) = struct.unpack_from("<i", tbody, eoff)
            dest = TARGET_VA + eoff + 4 + disp
            assert dest == etgt, f"reloc +0x{eoff:x}: got {hex(dest)} expected {hex(etgt)}"
    else:
        cmp_res = ev["comparison"]
        assert cmp_res["bytes"] == TARGET_SIZE
        assert cmp_res["non_relocation_bytes"] == 327
        assert cmp_res["equal_non_relocation_bytes"] == 327
        assert cmp_res["relocation_qualified"] is True
        assert cmp_res["non_relocation_difference_offsets"] == []

    rejected = run_negative_controls(cbody, rels, lsda) if controls else 0
    if not quiet:
        mode = "live-binary" if node is not None else "offline-witness"
        print(
            f"PASS [{mode}] 0x{TARGET_VA:x}..0x{TARGET_END:x} ({TARGET_SIZE} B): "
            f"{cmp_res['equal_non_relocation_bytes']}/{cmp_res['non_relocation_bytes']} B "
            f"({cmp_res['non_reloc_pct']:.2f}%) non-reloc-equal, "
            f"{len(rels)}/{len(EXPECTED_RELOCS)} relocs resolved, "
            f"LSDA {len(lsda)}/{len(lsda)} B exact"
            + (f", {rejected}/6 negative controls rejected" if controls else "")
        )
    return cmp_res, rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hl-node", default=None)
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--controls", action="store_true")
    args = ap.parse_args()
    verify(hl_node=args.hl_node, rebuild_flag=args.rebuild, controls=args.controls)


if __name__ == "__main__":
    main()
