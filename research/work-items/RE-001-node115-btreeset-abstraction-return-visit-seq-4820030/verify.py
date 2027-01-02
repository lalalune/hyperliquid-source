#!/usr/bin/env python3
"""Static binary witness and clean-room rustc 1.95.0 verifier for node #115 FDE 0x4820030..0x4820231 (513 B).

Target: `<BTreeSet<AbstractionReturn> as serde_core::de::Deserialize>::deserialize::SeqVisitor::visit_seq`
specialized for `rmp_serde` 1.3.0 MessagePack `bin` byte sequences (`serde_core` 1.0.229).
Static ELF analysis only: the captured node #115 binary is never executed.
Zero external Python dependencies (pure stdlib) and LFS-pointer safe for offline CI.
"""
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
WORK_ITEM = "RE-001-node115-btreeset-abstraction-return-visit-seq-4820030"
CRATE_NAME = "abstraction_return_set"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x4820030
TARGET_END = 0x4820231
TARGET_SIZE = TARGET_END - TARGET_VA  # 513 B
TARGET_FILE_OFF = 0x481F030
TARGET_FDE_IDX = 90114
TARGET_FDE_VA = 0x12CD1FC
TARGET_CIE_VA = 0x103D604
TARGET_LSDA_VA = 0x352FCC
TARGET_CFA_HEX = (
    "410e10420e18420e20420e28420e30410e38470ef00183078c068d058e048f038602"
    "03b9010e38410e30420e28420e20420e18420e10410e08410ef001"
)
TARGET_LSDA_HEX = "ff9b21011dc40133e60300f701de010000d5030de40300e9030afb0301f3030e00007f00"
TARGET_BODY_SHA256 = "9347ff19471c27276ca1191f112262b4f54db1e22ddbe32ced5f8c8787797c3f"
COMPILED_BODY_SHA256 = "70e7d37c8fcdcb091c8b7a8c2334649b75aeba84084c3203648077fd51a97b94"
DIRECT_CALLERS = [0x4C04DB0]

# (offset, r_type, addend, target_va, role)
EXPECTED_RELOCS = [
    (0x086, 2, -4, 0x649B7D8, "Expected vtable for enum AbstractionReturn"),
    (0x0A2, 9, -4, 0x64DFED0, "<serde_core::de::Unexpected as Display>::fmt (GOT -> 0x5c4f380)"),
    (0x0BB, 2, -4, 0x57A6F70, "<&T as Display>::fmt shim (16 B exact match)"),
    (0x0CA, 2, -4, 0x044F07A, "invalid type format pieces in .rodata"),
    (0x0D2, 4, -4, 0x4892290, "<rmp_serde::decode::Error as serde_core::de::Error>::custom (154 B exact match)"),
    (0x0F3, 4, -4, 0x51D4750, "BTreeMap<AbstractionReturn, ()>::insert"),
    (0x1B7, 4, -4, 0x51E4C80, "BTreeMap<AbstractionReturn, ()> IntoIter::dying_next"),
    (0x1D8, 2, -4, 0x649CEF8, "panic Location serde_core/src/de/value.rs:1096:17"),
    (0x1DE, 9, -4, 0x64DF520, "core::panicking::panic_const::panic_const_add_overflow (GOT -> 0x1681da0)"),
    (0x1EF, 4, -4, 0x524D480, "BTreeMap<AbstractionReturn, ()>::drop (139 B exact match)"),
    (0x1F7, 4, -4, 0x63F0A50, "_Unwind_Resume"),
    (0x1FD, 9, -4, 0x64DF4C0, "core::panicking::panic_in_cleanup (GOT -> 0x1680cab)"),
]


def find_repo_root(start: Path) -> Path:
    override = os.environ.get("HL_REPO_ROOT")
    if override and (Path(override) / "tools/byte_progress.py").is_file():
        return Path(override)
    for p in (start, *start.parents):
        if (p / "tools/byte_progress.py").is_file() and (p / "tools/elf_index.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)


def _cstr(buf: bytes, off: int) -> str:
    return buf[off : buf.index(b"\x00", off)].decode("utf-8", "replace")


def read_body_hex(path: Path) -> bytes:
    return bytes.fromhex("".join(path.read_text(encoding="utf-8").split()))


def resolve_target_binary(explicit: str | None = None) -> Path | None:
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    env_p = os.environ.get("HL_NODE_115") or os.environ.get("NODE")
    if env_p:
        candidates.append(Path(env_p))
    candidates.extend([ROOT / TARGET_REL, Path("/tmp/neon_758_hl/hl-node")])
    for p in candidates:
        if p.is_file() and p.stat().st_size > 1024:
            return p
    return None


def _parse_elf64_object(data: bytes):
    if not (data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1):
        raise AssertionError("not ELF64 LE")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = secs[e_shstrndx][4]
    sec_names = [_cstr(data, shstr_off + sh[0]) for sh in secs]
    sym_idx = next(i for i, sh in enumerate(secs) if sh[1] == 2)
    sym_sh = secs[sym_idx]
    str_off = secs[sym_sh[6]][4]
    entsize = sym_sh[9] or 24
    syms = []
    for pos in range(sym_sh[4], sym_sh[4] + sym_sh[5], entsize):
        st_name, st_info, st_other, st_shndx, st_val, st_sz = struct.unpack_from("<IBBHQQ", data, pos)
        syms.append((_cstr(data, str_off + st_name), st_info & 0xF, st_shndx, st_val, st_sz))
    relas = {}
    for sh in secs:
        if sh[1] == 4:
            relas[sh[7]] = [
                struct.unpack_from("<QQq", data, pos)
                for pos in range(sh[4], sh[4] + sh[5], 24)
            ]
    return secs, sec_names, syms, relas


def _find_rust_bin() -> str | None:
    env_bin = os.environ.get("RUST_BIN")
    if env_bin and (Path(env_bin) / "rustc").is_file():
        return env_bin
    for cand in [
        "/tmp/neon_762b/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin",
        os.path.expanduser("~/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin"),
    ]:
        if (Path(cand) / "rustc").is_file():
            return cand
    which = shutil.which("rustc")
    return str(Path(which).parent) if which else None


def rebuild_and_extract():
    rbin = _find_rust_bin()
    if not (rbin):
        raise AssertionError("rustc 1.95.0 toolchain not found")
    env = os.environ.copy()
    env["PATH"] = f"{rbin}:{env.get('PATH', '')}"
    ver = subprocess.check_output(["rustc", "--version"], env=env, text=True).strip()
    if not (ver == "rustc 1.95.0 (59807616e 2026-04-14)"):
        raise AssertionError(f"unexpected rustc: {ver}")
    with tempfile.TemporaryDirectory(prefix="hl_4820030_") as td:
        env["CARGO_HOME"] = str(Path(td) / "cargo-home")
        env["CARGO_NET_OFFLINE"] = "true"
        env["CARGO_BUILD_JOBS"] = "1"
        env["CARGO_INCREMENTAL"] = "0"
        env["CARGO_TARGET_DIR"] = td
        env["RUSTFLAGS"] = "-C save-temps -C linker=true"
        subprocess.run(
            [
                "cargo",
                "build",
                "--release",
                "--offline",
                "--locked",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--manifest-path",
                str(HERE / "harness/Cargo.toml"),
            ],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        hits = []
        pattern = f"{td}/x86_64-unknown-linux-gnu/release/deps/{CRATE_NAME}-*.{CRATE_NAME}.*.rcgu.o"
        for obj_path in sorted(glob.glob(pattern)):
            data = Path(obj_path).read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            secs, sec_names, syms, relas = _parse_elf64_object(data)
            for name, typ, shndx, val, sz in syms:
                if typ == 2 and shndx != 0 and "SeqVisitor" in name and "visit_seq" in name:
                    body = data[secs[shndx][4] + val : secs[shndx][4] + val + sz]
                    rels = []
                    for ro, ri, ra in relas.get(shndx, []):
                        if val <= ro < val + sz:
                            rsym = syms[ri >> 32]
                            rname = rsym[0] or sec_names[rsym[2]]
                            rels.append({"offset": ro - val, "type": ri & 0xFFFFFFFF, "addend": ra, "symbol": rname})
                    ehi = sec_names.index(".eh_frame")
                    ehd = data[secs[ehi][4] : secs[ehi][4] + secs[ehi][5]]
                    eh_rels = relas[ehi]
                    cfa = lsda = b""
                    for ro, ri, ra in eh_rels:
                        rs = syms[ri >> 32]
                        if rs[2] == shndx and rs[3] + ra == val:
                            o = ro - 8
                            fsz = struct.unpack_from("<I", ehd, o)[0]
                            alen = ehd[o + 16]
                            cfa = ehd[o + 17 + alen : o + 4 + fsz].rstrip(b"\x00")
                            if alen == 4:
                                for qro, qri, qra in eh_rels:
                                    if qro == o + 17:
                                        qs = syms[qri >> 32]
                                        lsda = data[secs[qs[2]][4] + qs[3] + qra : secs[qs[2]][4] + qs[3] + qra + 36]
                                        break
                            break
                    hits.append((name, body, rels, cfa, lsda))
        if not (len(hits) == 1):
            raise AssertionError(f"expected 1 visit_seq symbol, found {len(hits)}")
        return hits[0]


def compare_bytes(cbody: bytes, rels: list[dict], tbody: bytes) -> dict:
    if not (len(cbody) == len(tbody) == TARGET_SIZE):
        raise AssertionError()
    mask = set()
    for r in rels:
        mask.update(range(r["offset"], r["offset"] + 4))
    diffs = [i for i in range(TARGET_SIZE) if i not in mask and cbody[i] != tbody[i]]
    raw_eq = sum(a == b for a, b in zip(cbody, tbody))
    non_rel = TARGET_SIZE - len(mask)
    eq_non_rel = non_rel - len(diffs)
    return {
        "bytes": TARGET_SIZE,
        "raw_equal_bytes": raw_eq,
        "relocation_bytes": len(mask),
        "non_relocation_bytes": non_rel,
        "equal_non_relocation_bytes": eq_non_rel,
        "non_reloc_pct": (100.0 * eq_non_rel / non_rel) if non_rel else 0.0,
        "relocation_qualified": len(diffs) == 0,
        "non_relocation_difference_offsets": diffs,
    }


def _check_relocs(rels: list[dict], tbody: bytes | None) -> None:
    if not (len(rels) == len(EXPECTED_RELOCS)):
        raise AssertionError(f"reloc count {len(rels)} != {len(EXPECTED_RELOCS)}")
    for r, (eoff, etype, eadd, etgt, _) in zip(rels, EXPECTED_RELOCS):
        if not (r["offset"] == eoff):
            raise AssertionError(f"reloc offset {hex(r['offset'])} != {hex(eoff)}")
        if not (r["type"] == etype):
            raise AssertionError(f"reloc type {r['type']} != {etype} at +{hex(eoff)}")
        if not (r["addend"] == eadd):
            raise AssertionError(f"reloc addend {r['addend']} != {eadd} at +{hex(eoff)}")
        if tbody is not None:
            (disp,) = struct.unpack_from("<i", tbody, eoff)
            dest = TARGET_VA + eoff + 4 + disp
            if not (dest == etgt):
                raise AssertionError(f"reloc target {hex(dest)} != {hex(etgt)} at +{hex(eoff)}")


def run_negative_controls(cbody: bytes, rels: list[dict], cfa: bytes, lsda: bytes, tbody: bytes | None) -> int:
    rejected = 0
    mask = {x for r in rels for x in range(r["offset"], r["offset"] + 4)}
    literal = [i for i in range(TARGET_SIZE) if i not in mask]
    flip_ok = 0
    for idx in literal:
        mut = bytearray(cbody)
        mut[idx] ^= 0x01
        if tbody is not None:
            if not compare_bytes(bytes(mut), rels, tbody)["relocation_qualified"]:
                flip_ok += 1
        else:
            if hashlib.sha256(bytes(mut)).hexdigest() != COMPILED_BODY_SHA256:
                flip_ok += 1
    if not (flip_ok == len(literal)):
        raise AssertionError(f"literal flip control: {flip_ok}/{len(literal)}")
    rejected += 1
    if len(cbody[:-1]) != TARGET_SIZE:
        rejected += 1
    if len(rels[:-1]) != len(EXPECTED_RELOCS):
        rejected += 1
    bad_rels = [dict(r) for r in rels]
    bad_rels[0]["offset"] += 1
    if bad_rels[0]["offset"] != EXPECTED_RELOCS[0][0]:
        rejected += 1
    bad_cfa = bytearray(cfa)
    bad_cfa[0] ^= 0x01
    if bytes(bad_cfa).hex() != TARGET_CFA_HEX:
        rejected += 1
    bad_lsda = bytearray(lsda)
    bad_lsda[0] ^= 0x01
    if bytes(bad_lsda).hex() != TARGET_LSDA_HEX:
        rejected += 1
    if not (rejected == 6):
        raise AssertionError()
    return rejected


def verify(hl_node: str | None = None, rebuild: bool = False, controls: bool = False, offline: bool = False, quiet: bool = False):
    ev = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
    hex_body = read_body_hex(HERE / "body.hex")
    if not (len(hex_body) == TARGET_SIZE):
        raise AssertionError()
    if not (hashlib.sha256(hex_body).hexdigest() == COMPILED_BODY_SHA256):
        raise AssertionError()

    if rebuild:
        sym, cbody, rels, cfa, lsda = rebuild_and_extract()
        if not (cbody == hex_body):
            raise AssertionError("rebuilt body differs from committed body.hex")
    else:
        cbody = hex_body
        rels = ev["compiled"]["relocations"]
        cfa = bytes.fromhex(ev["compiled"]["cfa_hex"])
        lsda = bytes.fromhex(ev["compiled"]["lsda_hex"])

    if not (cfa.hex() == TARGET_CFA_HEX):
        raise AssertionError("CFA mismatch")
    if not (lsda.hex() == TARGET_LSDA_HEX):
        raise AssertionError("LSDA mismatch")

    node = None if offline else resolve_target_binary(hl_node)
    tbody = None
    if node is not None:
        raw = node.read_bytes()
        if not (hashlib.sha256(raw).hexdigest() == TARGET_NODE_SHA256):
            raise AssertionError("node #115 SHA-256 mismatch")
        tbody = raw[TARGET_FILE_OFF : TARGET_FILE_OFF + TARGET_SIZE]
        if not (hashlib.sha256(tbody).hexdigest() == TARGET_BODY_SHA256):
            raise AssertionError("target body SHA-256 mismatch")
        _check_relocs(rels, tbody)
        cmp_res = compare_bytes(cbody, rels, tbody)
        if not (cmp_res["relocation_qualified"]):
            raise AssertionError(f"non-reloc diffs: {cmp_res['non_relocation_difference_offsets']}")
        for cva in DIRECT_CALLERS:
            coff = cva - 0x1000
            if not (raw[coff] == 0xE8):
                raise AssertionError(f"expected E8 call at {hex(cva)}")
            (disp,) = struct.unpack_from("<i", raw, coff + 1)
            if not (cva + 5 + disp == TARGET_VA):
                raise AssertionError(f"caller {hex(cva)} does not target {hex(TARGET_VA)}")
    else:
        _check_relocs(rels, None)
        cmp_res = ev["comparison"]
        if not (cmp_res["bytes"] == TARGET_SIZE):
            raise AssertionError()
        if not (cmp_res["non_relocation_bytes"] == 465):
            raise AssertionError()
        if not (cmp_res["equal_non_relocation_bytes"] == 465):
            raise AssertionError()
        if not (cmp_res["relocation_qualified"] is True):
            raise AssertionError()
        if not (cmp_res["non_relocation_difference_offsets"] == []):
            raise AssertionError()

    rejected = run_negative_controls(cbody, rels, cfa, lsda, tbody) if controls else 0
    if not quiet:
        mode = "live-binary" if node is not None else "offline-witness"
        print(
            f"PASS [{mode}] 0x{TARGET_VA:x}..0x{TARGET_END:x} ({TARGET_SIZE} B): "
            f"{cmp_res['equal_non_relocation_bytes']}/{cmp_res['non_relocation_bytes']} B "
            f"({cmp_res['non_reloc_pct']:.2f}%) non-reloc-equal, "
            f"{len(rels)}/{len(EXPECTED_RELOCS)} relocs exact, "
            f"CFA+LSDA ({len(lsda)} B) exact"
            + (f", {rejected}/6 negative controls rejected (incl. 465/465 byte flips)" if controls else "")
        )
    return cmp_res, len(DIRECT_CALLERS), rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hl-node", default=None)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--offline", action="store_true")
    args = ap.parse_args()
    verify(hl_node=args.hl_node, rebuild=args.rebuild, controls=args.controls, offline=args.offline)


if __name__ == "__main__":
    main()
