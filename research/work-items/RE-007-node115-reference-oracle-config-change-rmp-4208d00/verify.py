#!/usr/bin/env python3
"""RE-007 #3916: static witness and clean-room rustc 1.95.0 verifier for node #115
ReferenceOracleConfigChange::serialize MessagePack writer FDE 0x4208d00..0x4209201 (1,281 B, component risk)."""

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
ROOT = HERE.parents[2]
HARNESS = HERE / "harness"

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA_START = 0x4208D00
VA_END = 0x4209201
SIZE = VA_END - VA_START  # 1281
FDE_INDEX = 44003
FDE_VA = 0xE894EC
FDE_LEN = 0x4C  # 4-byte length field (0x48) + 0x48 bytes payload
CIE_VA = 0xCA6ED8
DIRECT_CALLERS = [0x4136BC8]
EXPECTED_JUMPTABLE = [0xC1, 0x101, 0xCA, 0xD3]
TARGET_SYMBOL = (
    "<ref_oracle_probe::ReferenceOracleConfigChange as serde_core::ser::Serialize>"
    "::serialize::<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter>>"
)

# (offset, r_type, addend, kind, expected_source_substr_or_bytes, hl_dest_va)
SITES = [
    (69, 4, -4, "call", "rmp::encode::write_map_len::<&mut rmp_serde::encode::FallibleWriter>", 0x3D4F6D0),
    (121, 4, -4, "call", "rmp::encode::write_array_len::<&mut rmp_serde::encode::FallibleWriter>", 0x3D50270),
    (145, 2, -4, "str", b"m", 0x7C8A30),
    (158, 4, -4, "call", "rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>", 0x41C6110),
    (180, 2, -4, "jt", EXPECTED_JUMPTABLE, 0x7C75F8),
    (196, 2, -4, "str", b"e", 0x7C8770),
    (205, 2, -4, "str", b"d", 0x7C8771),
    (260, 2, -4, "str", b"a", 0x7C8433),
    (273, 4, -4, "call", "rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>", 0x41C6110),
    (293, 2, -4, "str", b"n", 0x7C89F4),
    (306, 4, -4, "call", "rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>", 0x41C6110),
    (333, 4, -4, "call", "rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>", 0x3D517E0),
    (455, 2, -4, "str", b"r", 0x7C8432),
    (468, 4, -4, "call", "rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>", 0x41C6110),
    (504, 4, -4, "call", "Serializer>::serialize_f64", 0x4199450),
    (616, 2, -4, "str", b"k", 0x7C8A31),
    (629, 4, -4, "call", "rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>", 0x41C6110),
    (654, 4, -4, "call", "Serializer>::serialize_some::<bool>", 0x4199C50),
    (688, 4, -4, "call", "SerializeStruct>::serialize_field::<core::option::Option<bool>>", 0x4308B40),
    (870, 4, -4, "call", "RawVecInner>::finish_grow", 0x43BD550),
    (936, 4, -4, "call", "do_reserve_and_handle", 0x43BD910),
    (993, 4, -4, "call", "RawVecInner>::finish_grow", 0x43BD550),
    (1067, 4, -4, "call", "RawVecInner>::finish_grow", 0x43BD550),
    (1197, 4, -4, "call", "do_reserve_and_handle", 0x43BD910),
    (1267, 4, -4, "call", "do_reserve_and_handle", 0x43BD910),
]


def check(cond, msg):
    if not cond:
        raise ValueError(msg)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def find_hl_node() -> Path | None:
    candidates = []
    if os.environ.get("HL_NODE_BIN"):
        candidates.append(Path(os.environ["HL_NODE_BIN"]))
    candidates.extend([
        ROOT / "artifacts/node/115/hl-node",
        Path("/tmp/neon_758_hl/hl-node"),
    ])
    for p in candidates:
        if p.is_file() and p.stat().st_size > 1_000_000:
            return p
    return None


def elf_sections(data: bytes):
    check(data[:4] == b"\x7fELF", "not an ELF file")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]
    secs = {}
    sec_list = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (
            sh_name, sh_type, sh_flags, sh_addr, sh_offset,
            sh_size, sh_link, sh_info, sh_addralign, sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", data, off)
        end = data.index(b"\x00", shstr_off + sh_name)
        name = data[shstr_off + sh_name : end].decode("ascii", errors="replace")
        rec = dict(
            idx=i, name=name, type=sh_type, flags=sh_flags, addr=sh_addr,
            offset=sh_offset, size=sh_size, link=sh_link, info=sh_info, entsize=sh_entsize,
        )
        secs[name] = rec
        sec_list.append(rec)
    return secs, sec_list


def elf_vaddr_to_offset(data: bytes, va: int, size: int = 1) -> int:
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1 and p_vaddr <= va and va + size <= p_vaddr + p_filesz:
            return p_offset + (va - p_vaddr)
    raise ValueError(f"unmapped VA {va:#x}")


def read_va(data: bytes, va: int, size: int) -> bytes:
    off = elf_vaddr_to_offset(data, va, size)
    return data[off : off + size]


def parse_eh_fde_bytes(eh_bytes: bytes, eh_va: int, target_pc_start: int | None = None, target_size: int | None = None):
    def read_uleb(b, p):
        res, sh = 0, 0
        while True:
            byte = b[p]; p += 1
            res |= (byte & 0x7F) << sh
            if not (byte & 0x80):
                return res, p
            sh += 7

    def read_sleb(b, p):
        res, sh = 0, 0
        while True:
            byte = b[p]; p += 1
            res |= (byte & 0x7F) << sh
            sh += 7
            if not (byte & 0x80):
                if byte & 0x40:
                    res |= -(1 << sh)
                return res, p

    def read_enc(b, p, enc):
        if enc == 0xFF:
            return None, p
        fmt, rel = enc & 0x0F, enc & 0x70
        fva = eh_va + p
        if fmt in (0x00, 0x04):
            val = struct.unpack_from("<Q", b, p)[0]; p += 8
        elif fmt == 0x01:
            val, p = read_uleb(b, p)
        elif fmt == 0x02:
            val = struct.unpack_from("<H", b, p)[0]; p += 2
        elif fmt == 0x03:
            val = struct.unpack_from("<I", b, p)[0]; p += 4
        elif fmt == 0x09:
            val, p = read_sleb(b, p)
        elif fmt == 0x0A:
            val = struct.unpack_from("<h", b, p)[0]; p += 2
        elif fmt == 0x0B:
            val = struct.unpack_from("<i", b, p)[0]; p += 4
        elif fmt == 0x0C:
            val = struct.unpack_from("<q", b, p)[0]; p += 8
        else:
            raise ValueError(f"unsupported enc {enc:#x}")
        if rel == 0x10:
            val = (fva + val) & 0xFFFFFFFFFFFFFFFF
        return val, p

    cies = {}
    pos = 0
    idx = 0
    found = []
    while pos < len(eh_bytes):
        length = struct.unpack_from("<I", eh_bytes, pos)[0]
        if length == 0:
            break
        rec_start = pos
        pos += 4
        if length == 0xFFFFFFFF:
            length = struct.unpack_from("<Q", eh_bytes, pos)[0]
            pos += 8
        rec_end = pos + length
        cie_id_off = pos
        cie_id = struct.unpack_from("<I", eh_bytes, pos)[0]
        pos += 4
        if cie_id == 0:
            ver = eh_bytes[pos]; pos += 1
            aug_end = eh_bytes.index(b"\x00", pos)
            aug = eh_bytes[pos:aug_end].decode("ascii")
            pos = aug_end + 1
            _, pos = read_uleb(eh_bytes, pos)
            _, pos = read_sleb(eh_bytes, pos)
            if ver == 1:
                pos += 1
            else:
                _, pos = read_uleb(eh_bytes, pos)
            fde_enc, lsda_enc, has_aug = 0x00, 0xFF, False
            if aug.startswith("z"):
                has_aug = True
                alen, pos = read_uleb(eh_bytes, pos)
                aend = pos + alen
                for ch in aug[1:]:
                    if ch == "L":
                        lsda_enc = eh_bytes[pos]; pos += 1
                    elif ch == "P":
                        penc = eh_bytes[pos]; pos += 1
                        _, pos = read_enc(eh_bytes, pos, penc & 0x7F)
                    elif ch == "R":
                        fde_enc = eh_bytes[pos]; pos += 1
                pos = aend
            cies[rec_start] = (fde_enc, lsda_enc, has_aug)
        else:
            cie_ptr = cie_id_off - cie_id
            fde_enc, lsda_enc, has_aug = cies[cie_ptr]
            pc_begin, pos = read_enc(eh_bytes, pos, fde_enc)
            pc_range, pos = read_enc(eh_bytes, pos, fde_enc & 0x0F)
            lsda_va = None
            if has_aug:
                alen, pos = read_uleb(eh_bytes, pos)
                aend = pos + alen
                if lsda_enc != 0xFF and alen > 0:
                    lsda_va, _ = read_enc(eh_bytes, pos, lsda_enc)
                pos = aend
            cfa_ops = eh_bytes[pos:rec_end]
            if (target_pc_start is None or pc_begin == target_pc_start) and (target_size is None or pc_range == target_size):
                found.append((idx, eh_va + rec_start, rec_end - rec_start, eh_va + cie_ptr, pc_begin, pc_range, lsda_va, cfa_ops))
            idx += 1
        pos = rec_end
    return found


def demangle(names):
    if not names:
        return []
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return out.stdout.splitlines()[: len(names)]


def find_cargo_env():
    env = dict(os.environ)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    tc_bin = Path("/tmp/neon_762b/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin")
    if (tc_bin / "cargo").is_file():
        env["PATH"] = f"{tc_bin}:{env.get('PATH', '')}"
        cargo_cmd = [str(tc_bin / "cargo")]
        rustc_cmd = [str(tc_bin / "rustc")]
    else:
        cargo_cmd = ["cargo", "+1.95.0"]
        rustc_cmd = ["rustc", "+1.95.0"]
    return env, cargo_cmd, rustc_cmd


def prepare_scratch_workspace(scratch: Path):
    rmps_src = ROOT / "src/node-runtime/vendor/rmp-serde-1.3.0"
    check(rmps_src.is_dir(), f"missing vendored rmp-serde at {rmps_src}")
    rmps_dst = scratch / "rmps"
    shutil.copytree(rmps_src, rmps_dst)
    enc = rmps_dst / "src/encode.rs"
    txt = enc.read_text(encoding="utf-8")
    impl_pos = txt.index("impl<'a, W, C> serde::Serializer for &'a mut Serializer<W, C>")
    fn_pos = txt.index("    fn serialize_f64(", impl_pos)
    enc.write_text(txt[:fn_pos] + "    " + chr(35) + "[inline(never)]\n" + txt[fn_pos:], encoding="utf-8")

    h_dst = scratch / "h"
    shutil.copytree(HARNESS, h_dst, ignore=shutil.ignore_patterns("Cargo.toml.in", "target"))
    toml_in = (HARNESS / "Cargo.toml.in").read_text(encoding="utf-8")
    toml_out = toml_in.replace("@ROOT@", str(ROOT)).replace("@RMPS@", str(rmps_dst))
    (h_dst / "Cargo.toml").write_text(toml_out, encoding="utf-8")
    return h_dst


def run_cargo_tests(reuse_target_dir: str | None = None):
    env, cargo_cmd, rustc_cmd = find_cargo_env()
    rust_ver = subprocess.check_output(rustc_cmd + ["-V"], env=env, text=True).strip()
    check(rust_ver.startswith("rustc 1.95.0 "), f"unexpected rustc: {rust_ver}")
    with tempfile.TemporaryDirectory(prefix="opus_ref_oracle_test_") as td:
        scratch = Path(td)
        h_dst = prepare_scratch_workspace(scratch)
        tdir = Path(reuse_target_dir) if reuse_target_dir else scratch / "tgt"
        tdir.mkdir(parents=True, exist_ok=True)
        build_env = dict(
            env,
            CARGO_TARGET_DIR=str(tdir),
            CARGO_BUILD_JOBS=env.get("CARGO_BUILD_JOBS", "1"),
            CARGO_INCREMENTAL="0",
        )
        cmd = cargo_cmd + ["test", "--release", "--offline", "--locked", "--manifest-path", str(h_dst / "Cargo.toml")]
        subprocess.run(cmd, check=True, env=build_env, cwd=h_dst)


def rebuild_object(reuse_target_dir: str | None = None):
    env, cargo_cmd, rustc_cmd = find_cargo_env()
    rust_ver = subprocess.check_output(rustc_cmd + ["-V"], env=env, text=True).strip()
    check(rust_ver.startswith("rustc 1.95.0 "), f"unexpected rustc: {rust_ver}")

    with tempfile.TemporaryDirectory(prefix="opus_ref_oracle_build_") as td:
        scratch = Path(td)
        h_dst = prepare_scratch_workspace(scratch)
        tdir = Path(reuse_target_dir) if reuse_target_dir else scratch / "tgt"
        tdir.mkdir(parents=True, exist_ok=True)
        for stale in glob.glob(str(tdir / "release/deps/ref_oracle_probe-*.rcgu.o")):
            Path(stale).unlink(missing_ok=True)

        build_env = dict(
            env,
            CARGO_TARGET_DIR=str(tdir),
            CARGO_BUILD_JOBS=env.get("CARGO_BUILD_JOBS", "1"),
            CARGO_INCREMENTAL="0",
            RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps",
        )
        cmd = cargo_cmd + ["build", "--release", "--offline", "--locked", "--manifest-path", str(h_dst / "Cargo.toml")]
        subprocess.run(cmd, check=True, env=build_env, cwd=h_dst, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        matches = []
        for obj_path in sorted(glob.glob(str(tdir / "release/deps/ref_oracle_probe-*.ref_oracle_probe.*-cgu.*.rcgu.o"))):
            raw = Path(obj_path).read_bytes()
            if raw[:4] != b"\x7fELF":
                continue
            secs, sec_list = elf_sections(raw)
            if ".symtab" not in secs:
                continue
            symtab = secs[".symtab"]
            strtab = sec_list[symtab["link"]]
            sbuf = raw[strtab["offset"] : strtab["offset"] + strtab["size"]]

            def gstr(i):
                return sbuf[i : sbuf.index(b"\x00", i)].decode("ascii", errors="replace")

            syms = []
            for p in range(symtab["offset"], symtab["offset"] + symtab["size"], symtab["entsize"] or 24):
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", raw, p)
                syms.append((gstr(st_name), st_info & 0xF, st_shndx, st_value, st_size))

            relas_by_sec = {}
            for s in sec_list:
                if s["type"] == 4:
                    rl = []
                    for p in range(s["offset"], s["offset"] + s["size"], s["entsize"] or 24):
                        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, p)
                        rl.append((r_off, r_info & 0xFFFFFFFF, r_add, r_info >> 32))
                    relas_by_sec[s["info"]] = rl

            func_syms = [s for s in syms if s[1] == 2 and s[2] != 0 and s[4] > 0]
            dem_names = demangle([s[0] for s in func_syms])
            for (sname, stype, shndx, sval, ssz), dname in zip(func_syms, dem_names):
                if dname.split(".llvm.")[0] == TARGET_SYMBOL:
                    sec = sec_list[shndx]
                    body = raw[sec["offset"] + sval : sec["offset"] + sval + ssz]
                    raw_rl = [
                        (o - sval, t, a, rsym)
                        for (o, t, a, rsym) in relas_by_sec.get(shndx, [])
                        if sval <= o < sval + ssz
                    ]
                    raw_rl.sort()
                    relocs = []
                    for o, t, a, rsym in raw_rl:
                        tn, ttype, tsh, tval, _ = syms[rsym]
                        d_tn = demangle([tn])[0] if tn else ""
                        data_sample = b""
                        jt_targets = None
                        if tsh != 0 and tsh < len(sec_list):
                            tsec = sec_list[tsh]
                            if ttype == 3 and (tsec["flags"] & 4):
                                hits = [x[0] for x in syms if x[1] == 2 and x[2] == tsh and x[3] == a + 4]
                                check(len(hits) == 1, f"ambiguous section call at +{o}")
                                tn = hits[0]
                                d_tn = demangle([tn])[0]
                            elif not (tsec["flags"] & 4) and t == 2:
                                pos_in = tval + a + 4
                                data_sample = raw[tsec["offset"] + pos_in : tsec["offset"] + pos_in + 32]
                                d_tn = "data:" + tsec["name"]
                                jrelas = sorted(
                                    r for r in relas_by_sec.get(tsh, []) if pos_in <= r[0] < pos_in + 16
                                )
                                if len(jrelas) == 4 and all(r[1] == 2 for r in jrelas):
                                    # PC32 at jt_off computes (func_va + addend) - (jt_va + jt_off)
                                    # = (func_va + (addend - jt_off)) - jt_va, so func_rel = addend - jt_off.
                                    jt_targets = [r[2] - (r[0] - pos_in) - sval for r in jrelas]
                        rec = dict(offset=o, type=t, addend=a, raw_sym=tn, demangled=d_tn, data_hex=data_sample.hex())
                        if jt_targets is not None:
                            rec["jt_targets"] = jt_targets
                        relocs.append(rec)

                    eh_sec = secs[".eh_frame"]
                    eh_bytes = raw[eh_sec["offset"] : eh_sec["offset"] + eh_sec["size"]]
                    fdes = parse_eh_fde_bytes(eh_bytes, 0, target_size=ssz)
                    eh_relas = relas_by_sec.get(eh_sec["idx"], [])
                    matched_cfa = None
                    matched_fde_len = None
                    for fde in fdes:
                        fde_start = fde[1]
                        if any(r[0] == fde_start + 8 and syms[r[3]][2] == shndx for r in eh_relas):
                            matched_fde_len = fde[2]
                            matched_cfa = fde[7]
                            break
                    check(matched_cfa is not None, "could not locate compiled FDE CFA")

                    has_lsda = (".gcc_except_table." + sname) in secs
                    matches.append((body, relocs, matched_cfa, matched_fde_len, has_lsda, rust_ver))
        check(len(matches) == 1, f"expected 1 symbol {TARGET_SYMBOL}, found {len(matches)}")
        return matches[0]


def compare_bytes(
    compiled_body: bytes,
    relocs: list,
    target_body: bytes,
    compiled_cfa: bytes,
    target_cfa: bytes,
    compiled_has_lsda: bool,
    target_has_lsda: bool,
):
    check(len(compiled_body) == SIZE and len(target_body) == SIZE, f"extent mismatch: {len(compiled_body)} vs {len(target_body)}")
    check(len(relocs) == len(SITES), f"relocation count mismatch: {len(relocs)} vs {len(SITES)}")
    mask = set()
    for r, (off, rtype, addend, kind, expect, _dst) in zip(relocs, SITES):
        check((r["offset"], r["type"], r["addend"]) == (off, rtype, addend), f"reloc layout mismatch at +{off}: {r}")
        check(compiled_body[off : off + 4] == b"\x00\x00\x00\x00", f"non-zero unplaced reloc field at +{off}")
        if kind == "str":
            sample = bytes.fromhex(r["data_hex"])
            check(sample[: len(expect)] == expect, f"string literal mismatch at +{off}")
        elif kind == "jt":
            check(r.get("jt_targets") == expect, f"jump table mismatch at +{off}: {r.get('jt_targets')} vs {expect}")
        else:
            check(expect in r["demangled"], f"reloc symbol mismatch at +{off}: {r['demangled']} vs {expect}")
        mask.update(range(off, off + 4))

    non_reloc_diffs = [i for i in range(SIZE) if i not in mask and compiled_body[i] != target_body[i]]
    check(not non_reloc_diffs, f"non-relocation diffs at offsets {non_reloc_diffs[:10]}")
    check(compiled_cfa == target_cfa, "CFA bytecode mismatch")
    check(compiled_has_lsda is False and target_has_lsda is False, "expected NO-LSDA on both compiled and target")
    raw_eq = sum(1 for a, b in zip(compiled_body, target_body) if a == b)
    return dict(
        bytes=SIZE,
        raw_equal_bytes=raw_eq,
        relocation_bytes=len(mask),
        non_relocation_bytes=SIZE - len(mask),
        equal_non_relocation_bytes=SIZE - len(mask) - len(non_reloc_diffs),
        relocation_qualified=True,
        non_relocation_difference_offsets=non_reloc_diffs,
        cfa_equal=True,
        lsda_equal=True,
        no_lsda=True,
        jump_table_equal=True,
    )


def verify_live_hl_node(hl_path: Path):
    hl = hl_path.read_bytes()
    check(sha256_bytes(hl) == TARGET_SHA256, "hl-node sha256 mismatch")
    secs, _ = elf_sections(hl)
    eh = secs[".eh_frame"]
    fdes = parse_eh_fde_bytes(hl[eh["offset"] : eh["offset"] + eh["size"]], eh["addr"], target_pc_start=VA_START)
    check(len(fdes) == 1, f"expected 1 FDE at {VA_START:#x}")
    fde_idx, fde_va, fde_len, cie_va, pc_begin, pc_range, lsda_va, target_cfa = fdes[0]
    check(
        (fde_idx, fde_va, fde_len, cie_va, pc_begin, pc_range, lsda_va)
        == (FDE_INDEX, FDE_VA, FDE_LEN, CIE_VA, VA_START, SIZE, None),
        f"FDE metadata mismatch: {(fde_idx, hex(fde_va), hex(fde_len), hex(cie_va), hex(pc_begin), pc_range, lsda_va)}",
    )
    target_body = read_va(hl, VA_START, SIZE)

    for off, _rtype, _, kind, expect, dst in SITES:
        disp = struct.unpack_from("<i", target_body, off)[0]
        got_dst = VA_START + off + 4 + disp
        check(got_dst == dst, f"hl-node reloc dest at +{off}: {got_dst:#x} != {dst:#x}")
        if kind == "str":
            check(read_va(hl, dst, len(expect)) == expect, f"hl-node string mismatch at {dst:#x}")
        elif kind == "jt":
            jt_raw = read_va(hl, dst, 16)
            jt_offs = [dst + struct.unpack_from("<i", jt_raw, 4 * i)[0] - VA_START for i in range(4)]
            check(jt_offs == expect, f"hl-node jump table mismatch at {dst:#x}: {jt_offs} != {expect}")

    for cva in DIRECT_CALLERS:
        insn = read_va(hl, cva, 5)
        check(insn[0] == 0xE8, f"caller {cva:#x} is not e8 call")
        rel = struct.unpack_from("<i", insn, 1)[0]
        check(cva + 5 + rel == VA_START, f"caller {cva:#x} targets {cva + 5 + rel:#x} != {VA_START:#x}")

    return target_body, target_cfa, False


def run_controls(compiled_body, relocs, target_body, compiled_cfa, target_cfa, compiled_has_lsda, target_has_lsda):
    mask = {r["offset"] + k for r in relocs for k in range(4)}
    rejected = 0

    # Control 1: every single non-reloc byte flip (1181/1181) must fail
    flips_rejected = 0
    for i in range(SIZE):
        if i in mask:
            continue
        mut = bytearray(compiled_body)
        mut[i] ^= 1
        try:
            compare_bytes(bytes(mut), relocs, target_body, compiled_cfa, target_cfa, compiled_has_lsda, target_has_lsda)
            raise AssertionError(f"literal flip at +{i} was accepted")
        except ValueError:
            flips_rejected += 1
    check(flips_rejected == SIZE - len(mask), "not all literal flips rejected")
    rejected += 1

    str_idx = next(i for i, s in enumerate(SITES) if s[3] == "str")
    jt_idx = next(i for i, s in enumerate(SITES) if s[3] == "jt")
    call_idx = next(i for i, s in enumerate(SITES) if s[3] == "call")

    for label, fn in [
        ("truncated body", lambda: compare_bytes(compiled_body[:-1], relocs, target_body, compiled_cfa, target_cfa, compiled_has_lsda, target_has_lsda)),
        ("missing relocation", lambda: compare_bytes(compiled_body, relocs[1:], target_body, compiled_cfa, target_cfa, compiled_has_lsda, target_has_lsda)),
        ("wrong string literal", lambda: compare_bytes(compiled_body, relocs[:str_idx] + [dict(relocs[str_idx], data_hex=b"z".hex())] + relocs[str_idx + 1 :], target_body, compiled_cfa, target_cfa, compiled_has_lsda, target_has_lsda)),
        ("wrong jump table", lambda: compare_bytes(compiled_body, relocs[:jt_idx] + [dict(relocs[jt_idx], jt_targets=[0, 0, 0, 0])] + relocs[jt_idx + 1 :], target_body, compiled_cfa, target_cfa, compiled_has_lsda, target_has_lsda)),
        ("wrong callee symbol", lambda: compare_bytes(compiled_body, relocs[:call_idx] + [dict(relocs[call_idx], demangled="wrong::callee")] + relocs[call_idx + 1 :], target_body, compiled_cfa, target_cfa, compiled_has_lsda, target_has_lsda)),
        ("mutated CFA byte", lambda: compare_bytes(compiled_body, relocs, target_body, bytes([compiled_cfa[0] ^ 1]) + compiled_cfa[1:], target_cfa, compiled_has_lsda, target_has_lsda)),
        ("unexpected LSDA", lambda: compare_bytes(compiled_body, relocs, target_body, compiled_cfa, target_cfa, True, target_has_lsda)),
    ]:
        try:
            fn()
            raise AssertionError(f"control {label} was accepted")
        except ValueError:
            rejected += 1
    return rejected


def verify(rebuild=False, controls=False, offline=False, write=False, quiet=False):
    ev_path = HERE / "evidence.json"
    body_path = HERE / "body.hex"

    if rebuild or write:
        compiled_body, relocs, compiled_cfa, compiled_fde_len, compiled_has_lsda, rust_ver = rebuild_object(
            reuse_target_dir=os.environ.get("HL_REUSE_TARGET_DIR")
        )
    else:
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        compiled_body = bytes.fromhex(body_path.read_text(encoding="utf-8").strip())
        relocs = ev["compiled"]["relocations"]
        compiled_cfa = bytes.fromhex(ev["compiled"]["cfa_hex"])
        compiled_fde_len = ev["compiled"]["fde_bytes"]
        compiled_has_lsda = ev["compiled"]["has_lsda"]
        rust_ver = ev["build"]["rustc"]

    if offline:
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        target_body = bytes.fromhex(ev["target"]["body_hex"])
        target_cfa = bytes.fromhex(ev["target"]["cfa_hex"])
        target_has_lsda = ev["target"]["lsda"] is not None
        check(sha256_bytes(target_body) == ev["target"]["body_sha256"], "stored target body sha256 mismatch")
    else:
        hl_path = find_hl_node()
        check(hl_path is not None, "hl-node binary not found; pass --offline or set HL_NODE_BIN")
        target_body, target_cfa, target_has_lsda = verify_live_hl_node(hl_path)

    res = compare_bytes(compiled_body, relocs, target_body, compiled_cfa, target_cfa, compiled_has_lsda, target_has_lsda)

    if write:
        body_hex_text = "\n".join(compiled_body.hex()[i : i + 64] for i in range(0, len(compiled_body.hex()), 64)) + "\n"
        body_path.write_text(body_hex_text, encoding="utf-8")
        doc = {
            "schema_version": 1,
            "work_item": HERE.name,
            "component": "risk",
            "credit": "first-party",
            "relocation_qualified": True,
            "cfa_equal": True,
            "lsda_equal": True,
            "no_lsda": True,
            "jump_table_equal": True,
            "registered_in_byte_windows": False,
            "target": {
                "path": "artifacts/node/115/hl-node",
                "sha256": TARGET_SHA256,
                "va_start": f"{VA_START:#x}",
                "va_end": f"{VA_END:#x}",
                "start_dec": VA_START,
                "end_dec": VA_END,
                "file_offset": f"{VA_START - 0x1000:#x}",
                "bytes": SIZE,
                "fde_index": FDE_INDEX,
                "fde_va": f"{FDE_VA:#x}",
                "fde_bytes": FDE_LEN,
                "cie_va": f"{CIE_VA:#x}",
                "lsda": None,
                "direct_callers": [f"{c:#x}" for c in DIRECT_CALLERS],
                "jump_table_va": "0x7c75f8",
                "jump_table_targets": EXPECTED_JUMPTABLE,
                "body_sha256": sha256_bytes(target_body),
                "body_hex": target_body.hex(),
                "cfa_hex": target_cfa.hex(),
            },
            "build": {
                "rustc": rust_ver,
                "profile": "release",
                "opt_level": 3,
                "overflow_checks": True,
                "lto": "thin",
                "codegen_units": 16,
                "rustflags": "-Csymbol-mangling-version=v0 -Csave-temps",
                "forbid_unsafe_code": True,
                "layout_py": False,
                "ir_edits": False,
                "copied_vendor_crates_committed": False,
                "codegen_context_control": (
                    "scratch-dir copy of in-tree src/node-runtime/vendor/rmp-serde-1.3.0 "
                    "adding #[inline(never)] to <&mut Serializer>::serialize_f64 "
                    "(matching RE-001-node115-p06-f64-outline and RE-001-i3917-bridge-vote-tracker-serializers "
                    "for out-of-line callee 0x4199450)"
                ),
            },
            "compiled": {
                "symbol": TARGET_SYMBOL,
                "body_path": "body.hex",
                "body_encoding": "hex",
                "body_sha256": sha256_bytes(compiled_body),
                "fde_bytes": compiled_fde_len,
                "cfa_hex": compiled_cfa.hex(),
                "has_lsda": compiled_has_lsda,
                "relocations": relocs,
            },
            "comparison": res,
        }
        ev_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    rejected = (
        run_controls(compiled_body, relocs, target_body, compiled_cfa, target_cfa, compiled_has_lsda, target_has_lsda)
        if controls
        else 0
    )
    if not quiet:
        print(
            f"{HERE.name}: {res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} non-reloc "
            f"(100.00%), {res['raw_equal_bytes']}/{res['bytes']} raw, {len(SITES)}/{len(SITES)} relocs, "
            f"JT=4/4, CFA=exact, NO-LSDA, callers={len(DIRECT_CALLERS)}, controls_rejected={rejected}"
        )
    return res, len(DIRECT_CALLERS), rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--cargo-test", action="store_true")
    args = ap.parse_args()
    if args.cargo_test:
        run_cargo_tests(reuse_target_dir=os.environ.get("HL_REUSE_TARGET_DIR"))
    verify(rebuild=args.rebuild, controls=args.controls, offline=args.offline, write=args.write)


if __name__ == "__main__":
    main()
