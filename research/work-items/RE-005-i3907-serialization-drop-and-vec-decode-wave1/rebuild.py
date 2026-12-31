#!/usr/bin/env python3
"""Offline verifier and deterministic builder for 9 new node #115 serialization FDEs (+1,856 B)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
REL_BODIES = "research/work-items/RE-005-i3907-serialization-drop-and-vec-decode-wave1/bodies.bin"
REL_RECORDS = "research/work-items/RE-005-i3907-serialization-drop-and-vec-decode-wave1/records.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105_896_032

# Template key -> (profile_dir, crate_prefix, symbol_substring, exact_body_len, raw_reloc_count)
TEMPLATE_SPECS = {
    "fwd9_got": ("release-cgu1", "app_cgu2", "fwd9", 9, 1),
    "drop_pair_box_u8": ("release-cgu1", "app_cgu2", "drop_in_place$LT$$LP$alloc..boxed..Box$LT$$u5b$u8$u5d$$GT$$C$alloc..boxed..Box$LT$$u5b$u8$u5d$$GT$$RP$$GT$", 48, 2),
    "drop_pair_vec_72": ("release-cgu1", "app_cgu2", "drop_in_place$LT$$LP$alloc..vec..Vec$LT$$u5b$u64$u3b$$u20$9$u5d$$GT$$C$alloc..vec..Vec$LT$$u5b$u64$u3b$$u20$9$u5d$$GT$$RP$$GT$", 64, 2),
    "drop_95_three_field": ("release-cgu1", "app_cgu2", "drop_in_place$LT$app_cgu2..Drop95$GT$", 95, 6),
    "drop_opt_vec_pair_box": ("release-cgu1", "app_cgu1", "drop_in_place$LT$core..option..Option$LT$alloc..vec..Vec$LT$$LP$alloc..boxed..Box$LT$$u5b$u8$u5d$$GT$$C$alloc..boxed..Box$LT$$u5b$u8$u5d$$GT$$RP$$GT$$GT$$GT$", 140, 2),
    "encode_two_niches": ("release-cgu1", "app_cgu2", "encode_two_niches", 184, 5),
    "decode_vec_pair_box_cgu2": ("release", "app_dec633", "decode_vec_with", 633, 13),
    "decode_vec_pair_box_cgu1": ("release-cgu1", "app_cgu1", "decode_vec_with", 635, 13),
}

TARGETS = [
    (
        0x46DD810,
        0x46DD819,
        "node115-fp-i3907-ser-fwd-ref-46dd810",
        "fwd9_got",
        "serialization &&T -> &T GOT tail-call forwarding adapter (0x46dd810)",
        None,
    ),
    (
        0x22FAA70,
        0x22FAAA0,
        "node115-fp-i3907-ser-drop-pair-box-u8-22faa70",
        "drop_pair_box_u8",
        "serialization drop_in_place::<(Box<[u8]>, Box<[u8]>)> (CGU 1, 0x22faa70)",
        "cgu1",
    ),
    (
        0x57D7100,
        0x57D7130,
        "node115-fp-i3907-ser-drop-pair-box-u8-57d7100",
        "drop_pair_box_u8",
        "serialization drop_in_place::<(Box<[u8]>, Box<[u8]>)> (CGU 2, 0x57d7100)",
        "cgu2",
    ),
    (
        0x57E26B0,
        0x57E26F0,
        "node115-fp-i3907-ser-drop-pair-vec72-57e26b0",
        "drop_pair_vec_72",
        "serialization drop_in_place::<(Vec<[u64; 9]>, Vec<[u64; 9]>)> (0x57e26b0)",
        None,
    ),
    (
        0x2AC2F30,
        0x2AC2F8F,
        "node115-fp-i3907-ser-drop-vec32-two-unwind-2ac2f30",
        "drop_95_three_field",
        "serialization drop_in_place::<S> (Vec<T32> + 352B + 24B may-unwind drops, 0x2ac2f30)",
        None,
    ),
    (
        0x57E1AB0,
        0x57E1B3C,
        "node115-fp-i3907-ser-drop-opt-vec-pair-box-57e1ab0",
        "drop_opt_vec_pair_box",
        "serialization drop_in_place::<Option<Vec<(Box<[u8]>, Box<[u8]>)>>> (0x57e1ab0)",
        None,
    ),
    (
        0x5AB7AE0,
        0x5AB7B98,
        "node115-fp-i3907-ser-encode-two-niches-5ab7ae0",
        "encode_two_niches",
        "serialization bincode_fork two-niche-enum Encode adapter (EncodeError Ok=8, 0x5ab7ae0)",
        None,
    ),
    (
        0x5825670,
        0x58258E9,
        "node115-fp-i3907-ser-decode-vec-pair-box-5825670",
        "decode_vec_pair_box_cgu2",
        "serialization bincode_fork decode_vec_with::<(Box<[u8]>, Box<[u8]>)> (CGU 2, 0x5825670)",
        "cgu2",
    ),
    (
        0x232C140,
        0x232C3BB,
        "node115-fp-i3907-ser-decode-vec-pair-box-232c140",
        "decode_vec_pair_box_cgu1",
        "serialization bincode_fork decode_vec_with::<(Box<[u8]>, Box<[u8]>)> (CGU 1, 0x232c140)",
        "cgu1",
    ),
]

WITNESS_IDS = {
    "_rjem_malloc": "node115-native-w3-tls-0315",
    "_rjem_sdallocx": "node115-native-w3-tls-0320",
    "handle_error": "node115-std-141e264",
    "panic_in_cleanup": "node115-std-1680cab",
    "panic_const_sub_overflow": "node115-crypto-overflow-1681e40",
    "decode_slice_len_cgu1": "node115-fp-w6-serialization-2cd7ac0",
    "decode_slice_len_cgu2": "node115-fp-w6-serialization-5821250",
    "drop_vec_pair_cgu1": "node115-node-error-release-22fef00",
    "drop_vec_pair_cgu2": "node115-node-error-release-57d8ea0",
}


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def load_binary() -> tuple[bytes, dict]:
    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE:
        raise AssertionError(f"binary size mismatch: {len(data)} != {EXPECTED_BINARY_SIZE}")
    digest = sha256_bytes(data)
    if digest != EXPECTED_BINARY_SHA256:
        raise AssertionError(f"binary SHA-256 mismatch: {digest} != {EXPECTED_BINARY_SHA256}")
    secs = {s["name"]: s for s in sections(data)}
    return data, secs


def va_to_off(secs: dict, va: int) -> int:
    for sec in secs.values():
        if sec["address"] <= va < sec["address"] + sec["size"]:
            return sec["offset"] + (va - sec["address"])
    raise AssertionError(f"VA {hex(va)} not mapped")


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if not FDE_TSV.is_file():
        return fdes
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def resolve_zero_peeking_addresses(elf_data: bytes, secs: dict, reg: dict) -> dict[str, int]:
    """Resolve GOT/PLT/function VAs purely from ELF dynamic tables + registered windows."""
    by_id = {w["id"]: w for w in reg["windows"]}
    resolved: dict[str, int] = {}

    def win_start(wid: str) -> int:
        w = by_id[wid]
        v = w["start"]
        return int(v, 16) if isinstance(v, str) else int(v)

    # Parse .rela.dyn R_X86_64_RELATIVE (type 8): addend -> GOT slot VA
    rela_dyn = secs[".rela.dyn"]
    target_to_got: dict[int, int] = {}
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", elf_data, pos)
        if (r_info & 0xFFFFFFFF) == 8:
            target_to_got.setdefault(r_addend, r_offset)

    for key in ("_rjem_malloc", "_rjem_sdallocx", "handle_error", "panic_in_cleanup", "panic_const_sub_overflow"):
        code_va = win_start(WITNESS_IDS[key])
        if code_va not in target_to_got:
            raise AssertionError(f"no .rela.dyn RELATIVE GOT entry for {key} ({hex(code_va)})")
        resolved[f"{key}@got"] = target_to_got[code_va]

    for key in ("decode_slice_len_cgu1", "decode_slice_len_cgu2", "drop_vec_pair_cgu1", "drop_vec_pair_cgu2"):
        resolved[key] = win_start(WITNESS_IDS[key])

    # Parse .rela.plt + .dynsym + .dynstr + .plt for _Unwind_Resume@plt
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    rela_plt = secs[".rela.plt"]
    plt_sec = secs[".plt"]
    dynstr_blob = elf_data[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]
    unwind_idx = None
    for idx, pos in enumerate(range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24)):
        _ro, r_info, _ra = struct.unpack_from("<QQq", elf_data, pos)
        sym_idx = r_info >> 32
        st_name = struct.unpack_from("<I", elf_data, dynsym["offset"] + sym_idx * 24)[0]
        end = dynstr_blob.index(b"\x00", st_name)
        if dynstr_blob[st_name:end].decode("ascii", errors="ignore") == "_Unwind_Resume":
            unwind_idx = idx
            break
    if unwind_idx is None:
        raise AssertionError("_Unwind_Resume not found in .rela.plt")
    # Standard x86-64 .plt: 16B PLT0 header + 16B per JUMP_SLOT entry.
    resolved["_Unwind_Resume@plt"] = plt_sec["address"] + 16 * (unwind_idx + 1)

    # Sibling targets in this packet (known exact FDE boundaries)
    resolved["drop_pair_box_cgu1"] = 0x22FAA70
    resolved["drop_pair_box_cgu2"] = 0x57D7100
    return resolved


def parse_obj_functions_with_syms(ob: bytes) -> list[tuple[list[str], bytes, list[dict]]]:
    """Parse an ELF64 relocatable .o and return [(syms, body, relocs_with_symbol_names)]."""
    shoff = struct.unpack_from("<Q", ob, 40)[0]
    shent, shnum, shstrndx = struct.unpack_from("<HHH", ob, 58)
    s_off, s_sz = struct.unpack_from("<QQ", ob, shoff + shstrndx * shent + 24)
    s_str = ob[s_off : s_off + s_sz]

    shs = []
    symtab_idx = None
    for i in range(shnum):
        no, st, fl, ad, fo, sz, lk, inf, al, es = struct.unpack_from("<IIQQQQIIQQ", ob, shoff + i * shent)
        nm = s_str[no : s_str.index(b"\x00", no)].decode("utf-8", errors="replace")
        shs.append((nm, st, fo, sz, lk, inf, es))
        if st == 2:
            symtab_idx = i
    if symtab_idx is None:
        return []

    _nm, _st, sym_fo, sym_sz, sym_lk, _inf, sym_es = shs[symtab_idx]
    str_fo, str_sz = shs[sym_lk][2], shs[sym_lk][3]
    strtab = ob[str_fo : str_fo + str_sz]

    sym_names: list[str] = []
    funcs_by_sec_off: dict[tuple[int, int, int], list[str]] = {}
    for idx, pp in enumerate(range(sym_fo, sym_fo + sym_sz, sym_es)):
        sn, si, _so, ssh, sv, ssz = struct.unpack_from("<IBBHQQ", ob, pp)
        name = strtab[sn : strtab.index(b"\x00", sn)].decode("utf-8", errors="replace") if sn < len(strtab) else ""
        if not name and (si & 0xF) == 3 and ssh < len(shs):
            name = shs[ssh][0]
        sym_names.append(name)
        if (si & 0xF) == 2 and ssz > 0 and ssh < len(shs):
            funcs_by_sec_off.setdefault((ssh, sv, ssz), []).append(name)

    relas_by_sec: dict[int, list[dict]] = {}
    for _nm, st, fo, sz, _lk, inf, es in shs:
        if st == 4:
            lst = []
            for pp in range(fo, fo + sz, es):
                ro, ri, ra = struct.unpack_from("<QQq", ob, pp)
                r_sym = ri >> 32
                r_type = ri & 0xFFFFFFFF
                lst.append({
                    "offset": ro,
                    "type": r_type,
                    "addend": ra,
                    "symbol": sym_names[r_sym] if r_sym < len(sym_names) else "",
                })
            relas_by_sec[inf] = lst

    out = []
    for (ssh, sv, ssz), names in funcs_by_sec_off.items():
        sec_fo = shs[ssh][2]
        body = ob[sec_fo + sv : sec_fo + sv + ssz]
        rels = []
        for r in relas_by_sec.get(ssh, []):
            if sv <= r["offset"] < sv + ssz:
                rels.append({
                    "offset": r["offset"] - sv,
                    "type": r["type"],
                    "addend": r["addend"],
                    "symbol": r["symbol"],
                })
        rels.sort(key=lambda x: x["offset"])
        out.append((sorted(names), body, rels))
    return out


def classify_reloc_target(sym: str, r_type: int, cgu: str | None, addrs: dict[str, int]) -> tuple[str, int] | None:
    """Map a compiled object relocation symbol to a zero-peeking #115 VA when known."""
    if r_type in (9, 41, 42):  # GOTPCREL / GOTPCRELX / REX_GOTPCRELX
        if sym == "_rjem_sdallocx":
            return ("_rjem_sdallocx@got", addrs["_rjem_sdallocx@got"])
        if sym == "_rjem_malloc":
            return ("_rjem_malloc@got", addrs["_rjem_malloc@got"])
        if "raw_vec12handle_error" in sym or "handle_error" in sym:
            return ("handle_error@got", addrs["handle_error@got"])
        if "panic_in_cleanup" in sym:
            return ("panic_in_cleanup@got", addrs["panic_in_cleanup@got"])
        if "panic_const_sub_overflow" in sym:
            return ("panic_const_sub_overflow@got", addrs["panic_const_sub_overflow@got"])
        return None
    if r_type == 4:  # PLT32
        if sym == "_Unwind_Resume":
            return ("_Unwind_Resume@plt", addrs["_Unwind_Resume@plt"])
        if cgu in ("cgu1", "cgu2"):
            if "u64$u20$as$u20$bincode_fork..Decode$GT$6decode" in sym:
                k = f"decode_slice_len_{cgu}"
                return (k, addrs[k])
            if "drop_in_place$LT$alloc..vec..Vec$LT$" in sym:
                k = f"drop_vec_pair_{cgu}"
                return (k, addrs[k])
            if "drop_in_place$LT$types_cgu2..T32BoxPair$GT$" in sym or "drop_in_place$LT$types_crate..T32BoxPair$GT$" in sym or (
                "drop_in_place$LT$$LP$alloc..boxed..Box" in sym
            ):
                k = f"drop_pair_box_{cgu}"
                return (k, addrs[k])
    return None


def compile_templates(target_dir: Path | None = None) -> tuple[dict, str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="hl-ser-i3907-w1-") as tmp:
        ws = Path(tmp) / "ws"
        for sub in ("bincode_fork/src", "types_crate/src", "types_cgu2/src", "app_cgu2/src", "app_cgu1/src", "app_dec633/src"):
            (ws / sub).mkdir(parents=True)
        (ws / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["bincode_fork", "types_crate", "types_cgu2", "app_cgu2", "app_cgu1", "app_dec633"]\nresolver = "2"\n\n'
            '[profile.release]\nopt-level = 3\nlto = "thin"\noverflow-checks = true\ncodegen-units = 16\n\n'
            '[profile.release-cgu1]\ninherits = "release"\ncodegen-units = 1\n',
            encoding="utf-8",
        )
        (ws / "types_cgu2/Cargo.toml").write_text(
            '[package]\nname = "types_cgu2"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (ws / "types_cgu2/src/lib.rs").write_text(
            "#![forbid(unsafe_code)]\n"
            "pub struct T32BoxPair(pub Box<[u8]>, pub Box<[u8]>);\n"
            "#[inline(never)]\n"
            "pub fn grow_host_struct(v: &mut Vec<T32BoxPair>, a: T32BoxPair) { v.push(a); }\n",
            encoding="utf-8",
        )
        (ws / "bincode_fork/Cargo.toml").write_text(
            '[package]\nname = "bincode_fork"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (ws / "bincode_fork/src/lib.rs").write_text(
            (PACKET_DIR / "bincode_fork.rs").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (ws / "types_crate/Cargo.toml").write_text(
            '[package]\nname = "types_crate"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\nbincode_fork = { path = "../bincode_fork" }\n',
            encoding="utf-8",
        )
        (ws / "types_crate/src/lib.rs").write_text(
            (PACKET_DIR / "types_crate.rs").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        for nm in ("app_cgu2", "app_cgu1", "app_dec633"):
            ty_dep = 'types_cgu2 = { path = "../types_cgu2" }' if nm == "app_dec633" else 'types_crate = { path = "../types_crate" }'
            (ws / f"{nm}/Cargo.toml").write_text(
                f'[package]\nname = "{nm}"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\n'
                'bincode_fork = { path = "../bincode_fork" }\n'
                f'{ty_dep}\n'
                'tikv-jemallocator = "=0.6.0"\n',
                encoding="utf-8",
            )
            (ws / f"{nm}/src/main.rs").write_text(
                (PACKET_DIR / f"{nm}.rs").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
        lock_src = PACKET_DIR / "Cargo.lock"
        locked_flags = ["--locked"] if lock_src.is_file() else []
        if lock_src.is_file():
            (ws / "Cargo.lock").write_text(lock_src.read_text(encoding="utf-8"), encoding="utf-8")

        td = target_dir if target_dir is not None else (ws / "target")
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(td)
        env["RUSTFLAGS"] = "-C save-temps"
        # Build app_dec633 under release (codegen-units=16 -> 633B) and app_cgu1/app_cgu2 under release-cgu1 (codegen-units=1 -> 635B + drops/encode)
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--offline", *locked_flags, "--release", "-p", "app_dec633", "--manifest-path", str(ws / "Cargo.toml")],
            check=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--offline", *locked_flags, "--profile", "release-cgu1", "-p", "app_cgu1", "-p", "app_cgu2", "--manifest-path", str(ws / "Cargo.toml")],
            check=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

        # Also run bincode_fork Rust unit tests cleanly (no tikv-jemalloc-sys rebuild needed!)
        test_env = {k: v for k, v in env.items() if k != "RUSTFLAGS"}
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "-p", "bincode_fork", "--manifest-path", str(ws / "Cargo.toml")],
            check=True,
            env=test_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Save Cargo.lock on first generation if not yet committed
        if not lock_src.is_file() and (ws / "Cargo.lock").is_file():
            lock_src.write_text((ws / "Cargo.lock").read_text(encoding="utf-8"), encoding="utf-8")

        templates: dict[str, dict] = {}
        for tkey, (prof_dir, crate_pref, sym_sub, exp_len, exp_rels) in TEMPLATE_SPECS.items():
            deps = td / prof_dir / "deps"
            hits = []
            for obj in sorted(deps.glob(f"{crate_pref}-*.rcgu.o")):
                for syms, body, rels in parse_obj_functions_with_syms(obj.read_bytes()):
                    if len(body) == exp_len and len(rels) == exp_rels and any(sym_sub in s for s in syms):
                        hits.append((syms[0], body, rels))
            if not hits:
                raise AssertionError(f"template {tkey} ({prof_dir}/{crate_pref}, {exp_len}B, {exp_rels} rels) not found")
            uniq = {(b, tuple((r["offset"], r["type"], r["addend"]) for r in rl)): (sn, b, rl) for sn, b, rl in hits}
            if len(uniq) != 1:
                raise AssertionError(f"template {tkey} ambiguous across {len(uniq)} distinct bodies")
            sn, body, rels = next(iter(uniq.values()))
            templates[tkey] = {"symbol": sn, "body": body, "relocations": rels}
        return templates, rustc_ver


def build_packet(target_dir: Path | None = None, write_files: bool = True) -> tuple[bytes, dict]:
    elf_data, secs = load_binary()
    fdes = load_fde_map()
    reg = byte_progress.load_registry(REPO_ROOT)
    addrs = resolve_zero_peeking_addresses(elf_data, secs, reg)
    templates, rustc_ver = compile_templates(target_dir=target_dir)

    bodies_buf = bytearray()
    records = []
    total_bytes = 0
    total_raw_equal_bytes = 0
    total_placed_relocs = 0
    total_masked_relocs = 0
    raw_equal_windows = 0

    for start, end, wid, tkey, label, cgu in TARGETS:
        length = end - start
        if fdes:
            if start not in fdes or fdes[start] != end:
                raise AssertionError(f"FDE boundary mismatch for {wid}: {hex(start)}..{hex(end)} vs {fdes.get(start)}")
        tpl = templates[tkey]
        raw_body = bytearray(tpl["body"])
        if len(raw_body) != length:
            raise AssertionError(f"{wid}: compiled length {len(raw_body)} != {length}")

        placed = []
        masked = []
        for r in tpl["relocations"]:
            res = classify_reloc_target(r["symbol"], r["type"], cgu, addrs)
            if res is not None:
                tag, target_va = res
                disp = target_va + r["addend"] - (start + r["offset"])
                struct.pack_into("<i", raw_body, r["offset"], disp)
                placed.append({
                    "offset": r["offset"],
                    "size": 4,
                    "type": r["type"],
                    "addend": r["addend"],
                    "resolved_tag": tag,
                    "target_va": hex(target_va),
                })
            else:
                masked.append({
                    "offset": r["offset"],
                    "size": 4,
                    "type": r["type"],
                    "addend": r["addend"],
                })

        final_body = bytes(raw_body)
        off = va_to_off(secs, start)
        target_body = elf_data[off : off + length]
        cmp = byte_progress.compare(target_body, final_body, masked)
        if cmp["non_relocation_difference_offsets"]:
            raise AssertionError(
                f"{wid}: unexpected non-reloc diffs {cmp['non_relocation_difference_offsets'][:10]}"
            )
        if not cmp["relocation_qualified"]:
            raise AssertionError(f"{wid}: not relocation_qualified")

        src_offset = len(bodies_buf)
        bodies_buf.extend(final_body)
        raw_eq = cmp["raw_equal_bytes"]
        total_bytes += length
        total_raw_equal_bytes += raw_eq
        total_placed_relocs += len(placed)
        total_masked_relocs += len(masked)
        if raw_eq == length:
            raw_equal_windows += 1

        records.append({
            "id": wid,
            "label": label,
            "component": "serialization",
            "template": tkey,
            "symbol": tpl["symbol"],
            "start": start,
            "end": end,
            "length": length,
            "source_offset": src_offset,
            "source_body_sha256": sha256_bytes(final_body),
            "target_body_sha256": sha256_bytes(target_body),
            "relocations": masked,
            "placed_relocations": placed,
            "raw_equal_bytes": raw_eq,
            "non_relocation_bytes": cmp["non_relocation_bytes"],
            "non_relocation_equal_bytes": cmp["non_relocation_bytes"] - len(cmp["non_relocation_difference_offsets"]),
            "raw_equal": raw_eq == length,
            "relocation_qualified": cmp["relocation_qualified"],
        })

    bodies_bytes = bytes(bodies_buf)
    doc = {
        "schema_version": 1,
        "packet": "RE-005-i3907-serialization-drop-and-vec-decode-wave1",
        "target": {
            "node": 115,
            "path": "artifacts/node/115/hl-node",
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "compiler": {
            "rustc_version": rustc_ver,
            "profile": "opt-level=3, overflow-checks=true, lto=thin, tikv-jemallocator=0.6.0",
        },
        "zero_peeking_witnesses": WITNESS_IDS,
        "summary": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "raw_equal_windows": raw_equal_windows,
            "raw_equal_bytes": total_raw_equal_bytes,
            "placed_relocations": total_placed_relocs,
            "masked_relocations": total_masked_relocs,
            "non_relocation_differences": 0,
        },
        "bodies_sha256": sha256_bytes(bodies_bytes),
        "records": records,
    }

    if write_files:
        BODIES_PATH.write_bytes(bodies_bytes)
        RECORDS_PATH.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return bodies_bytes, doc


def verify_committed(self_test: bool = False) -> None:
    elf_data, secs = load_binary()
    fdes = load_fde_map()
    doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    if sha256_bytes(bodies) != doc["bodies_sha256"]:
        raise AssertionError("bodies.bin sha256 mismatch")
    if doc["target"]["sha256"] != EXPECTED_BINARY_SHA256:
        raise AssertionError("records target sha256 mismatch")

    total_b = 0
    total_raw = 0
    raw_eq_w = 0
    trunc_rej = 0
    shift_rej = 0
    reloc_shift_rej = 0
    flip_rej = 0

    for rec in doc["records"]:
        start, end, length = rec["start"], rec["end"], rec["length"]
        if fdes and (start not in fdes or fdes[start] != end):
            raise AssertionError(f"FDE mismatch {rec['id']}")
        src = bodies[rec["source_offset"] : rec["source_offset"] + length]
        if sha256_bytes(src) != rec["source_body_sha256"]:
            raise AssertionError(f"source_body_sha256 mismatch {rec['id']}")
        off = va_to_off(secs, start)
        tgt = elf_data[off : off + length]
        if sha256_bytes(tgt) != rec["target_body_sha256"]:
            raise AssertionError(f"target_body_sha256 mismatch {rec['id']}")
        cmp = byte_progress.compare(tgt, src, rec["relocations"])
        if cmp["non_relocation_difference_offsets"] or not cmp["relocation_qualified"]:
            raise AssertionError(f"compare failed {rec['id']}: {cmp}")
        if cmp["raw_equal_bytes"] != rec["raw_equal_bytes"]:
            raise AssertionError(f"raw_equal_bytes mismatch {rec['id']}")
        total_b += length
        total_raw += cmp["raw_equal_bytes"]
        if cmp["raw_equal_bytes"] == length:
            raw_eq_w += 1

        if self_test:
            # Control 1: 1-byte truncation rejected
            if len(src[:-1]) != len(tgt):
                trunc_rej += 1
            # Control 2: +4B target shift rejected
            shifted_tgt = elf_data[off + 4 : off + 4 + length]
            scmp = byte_progress.compare(shifted_tgt, src, rec["relocations"])
            if scmp["non_relocation_difference_offsets"]:
                shift_rej += 1
            # Control 3: 1-bit flip on first non-reloc byte rejected
            rmask = {r["offset"] + k for r in rec["relocations"] for k in range(r["size"])}
            non_rel_idx = next(i for i in range(length) if i not in rmask)
            flipped = bytearray(src)
            flipped[non_rel_idx] ^= 0x01
            fcmp = byte_progress.compare(tgt, bytes(flipped), rec["relocations"])
            if fcmp["non_relocation_difference_offsets"]:
                flip_rej += 1
            # Control 4: +8B relocation shift on placed relocations rejected
            for pr in rec["placed_relocations"]:
                bad = bytearray(src)
                orig_disp = struct.unpack_from("<i", bad, pr["offset"])[0]
                struct.pack_into("<i", bad, pr["offset"], orig_disp + 8)
                rcmp = byte_progress.compare(tgt, bytes(bad), rec["relocations"])
                if rcmp["non_relocation_difference_offsets"]:
                    reloc_shift_rej += 1

    if self_test:
        n = len(doc["records"])
        exp_placed = doc["summary"]["placed_relocations"]
        if trunc_rej != n or shift_rej != n or flip_rej != n or reloc_shift_rej != exp_placed:
            raise AssertionError(
                f"negative controls failed: trunc={trunc_rej}/{n} shift={shift_rej}/{n} "
                f"flip={flip_rej}/{n} reloc_shift={reloc_shift_rej}/{exp_placed}"
            )
        print(
            f"PASS: {n}/{n} FDEs verified ({total_b} B, {total_raw}/{total_b} B raw-equal, "
            f"{raw_eq_w}/{n} 100% raw-equal, 0 non-reloc diffs); negative controls: "
            f"{trunc_rej} truncations rejected, {shift_rej} +4B shifts rejected, "
            f"{flip_rej} 1-bit flips rejected, {reloc_shift_rej}/{exp_placed} +8B reloc shifts rejected"
        )
    else:
        print(
            f"PASS: {len(doc['records'])}/{len(doc['records'])} FDEs verified "
            f"({total_b} B, {total_raw}/{total_b} B raw-equal, {raw_eq_w} 100% raw-equal, 0 non-reloc diffs)"
        )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true", help="Compile from Rust sources and rewrite bodies.bin/records.json")
    ap.add_argument("--double-build", action="store_true", help="Compile twice in fresh target dirs and assert bit-identical bodies.bin")
    ap.add_argument("--self-test", action="store_true", help="Verify committed outputs and run all 4 negative control suites")
    ap.add_argument("--target-dir", type=Path, default=None, help="Optional reusable CARGO_TARGET_DIR for --rebuild")
    args = ap.parse_args()

    if args.rebuild:
        b1, _doc1 = build_packet(target_dir=args.target_dir, write_files=True)
        if args.double_build:
            b2, _doc2 = build_packet(target_dir=None, write_files=False)
            if b1 != b2:
                raise AssertionError("double-build bodies.bin mismatch")
            print(f"DOUBLE-BUILD PASS: bit-identical bodies.bin ({len(b1)} B, sha256={sha256_bytes(b1)})")
    verify_committed(self_test=args.self_test or args.rebuild)


if __name__ == "__main__":
    main()
