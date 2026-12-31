#!/usr/bin/env python3
"""RE-010 #3924: 68 timed and recording action-dispatch entry wrappers (Wave 2), node #115.

Matches 34 additional action pairs x 2 copies (timed + recording) = 68 FDEs (146,306 B)
at 100.0% non-relocation byte equality and 100.0% explicit relocation target binding
using offline rustc 1.95.0 ThinLTO with the locked harness.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research" / "work-items"
W1_DIR = ITEMS / "RE-010-node115-timed-recording-account-wrappers-wave1"
ENTRIES = ITEMS / "RE-010-node115-action-entry-inventory" / "entries.tsv"
REBUILT = HERE / "rebuilt.hex"
RECORDS = HERE / "records.json"
OFFLINE_LOG = HERE / "offline.log"
MANIFEST = HERE / "MANIFEST.sha256"

sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402


def P(name: str) -> Path:
    return ITEMS / f"RE-010-node115-{name}"


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_entries() -> dict[tuple[str, int], dict]:
    out = {}
    with ENTRIES.open() as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            out[(row["copy"], int(row["index"]))] = {
                "variant": row["variant"],
                "wrapper": int(row["wrapper_va"], 16),
                "size": int(row["wrapper_bytes"]),
                "handler": 0 if row["handler_va"] == "-" else int(row["handler_va"], 16),
            }
    return out


BASE_FLAGS = [
    "--crate-type=bin",
    "--edition=2021",
    "--emit=obj",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=16",
    "-Clto=thin",
]
TD0 = ["-Cllvm-args=-tail-dup-placement-threshold=0"]
MS_TD0 = [
    "-Cllvm-args=--machine-sink-split-probability-threshold=100",
    "-Cllvm-args=-tail-dup-placement-threshold=0",
]
LLD_FLAGS = [
    "-Cno-prepopulate-passes",
    "-Cpasses=function(memcpyopt),thinlto-pre-link<O3>",
    "-Cllvm-args=--likely-branch-weight=3",
    "-Cllvm-args=--unlikely-branch-weight=2",
    "-Ccodegen-units=16",
    "-Clinker-plugin-lto",
    "--emit=obj",
]

# Shared #115 helpers / GOT slots / Locations bound strictly per copy.
SHARED_HELPERS_COMMON = {
    "binary_search_by": 0x57F8FF0,
    "6check117h": 0x5551140,
    "10dying_next17h": 0x51E4C80,
    "10insert_key17h": 0x51D26B0,
    "4hash17h": 0x4717440,
    "12get_index_of17h": 0x3ED25B0,
    "4drop17h": 0x524D480,
    "_Unwind_Resume": 0x63F0A50,
    "18panic_bounds_check": 0x64DF620,
    "16panic_in_cleanup": 0x64DF4C0,
    "memcmp": 0x64DFB50,
    "memcpy": 0x64DF508,
    "_rjem_malloc": 0x64DF480,
    "12handle_error": 0x64DF498,
    "18handle_alloc_error": 0x64DF498,
    "__rust_no_alloc_shim_is_unstable_v2": 0x64DF4B8,
    "17capacity_overflow": 0x64DF5C8,
    "20slice_end_index_len": 0x64DF600,
    "11panic_const": 0x64DF580,
    "13unwrap_failed": 0x64DF830,
    "9from_iter17h": 0x451E890,
    "13release_error17h": 0x44E0810,
    "13clone_subtree17h": 0x523BDA0,
    "10clone_vote17h": 0x542DDB0,
    "6status17h": 0x4DD8960,
}

# Exact per-(copy, action_index) non-shared target bindings: list of (symbol_substring, expected_va).
# Every single relocation in every single wrapper must match either SHARED_HELPERS_COMMON,
# check2 (timed=0x5551540 / recording=0x5551920), anon Location (0x6493b30 / 0x64a3eb8),
# or one of these exact per-(copy, index) entries.
ACTION_BINDINGS: dict[tuple[str, int], dict[str, int]] = {
    ("timed", 12): {"13choose_scalar17h": 0x50FBA80, "6modify17h": 0x555D440},
    ("recording", 12): {"13choose_scalar17h": 0x50F9720, "6modify17h": 0x555F0D0},
    ("timed", 14): {"6orders17h": 0x50FA0D0, "8sink_val17h": 0x59D68F0},
    ("recording", 14): {"6orders17h": 0x50F9E10, "8sink_val17h": 0x59D6660},
    ("timed", 15): {"8boundary8register17h": 0x64E6A38},
    ("recording", 15): {"8boundary8register17h": 0x64E6A38},
    ("timed", 16): {"8boundary3reg17h": 0x64E7868},
    ("recording", 16): {"8boundary3reg17h": 0x64E7868},
    ("timed", 19): {"7display17h": 0x560D850},
    ("recording", 19): {"7display17h": 0x560D4F0},
    ("timed", 20): {"4vote17h": 0x54CD440},
    ("recording", 20): {"4vote17h": 0x54CCEF0},
    ("timed", 22): {"6stream17h": 0x54CCC20},
    ("recording", 22): {"6stream17h": 0x54CC950},
    ("timed", 23): {"6status17h": 0x4DD8960},
    ("recording", 23): {"6status17h": 0x4DD8960},
    ("timed", 26): {"8boundary8referrer17h": 0x64E50B0},
    ("recording", 26): {"8boundary8referrer17h": 0x64E50B0},
    ("timed", 29): {"token": 0x64E50F8, "8inner_2917h": 0x59D99D0},
    ("recording", 29): {"token": 0x64E50F8, "8inner_2917h": 0x59D97F0},
    ("timed", 30): {"8boundary6signed17h": 0x64E6D50},
    ("recording", 30): {"8boundary6signed17h": 0x64E6D50},
    ("timed", 31): {"8boundary3sub17h": 0x64E6A58},
    ("recording", 31): {"8boundary3sub17h": 0x64E6A58},
    ("timed", 33): {"10sink_value17h": 0x534AEF0},
    ("recording", 33): {"10sink_value17h": 0x534ACF0},
    ("timed", 35): {"13choose_scalar17h": 0x50FBA80, "8resolver6market17h": 0x64E5B38, "6cancel17h": 0x556EB10},
    ("recording", 35): {"13choose_scalar17h": 0x50F9720, "8resolver6market17h": 0x64E5B38, "6cancel17h": 0x556E360},
    ("timed", 38): {"13choose_scalar17h": 0x50FBA80, "8sink_val17h": 0x51533E0},
    ("recording", 38): {"13choose_scalar17h": 0x50F9720, "8sink_val17h": 0x5153140},
    ("timed", 40): {"8send_usd17h": 0x59D7B80},
    ("recording", 40): {"8send_usd17h": 0x59D7D80},
    ("timed", 41): {"8boundary4sign17h": 0x64E6A70},
    ("recording", 41): {"8boundary4sign17h": 0x64E6A70},
    ("timed", 46): {"8boundary4vote17h": 0x64E6DD0},
    ("recording", 46): {"8boundary4vote17h": 0x64E6DD0},
    ("timed", 50): {"8boundary4vote17h": 0x64E5BC0},
    ("recording", 50): {"8boundary4vote17h": 0x64E5BC0},
    ("timed", 56): {"4bole17h": 0x560A550},
    ("recording", 56): {"4bole17h": 0x560ADA0},
    ("timed", 57): {"13send_sys_spot17h": 0x5869130},
    ("recording", 57): {"13send_sys_spot17h": 0x5868EC0},
    ("timed", 58): {"6deploy17h": 0x55CE1C0},
    ("recording", 58): {"6deploy17h": 0x55CE720},
    ("timed", 60): {"8boundary6member17h": 0x64E7738, "8boundary4jail17h": 0x64E7740},
    ("recording", 60): {"8boundary6member17h": 0x64E7738, "8boundary4jail17h": 0x64E7740},
    ("timed", 63): {"8boundary4lock17h": 0x64E7870},
    ("recording", 63): {"8boundary4lock17h": 0x64E7870},
    ("timed", 67): {"8finalize17h": 0x55C6460},
    ("recording", 67): {"8finalize17h": 0x55C6D50},
    ("timed", 68): {"6choose17h": 0x5256BD0, "8sink_val17h": 0x52563E0},
    ("recording", 68): {"6choose17h": 0x52564E0, "8sink_val17h": 0x52562E0},
    ("timed", 69): {"9selectors17h": 0x557DD70, "10send_named17h": 0x59DA7B0},
    ("recording", 69): {"9selectors17h": 0x557DBC0, "10send_named17h": 0x59DA5E0},
    ("timed", 70): {"7approve17h": 0x55F43A0},
    ("recording", 70): {"7approve17h": 0x55F4580},
    ("timed", 71): {"8transfer17h": 0x55772D0},
    ("recording", 71): {"8transfer17h": 0x55770E0},
    ("timed", 75): {"6choose17h": 0x58C1900, "9evm_guard17h": 0x58C17E0},
    ("recording", 75): {"6choose17h": 0x58C1AC0, "9evm_guard17h": 0x58C1870},
    ("timed", 81): {"9selectors17h": 0x557DD70, "10send_agent17h": 0x5576C90},
    ("recording", 81): {"9selectors17h": 0x557DBC0, "10send_agent17h": 0x5576840},
    ("timed", 82): {"dex": 0x64E6A68, "8inner_8217h": 0x5349B70},
    ("recording", 82): {"dex": 0x64E6A68, "8inner_8217h": 0x5349C80},
    ("timed", 89): {"13choose_scalar17h": 0x50FBA80, "8sink_val17h": 0x514A080},
    ("recording", 89): {"13choose_scalar17h": 0x50F9720, "8sink_val17h": 0x514AC50},
    ("timed", 90): {"14outcome_deploy17h": 0x4FE9D90},
    ("recording", 90): {"14outcome_deploy17h": 0x4FEA170},
}


def insert_mod(src: str) -> str:
    if "mod other;" in src:
        return src.replace("mod other;", "mod other;\nmod res_mod;", 1)
    lines = src.splitlines(True)
    i = 0
    while i < len(lines) and (lines[i].startswith("//!") or lines[i].startswith("#![") or lines[i].strip() == ""):
        i += 1
    return "".join(lines[:i]) + "mod res_mod;\n" + "".join(lines[i:])


def shift_exchange(src: str, shift: int) -> tuple[str, int]:
    src = insert_mod(src)
    src = src.replace("use std::collections::BTreeSet;", "use std::collections::{BTreeMap, BTreeSet};", 1)
    if "pub _pad0: [u8; 0xb78]," in src:
        src = src.replace(
            "pub _pad0: [u8; 0xb78],",
            f"pub _pad_pre: [u8; 0xa18 + {shift:#x}],\n    pub map: res_mod::Map,\n    pub _pad0: [u8; 0xb78 - 0xa18 - core::mem::size_of::<res_mod::Map>()],",
            1,
        )
        src = src.replace(
            "_pad0: [0; 0xb78],",
            f"_pad_pre: [0; 0xa18 + {shift:#x}], map: res_mod::Map::Large(std::collections::BTreeMap::new()), _pad0: [0; 0xb78 - 0xa18 - core::mem::size_of::<res_mod::Map>()],",
            1,
        )
    elif "_pad_tokens: [u8; 0x7d0 - 0xc0]," in src:
        src = src.replace("_pad_tokens: [u8; 0x7d0 - 0xc0],", f"_pad_tokens: [u8; 0x7d0 + {shift:#x} - 0xc0],", 1)
        src = src.replace("_pad_tokens: [0; 0x7d0 - 0xc0],", f"_pad_tokens: [0; 0x7d0 + {shift:#x} - 0xc0],", 1)
        src = src.replace(
            "_pad_dex: [u8; 0xb78 - 0x7d8],",
            "_pad_dex: [u8; 0xa18 - 0x7d8],\n    pub map: res_mod::Map,\n    pub _pad_map: [u8; 0xb78 - 0xa18 - core::mem::size_of::<res_mod::Map>()],",
            1,
        )
        src = src.replace(
            "_pad_dex: [0; 0xb78 - 0x7d8],",
            "_pad_dex: [0; 0xa18 - 0x7d8], map: res_mod::Map::Large(std::collections::BTreeMap::new()), _pad_map: [0; 0xb78 - 0xa18 - core::mem::size_of::<res_mod::Map>()],",
            1,
        )
    elif "pub _b: [u8; 0x7c0 - 0xa0]," in src:
        src = src.replace("pub _b: [u8; 0x7c0 - 0xa0],", f"pub _b: [u8; 0x7c0 + {shift:#x} - 0xa0],", 1)
        src = src.replace("_b: [0; 0x7c0 - 0xa0],", f"_b: [0; 0x7c0 + {shift:#x} - 0xa0],", 1)
        src = src.replace(
            "pub _c: [u8; 0xb78 - 0x7d0],",
            "pub _c: [u8; 0xa18 - 0x7d0],\n    pub map: res_mod::Map,\n    pub _c2: [u8; 0xb78 - 0xa18 - core::mem::size_of::<res_mod::Map>()],",
            1,
        )
        src = src.replace(
            "_c: [0; 0xb78 - 0x7d0],",
            "_c: [0; 0xa18 - 0x7d0], map: res_mod::Map::Large(std::collections::BTreeMap::new()), _c2: [0; 0xb78 - 0xa18 - core::mem::size_of::<res_mod::Map>()],",
            1,
        )
    else:
        src, n1 = re.subn(
            r"(\w+): \[u8; 0xb78 - (0x[0-9a-f]+)\],",
            rf"\1: [u8; 0xa18 + {shift:#x} - \2],\n    pub map: res_mod::Map,\n    pub _pad_map: [u8; 0xb78 - 0xa18 - core::mem::size_of::<res_mod::Map>()],",
            src,
            count=1,
        )
        src, n2 = re.subn(
            r"(\w+): \[0; 0xb78 - (0x[0-9a-f]+)\],",
            rf"\1: [0; 0xa18 + {shift:#x} - \2], map: res_mod::Map::Large(std::collections::BTreeMap::new()), _pad_map: [0; 0xb78 - 0xa18 - core::mem::size_of::<res_mod::Map>()],",
            src,
            count=1,
        )
        if n1 != 1 or n2 != 1:
            raise ValueError(f"Exchange padding rewrite failed: n1={n1}, n2={n2}")
    if shift:
        src = re.sub(r"(?<!- )0x7d8", f"(0x7d8 + {shift:#x})", src)
        for off_s in (
            "0x7c0", "0x7d0", "0xa18", "0xb78", "0xb9a", "0xdb8",
            "0x37d9", "0x3ca0", "0x3f08", "0x3ff8", "0x40a0", "0x42ac", "0x42ad",
        ):
            src = src.replace(f"== {off_s}", f"== {off_s} + {shift:#x}")
    ao_def = (
        "#[inline(always)]\n"
        "fn alias_override(ex: &Exchange, user: &User) -> Option<User> {\n"
        "    res_mod::resolve(&ex.map, &user.0).map(User)\n"
        "}"
    )
    src, n3 = re.subn(r"#\[inline\(never\)\]\nfn alias_override\(.*?\n\}", lambda _: ao_def, src, count=1, flags=re.S)
    return src, n3


def extract_objects(evm, td: Path, targets: list[tuple[str, int]], glob_pat: str = "*.rcgu.o") -> dict[int, tuple[str, bytes, list[dict]]]:
    objs = [evm.d.Object(p.read_bytes()) for p in sorted(td.glob(glob_pat))]
    found = {}
    for sym_sub, idx in targets:
        matches = [(o, f) for o in objs for f in o.functions if sym_sub in f[0] and (".text." + f[0]) in o.data]
        if len(matches) != 1:
            raise ValueError(f"expected 1 symbol matching {sym_sub} for idx {idx}, got {[f[0] for _, f in matches]}")
        o, (sym, sidx, val, sz) = matches[0]
        sec = ".text." + sym
        body = o.data[sec]
        if val != 0 or sz != len(body) or o.sections[sidx]["name"] != sec:
            raise ValueError(f"unexpected section layout for {sym}")
        rels = [
            {"offset": off, "width": 4, "kind": kind, "addend": add, "symbol": rsym}
            for off, kind, rsym, add in o.relocations(sec)
        ]
        found[idx] = (sym, body, rels)
    return found


def verify_wrapper(
    img: X.Image,
    copy: str,
    group_name: str,
    idx: int,
    ent: dict,
    sym: str,
    body: bytes,
    rels: list[dict],
    action_bindings: dict[str, int],
) -> dict:
    start = ent["wrapper"]
    fde_s, fde_e = img.exact_fde(start)
    if fde_s != start or fde_e - fde_s != ent["size"]:
        raise ValueError(f"FDE mismatch for {copy} idx {idx} {start:#x}")
    target = bytes(img.blob[img.offset(fde_s) : img.offset(fde_e)])
    if len(body) != len(target):
        raise ValueError(f"size mismatch for {copy} idx {idx} {start:#x}: src {len(body)} != tgt {len(target)}")

    rel_map = img.relative()
    check2_exp = 0x5551540 if copy == "timed" else 0x5551920
    rmask: set[int] = set()
    bound = []
    seen_action_keys: set[str] = set()

    for r in rels:
        off, width, kind, rsym = r["offset"], r["width"], r["kind"], r["symbol"]
        for b in range(off, off + width):
            rmask.add(b)
        disp = struct.unpack_from("<i", img.blob, img.offset(start + off))[0]
        tva = start + off + 4 + disp

        matched = False
        if "6check217h" in rsym:
            if tva != check2_exp:
                raise ValueError(f"check2 mismatch for {copy} idx {idx}: {tva:#x} != {check2_exp:#x}")
            matched = True
        elif "anon." in rsym:
            if tva not in (0x6493B30, 0x64A3EB8):
                raise ValueError(f"unexpected anon target {tva:#x} in {copy} idx {idx}")
            matched = True
        else:
            for akey, ava in action_bindings.items():
                if (akey in ("token", "dex") and rsym == akey) or (akey not in ("token", "dex") and akey in rsym):
                    if tva != ava:
                        raise ValueError(
                            f"action binding {akey} mismatch for {copy} idx {idx} ({ent['variant']}) "
                            f"at {start:#x}+{off:#x}: actual {tva:#x} != expected {ava:#x}"
                        )
                    seen_action_keys.add(akey)
                    matched = True
                    break
            if not matched:
                for hkey, hva in SHARED_HELPERS_COMMON.items():
                    if hkey in rsym:
                        if tva != hva:
                            raise ValueError(
                                f"helper {hkey} mismatch for {copy} idx {idx} at {start:#x}+{off:#x}: "
                                f"actual {tva:#x} != expected {hva:#x}"
                            )
                        matched = True
                        break
        if not matched:
            raise ValueError(f"unclassified relocation {rsym} -> {tva:#x} in {copy} idx {idx}")

        rec_r = {
            "offset": off,
            "width": width,
            "kind": kind,
            "addend": r["addend"],
            "symbol": rsym,
            "target_va": tva,
        }
        if tva in rel_map:
            rec_r["got_target_va"] = rel_map[tva]
        bound.append(rec_r)

    missing_keys = set(action_bindings) - seen_action_keys
    if missing_keys:
        raise ValueError(f"missing expected action relocations {sorted(missing_keys)} for {copy} idx {idx}")

    nonrel = [i for i in range(len(target)) if i not in rmask]
    mism = [i for i in nonrel if body[i] != target[i]]
    if mism:
        raise ValueError(f"non-reloc mismatch for {copy} idx {idx} {start:#x}: {len(mism)} bytes, first={mism[:8]}")

    return {
        "id": f"node115-fp-action-dispatch-{copy}-wrapper-{idx:02d}-{start:x}",
        "label": f"Action dispatch {copy} wrapper [{idx}:{ent['variant']}] at {start:#x}",
        "copy": copy,
        "index": idx,
        "variant": ent["variant"],
        "build_group": group_name,
        "symbol": sym,
        "start": fde_s,
        "end": fde_e,
        "size": len(target),
        "target_body_sha256": sha256_bytes(target),
        "source_body_sha256": sha256_bytes(body),
        "raw_equal_bytes": sum(a == b for a, b in zip(body, target)),
        "non_reloc_equal_bytes": len(nonrel),
        "non_reloc_total_bytes": len(nonrel),
        "relocations": bound,
    }


def build_all(img: X.Image) -> tuple[bytes, dict, list[str]]:
    w1 = load_mod("w1_base", W1_DIR / "verify.py")
    evm = load_mod("evm_base", w1.EVM_DIR / "verify.py")
    deps, eq_rlib, im_rlib = w1.ensure_deps(evm)
    jem_rlib, = deps.glob("libtikv_jemallocator-*.rlib")
    entries = load_entries()
    base_main = (P("account-wrappers") / "main.rs").read_bytes()
    other_rs = w1.OTHER_RS
    res_mod_rs = w1.RES_MOD_RS
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"

    fh = load_mod("fh_base", P("fallible-handlers") / "verify.py")
    sbl = load_mod("sbl_base", P("system-bole-layout") / "verify.py")
    sp = load_mod("sp_base", P("spot-send-admission") / "verify.py")
    hp = load_mod("hp_base", P("hip3-admission") / "verify.py")

    def b_aw(extra):
        def fn(td: Path, shift: int):
            (td / "res_mod.rs").write_text(res_mod_rs)
            (td / "main.rs").write_text(w1.make_source(shift))
            shutil.copy(other_rs, td / "other.rs")
            subprocess.run(
                ["rustc", "+1.95.0", *BASE_FLAGS, *extra, "-L", f"dependency={deps}",
                 "--extern", f"eq_lib={eq_rlib}", "--extern", f"indexmap={im_rlib}", "main.rs"],
                cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        return fn

    def b_fallible(td: Path, shift: int):
        for k, v in fh.inputs().items():
            (td / k).write_bytes(v)
        shutil.copy(other_rs, td / "other.rs")
        (td / "res_mod.rs").write_text(res_mod_rs)
        src, n = shift_exchange((td / "main.rs").read_text(), shift)
        if n != 1:
            raise ValueError("fallible alias_override replace failed")
        (td / "main.rs").write_text(src)
        subprocess.run(["rustc", "+1.95.0", *fh.INNER], cwd=td, check=True)
        subprocess.run(
            ["rustc", "+1.95.0", *BASE_FLAGS, *TD0, "-L", f"dependency={deps}",
             "--extern", "inner=libinner.rlib", "--extern", f"eq_lib={eq_rlib}",
             "--extern", f"indexmap={im_rlib}", "--extern", f"tikv_jemallocator={jem_rlib}", "main.rs"],
            cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    def b_sbl(td: Path, shift: int):
        for k, v in sbl.inputs().items():
            (td / k).write_bytes(v)
        shutil.copy(other_rs, td / "other.rs")
        (td / "res_mod.rs").write_text(res_mod_rs)
        src, n = shift_exchange((td / "main.rs").read_text(), shift)
        if n != 1:
            raise ValueError("sbl alias_override replace failed")
        (td / "main.rs").write_text(src)
        subprocess.run(
            ["rustc", "+1.95.0", *BASE_FLAGS, *TD0, "-L", f"dependency={deps}",
             "--extern", f"eq_lib={eq_rlib}", "--extern", f"indexmap={im_rlib}",
             "--extern", f"tikv_jemallocator={jem_rlib}", "main.rs"],
            cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    def b_sat(td: Path, shift: int):
        sdir = P("signer-and-transfer-handlers")
        shutil.copy(other_rs, td / "other.rs")
        (td / "res_mod.rs").write_text(res_mod_rs)
        src, n = shift_exchange((sdir / "main.rs").read_text(), shift)
        if n != 1:
            raise ValueError("sat alias_override replace failed")
        (td / "main.rs").write_text(src)
        subprocess.run(
            ["rustc", "+1.95.0", "-O", "--edition=2021", "-Coverflow-checks=yes",
             "--crate-type=lib", str(sdir / "rates.rs"), "-o", "librates.rlib"],
            cwd=td, check=True,
        )
        subprocess.run(
            ["rustc", "+1.95.0", *BASE_FLAGS, *TD0, "-L", f"dependency={deps}",
             "--extern", "rates=librates.rlib", "--extern", f"eq_lib={eq_rlib}",
             "--extern", f"indexmap={im_rlib}", "--extern", f"tikv_jemallocator={jem_rlib}", "main.rs"],
            cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    def b_spot(td: Path, shift: int):
        for k, v in sp.inputs().items():
            (td / k).write_bytes(v)
        (td / "res_mod.rs").write_text(res_mod_rs)
        src, n = shift_exchange((td / "main.rs").read_text(), shift)
        if n != 1:
            raise ValueError("spot alias_override replace failed")
        (td / "main.rs").write_text(src)
        subprocess.run(
            ["rustc", "+1.95.0", *sp.FLAGS, *TD0, "-L", f"dependency={deps}",
             "--extern", f"eq_lib={eq_rlib}", "--extern", f"indexmap={im_rlib}",
             "--extern", f"tikv_jemallocator={jem_rlib}", "main.rs"],
            cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    def b_hip3(td: Path, shift: int):
        for k, v in hp.inputs().items():
            (td / k).write_bytes(v)
        (td / "res_mod.rs").write_text(res_mod_rs)
        src, _ = shift_exchange((td / "main.rs").read_text(), shift)
        (td / "main.rs").write_text(src)
        adm = (td / "admission.rs").read_text()
        adm, n = re.subn(
            r"#\[inline\(never\)\]\s*fn alias_override\(ex: &Exchange, user: &User\) -> Option<User> \{[^}]+\}",
            "#[inline(always)]\nfn alias_override(ex: &Exchange, user: &User) -> Option<User> {\n    res_mod::resolve(&ex.map, &user.0).map(User)\n}",
            adm,
            count=1,
        )
        if n != 1:
            raise ValueError("hip3 admission.rs alias_override replace failed")
        (td / "admission.rs").write_text(adm)
        subprocess.run(
            ["rustc", "+1.95.0", *hp.FLAGS, *TD0, "-L", f"dependency={deps}",
             "--extern", f"eq_lib={eq_rlib}", "--extern", f"indexmap={im_rlib}",
             "--extern", f"tikv_jemallocator={jem_rlib}", "main.rs"],
            cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    def b_patched(bnd: Path, patches: list[tuple[str, Path]], extra: list[str], use_lld: bool = False, lld_extra: tuple[str, ...] = ()):
        def fn(td: Path, shift: int):
            (td / "main.rs").write_bytes(base_main)
            (td / "boundary.rs").write_bytes(bnd.read_bytes())
            shutil.copy(other_rs, td / "other.rs")
            for target_f, pp in patches:
                subprocess.run(["patch", "-s", "--fuzz=0", target_f], cwd=td, input=pp.read_bytes(), check=True)
            src, n = shift_exchange((td / "main.rs").read_text(), shift)
            if n != 1:
                raise ValueError("patched alias_override replace failed")
            (td / "main.rs").write_text(src)
            (td / "res_mod.rs").write_text(res_mod_rs)
            subprocess.run(
                ["rustc", "+1.95.0", "-O", "--edition=2021", "-Coverflow-checks=yes", "--crate-type=lib", "boundary.rs"],
                cwd=td, check=True,
            )
            if not use_lld:
                subprocess.run(
                    ["rustc", "+1.95.0", *BASE_FLAGS, *extra, "-L", f"dependency={deps}",
                     "--extern", "boundary=libboundary.rlib", "--extern", f"eq_lib={eq_rlib}",
                     "--extern", f"indexmap={im_rlib}", "--extern", f"tikv_jemallocator={jem_rlib}", "main.rs"],
                    cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            else:
                subprocess.run(
                    ["rustc", "+1.95.0", "-O", "--edition=2021", "-Coverflow-checks=yes", *LLD_FLAGS,
                     "-L", f"dependency={deps}", "--extern", "boundary=libboundary.rlib",
                     "--extern", f"eq_lib={eq_rlib}", "--extern", f"indexmap={im_rlib}",
                     "--extern", f"tikv_jemallocator={jem_rlib}", "main.rs"],
                    cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                inputs = sorted(td.glob("main.main.*.rcgu.o"))
                subprocess.run(
                    [str(lld), "-flavor", "gnu", "-r", "--lto-O3", "--thinlto-jobs=3", "--save-temps",
                     *lld_extra, *[str(x) for x in inputs], "-o", "full.o"],
                    cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
        return fn

    def b_single(patch_pkt: str):
        def fn(td: Path, shift: int):
            shutil.copy(other_rs, td / "other.rs")
            (td / "main.rs").write_bytes((P("single-order-handlers") / "main.rs").read_bytes())
            subprocess.run(["patch", "-s", "--fuzz=0", "main.rs"], cwd=td, input=(P(patch_pkt) / "caller.patch").read_bytes(), check=True)
            src, n = shift_exchange((td / "main.rs").read_text(), shift)
            if n != 1:
                raise ValueError("single alias_override replace failed")
            (td / "main.rs").write_text(src)
            (td / "res_mod.rs").write_text(res_mod_rs)
            subprocess.run(
                ["rustc", "+1.95.0", "-O", "--edition=2021", "-Coverflow-checks=yes", "--crate-type=lib",
                 str(P("single-order-handlers") / "resolver.rs"), "-o", "libresolver.rlib"],
                cwd=td, check=True,
            )
            subprocess.run(
                ["rustc", "+1.95.0", *BASE_FLAGS, "-L", f"dependency={deps}",
                 "--extern", f"eq_lib={eq_rlib}", "--extern", f"indexmap={im_rlib}",
                 "--extern", f"tikv_jemallocator={jem_rlib}", "--extern", "resolver=libresolver.rlib", "main.rs"],
                cwd=td, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        return fn

    vd_bnd = P("validator-dispatch") / "boundary.rs"
    vd_p = ("main.rs", P("validator-dispatch") / "handlers.patch")
    uss_p = [
        ("main.rs", P("usd-system-spot-wrappers") / "handlers.patch"),
        ("boundary.rs", P("usd-system-spot-wrappers") / "boundary.patch"),
    ]

    groups = [
        ("aw-33", b_aw([]), [("e2b_value17h", 33)], "*.rcgu.o"),
        ("aw-90", b_aw(TD0), [("e2b_deploy17h", 90)], "*.rcgu.o"),
        ("fallible", b_fallible, [("route_14", 14), ("route_38", 38), ("route_68", 68), ("route_75", 75), ("route_89", 89)], "*.rcgu.o"),
        ("sbl-evm", b_sbl, [("route_56", 56), ("route_58", 58), ("route_67", 67)], "*.rcgu.o"),
        ("signer-xfer", b_sat, [("route_70", 70)], "*.rcgu.o"),
        ("spot-send", b_spot, [("route_29", 29)], "*.rcgu.o"),
        ("hip3-adm", b_hip3, [("route_82", 82)], "*.rcgu.o"),
        ("text-handlers", b_patched(P("text-handlers") / "boundary.rs", [("main.rs", P("text-handlers") / "handlers.patch")], []),
         [("e2b_register17h", 15), ("e2b_name17h", 19), ("e2b_referrer17h", 26)], "*.rcgu.o"),
        ("staking-handlers", b_patched(P("staking-handlers") / "boundary.rs", [("main.rs", P("staking-handlers") / "handlers.patch")], []),
         [("e2b_reg17h", 16), ("e2b_sign17h", 41), ("e2b_lock17h", 63)], "*.rcgu.o"),
        ("validator-dispatch", b_patched(vd_bnd, [vd_p], []),
         [("e2b_global_vote17h", 20), ("e2b_stream17h", 22), ("e2b_set_sign17h", 30), ("e2b_set_vote17h", 46)], "*.rcgu.o"),
        ("send-asset", b_patched(vd_bnd, [vd_p, ("main.rs", P("send-asset-wrappers") / "handlers.patch")], TD0),
         [("e2b_send_asset17h", 69), ("e2b_agent_send_asset17h", 81)], "*.rcgu.o"),
        ("validator-status", b_patched(vd_bnd, [vd_p, ("main.rs", P("validator-status") / "status.patch")], []),
         [("e2b_status17h", 23)], "*.rcgu.o"),
        ("sub-account-mod", b_patched(vd_bnd, [vd_p, ("main.rs", P("sub-account-modify") / "modify.patch")], []),
         [("e2b_sub17h", 31)], "*.rcgu.o"),
        ("signer-60", b_patched(vd_bnd, [vd_p, ("main.rs", P("signer-wrapper") / "signer.patch")], MS_TD0),
         [("e2b_jail17h", 60)], "*.rcgu.o"),
        ("gov-vote-50", b_patched(P("governance-handlers") / "boundary.rs",
                                  [("main.rs", P("governance-handlers") / "handlers.patch"),
                                   ("main.rs", P("governance-vote-wrapper") / "vote.patch")], MS_TD0),
         [("e2b_gov17h", 50)], "*.rcgu.o"),
        ("usd-sys-spot", b_patched(vd_bnd, [vd_p, *uss_p], [], use_lld=True, lld_extra=("-mllvm", "-tail-dup-placement-threshold=0")),
         [("e2b_usd17h", 40), ("e2b_sys_spot17h", 57)], "full.o.lto.main.main.*.rcgu.o"),
        ("sys-send-asset", b_patched(vd_bnd, [vd_p, *uss_p,
                                              ("main.rs", P("system-send-asset-wrapper") / "handlers.patch"),
                                              ("boundary.rs", P("system-send-asset-wrapper") / "boundary.patch")], [], use_lld=True),
         [("e2b_system_send17h", 71)], "full.o.lto.main.main.*.rcgu.o"),
        ("modify-12", b_single("modify-wrapper"), [("route_12", 12)], "*.rcgu.o"),
        ("twap-cancel-35", b_single("twap-cancel-wrapper"), [("route_35", 35)], "*.rcgu.o"),
    ]

    blob = bytearray()
    recs = []
    lines = [f"node115 {X.SHA256}"]
    work = ROOT / "work"
    work.mkdir(exist_ok=True)

    for copy, shift in (("timed", 0), ("recording", 0xB70)):
        for gname, builder_fn, targets, glob_pat in groups:
            with tempfile.TemporaryDirectory(dir=work) as td_s:
                td = Path(td_s)
                builder_fn(td, shift)
                compiled = extract_objects(evm, td, targets, glob_pat)
                for _, idx in targets:
                    sym, body, rels = compiled[idx]
                    off = len(blob)
                    blob.extend(body)
                    ent = entries[(copy, idx)]
                    rec = verify_wrapper(img, copy, gname, idx, ent, sym, body, rels, ACTION_BINDINGS[(copy, idx)])
                    rec["source_offset"] = off
                    rec["source_length"] = len(body)
                    recs.append(rec)
                    lines.append(
                        f"{rec['id']} {rec['start']:#x}..{rec['end']:#x} {rec['size']} B "
                        f"nonrel={rec['non_reloc_equal_bytes']}/{rec['non_reloc_total_bytes']} "
                        f"relocs={len(rec['relocations'])} ({gname})"
                    )

    total_b = sum(r["size"] for r in recs)
    lines.append(f"{len(recs)} FDEs {total_b} bytes verified (100% non-reloc + 100% bound relocations)")
    doc = {
        "schema_version": 1,
        "target_sha256": X.SHA256,
        "rustc": subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
        "flags_base": BASE_FLAGS,
        "flags_tail_dup_0": TD0,
        "flags_machine_sink_td0": MS_TD0,
        "flags_lld": LLD_FLAGS,
        "rebuilt_sha256": sha256_bytes(bytes(blob)),
        "records": recs,
    }
    return bytes(blob), doc, lines


def verify_report(archived: bytes, fresh: dict) -> dict[str, str]:
    return load_mod("w1_report", W1_DIR / "verify.py").verify_report(archived, fresh)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    img = X.load_image()
    blob, doc, lines = build_all(img)
    hex_text = blob.hex() + "\n"
    rec_text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    log_text = "\n".join(lines) + "\n"

    if args.write:
        REBUILT.write_text(hex_text)
        RECORDS.write_text(rec_text)
        OFFLINE_LOG.write_text(log_text)
        print(lines[-1])
        return

    if not REBUILT.is_file() or REBUILT.read_text() != hex_text:
        raise SystemExit("rebuilt.hex mismatch vs fresh offline rustc 1.95.0 build")
    changed = verify_report(RECORDS.read_bytes(), doc)
    if changed:
        print("Verified LLVM relocation suffix pairs", changed)
    print(lines[-1])


if __name__ == "__main__":
    main()
