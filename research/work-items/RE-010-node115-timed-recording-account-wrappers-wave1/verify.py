#!/usr/bin/env python3
"""RE-010 #3924: exact-extent rebuild and relocation-qualified comparison of 52 timed and recording
action-dispatch entry wrappers (26 timed + 26 recording, 102,748 B) in Linux x86-64 node #115.

All 52 FDEs compile offline from independently authored Rust (`RE-010-node115-account-wrappers/main.rs`
with the `override_lookup/native.rs` two-hop `resolve` placed in a separate module `res_mod.rs` and
marked `#[inline]` so rustc 1.95.0 ThinLTO inlines it across CGUs, matching the exact #115 stack layout
and double-hop `VecDeque`/`BTreeMap` lookup). Recording-copy wrappers shift the Exchange prefix by +0xb70.

  - Standard ThinLTO build (`-Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin`):
    36 FDEs (69,756 B): claim(5), reassess(64), enable(72), agent(78), withdraw(61),
    value(1,6,8,21,25,27,45,55,80,84), ack(47,74), validator(17) x {timed, recording}.
  - Tail-dup-disabled ThinLTO build (same flags + `-Cllvm-args=-tail-dup-placement-threshold=0`):
    16 FDEs (32,992 B): dexvalue(7,13,42,44,48,51), outcomevalue(79,88) x {timed, recording}.

Every window matches 100.0% of non-relocation bytes and 100.0% of relocation targets (including every
action's distinct handler VA from `RE-010-node115-action-entry-inventory/entries.tsv`), using the
locked action-dispatch harness dependencies.

    python3 research/work-items/RE-010-node115-timed-recording-account-wrappers-wave1/verify.py          # verify
    python3 research/work-items/RE-010-node115-timed-recording-account-wrappers-wave1/verify.py --write  # regenerate
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

AW_DIR = ROOT / "research/work-items/RE-010-node115-account-wrappers"
EVM_DIR = ROOT / "research/work-items/RE-010-node115-evm-handlers"
OTHER_RS = ROOT / "research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness/ad_res_unit/src/other.rs"
ENTRIES = ROOT / "research/work-items/RE-010-node115-action-entry-inventory/entries.tsv"

RECORDS = HERE / "records.json"
REBUILT = HERE / "rebuilt.hex"
OFFLINE_LOG = HERE / "offline.log"
MANIFEST = HERE / "MANIFEST.sha256"

BASE_FLAGS = [
    "--crate-type=bin", "--edition=2021", "--emit=obj",
    "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin",
]
TAIL_DUP0_FLAGS = [*BASE_FLAGS, "-Cllvm-args=-tail-dup-placement-threshold=0"]

STANDARD_ROOTS = {
    "claim": [5],
    "reassess": [64],
    "enable": [72],
    "agent": [78],
    "withdraw": [61],
    "value": [1, 6, 8, 21, 25, 27, 45, 55, 80, 84],
    "ack": [47, 74],
    "validator": [17],
}
TAIL_DUP0_ROOTS = {
    "dexvalue": [7, 13, 42, 44, 48, 51],
    "outcomevalue": [79, 88],
}

SINKS = {
    "claim": "6credit",
    "reassess": "8reassess",
    "enable": "13abstract_user",
    "agent": "13abstract_user",
    "withdraw": "8withdraw",
    "value": "10sink_value",
    "ack": "3ack",
    "validator": "9validator",
    "dexvalue": "10sink_value",
    "outcomevalue": "10sink_value",
}

SHARED_ABSTRACT = {"timed": 0x560EB10, "recording": 0x560DD90}
SHARED_HELPERS = {
    "timed": {
        "binary_search_by": 0x57F8FF0,
        "4hash17h": 0x4717440,
        "get_index_of": 0x3ED25B0,
        "memcmp": 0x64DFB50,
        "check117h": 0x5551140,
        "check217h": 0x5551540,
        "dying_next": 0x51E4C80,
        "4drop17h": 0x524D480,
        "insert_key": 0x51D26B0,
        "panic_bounds_check": 0x64DF620,
        "_Unwind_Resume": 0x63F0A50,
        "panic_in_cleanup": 0x64DF4C0,
    },
    "recording": {
        "binary_search_by": 0x57F8FF0,
        "4hash17h": 0x4717440,
        "get_index_of": 0x3ED25B0,
        "memcmp": 0x64DFB50,
        "check117h": 0x5551140,
        "check217h": 0x5551920,
        "dying_next": 0x51E4C80,
        "4drop17h": 0x524D480,
        "insert_key": 0x51D26B0,
        "panic_bounds_check": 0x64DF620,
        "_Unwind_Resume": 0x63F0A50,
        "panic_in_cleanup": 0x64DF4C0,
    },
}

RES_MOD_RS = """use std::collections::{BTreeMap, VecDeque};

#[repr(C, align(8))]
pub struct Account {
    pub before: std::cell::Cell<[u8; 0xa0]>,
    pub target: [u8; 20],
}

pub enum Map {
    Small(VecDeque<([u8; 20], Account)>),
    Large(BTreeMap<[u8; 20], Account>),
}

impl Map {
    fn get(&self, key: &[u8; 20]) -> Option<&Account> {
        match self {
            Map::Small(ring) => ring
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| ring.get(i))
                .map(|(_, v)| v),
            Map::Large(tree) => tree.get(key),
        }
    }
}

#[inline]
pub fn resolve(map: &Map, user: &[u8; 20]) -> Option<[u8; 20]> {
    let row = map.get(&{ *user })?;
    let next = row.target;
    Some(map.get(&next).map_or(row.target, |x| x.target))
}
"""


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_entries() -> dict[tuple[str, int], dict]:
    out = {}
    for line in ENTRIES.read_text(encoding="utf-8").splitlines()[1:]:
        r = line.split("\t")
        if r[0] in ("timed", "recording"):
            out[(r[0], int(r[1]))] = {
                "variant": r[2],
                "wrapper": int(r[3], 16),
                "size": int(r[4]),
                "handler": None if r[5] == "-" else int(r[5], 16),
            }
    return out


def ensure_deps(evm) -> tuple[Path, Path, Path]:
    """Build the locked harness offline before either wrapper wave reads its rlibs."""
    target = ROOT / "work" / evm.HERE.name / "target"
    subprocess.run(evm.CARGO, cwd=evm.BASE, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS="2"))
    deps = target / "release/deps"
    eq_rlib, = deps.glob("libeq_lib-*.rlib")
    im_rlib, = deps.glob("libindexmap-*.rlib")
    return deps, eq_rlib, im_rlib


def make_source(shift: int) -> str:
    src = (AW_DIR / "main.rs").read_text(encoding="utf-8")
    src = re.sub(r"use tikv_jemallocator::Jemalloc;.*?static ALLOC: Jemalloc = Jemalloc;\n", "", src, flags=re.S)
    src = src.replace("mod other;", "mod other;\nmod res_mod;")
    src = src.replace("use std::collections::BTreeSet;", "use std::collections::{BTreeMap, BTreeSet};")
    ex_def = f"""#[repr(C)]
pub struct Exchange {{
    pub _pad_pre: [u8; 0xa18 + {shift:#x}],
    pub map: res_mod::Map,
    pub _pad0: [u8; 0xb78 - 0xa18 - core::mem::size_of::<res_mod::Map>()],
    pub prior_keys: BTreeSet<User>,
    pub gap: [u8; 10],
    pub mode: u8,
    pub _pad1: [u8; 0x3ca0 - 0xb9b],
    pub alias_table: IndexMap<User, User, SipState>,
}}"""
    src = re.sub(r"#\[repr\(C\)\]\npub struct Exchange \{.*?\}", lambda _: ex_def, src, count=1, flags=re.S)
    ao_def = """#[inline(always)]
fn alias_override(ex: &Exchange, user: &User) -> Option<User> {
    res_mod::resolve(&ex.map, &user.0).map(User)
}"""
    src = re.sub(r"#\[inline\(never\)\]\nfn alias_override\(.*?\n\}", lambda _: ao_def, src, count=1, flags=re.S)
    src = src.replace(
        "_pad0: [0; 0xb78],",
        f"_pad_pre: [0; 0xa18 + {shift:#x}], map: res_mod::Map::Large(BTreeMap::new()), "
        f"_pad0: [0; 0xb78 - 0xa18 - core::mem::size_of::<res_mod::Map>()],",
    )
    return src


def compile_copy(evm, deps: Path, eq_rlib: Path, im_rlib: Path, shift: int, flags: list[str], root_names: list[str]):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as td_s:
        td = Path(td_s)
        (td / "res_mod.rs").write_text(RES_MOD_RS, encoding="utf-8")
        (td / "main.rs").write_text(make_source(shift), encoding="utf-8")
        shutil.copy(OTHER_RS, td / "other.rs")
        subprocess.run(
            ["rustc", "+1.95.0", *flags, "-L", f"dependency={deps}",
             "--extern", f"eq_lib={eq_rlib}", "--extern", f"indexmap={im_rlib}", "main.rs"],
            cwd=td, check=True,
        )
        objs = [evm.d.Object(p.read_bytes()) for p in sorted(td.glob("main.main.*.rcgu.o"))]
        found = {}
        for rname in root_names:
            matches = [(o, f) for o in objs for f in o.functions if f"e2b_{rname}" in f[0]]
            if len(matches) != 1:
                raise ValueError(f"expected 1 symbol for e2b_{rname}, got {len(matches)}")
            obj, (sym, sidx, val, sz) = matches[0]
            text = ".text." + sym
            body = obj.data[text]
            if val != 0 or sz != len(body) or obj.sections[sidx]["name"] != text:
                raise ValueError(f"bad section layout for {sym}")
            rels = [
                {"offset": off, "width": 4, "kind": kind, "addend": add, "symbol": rsym}
                for off, kind, rsym, add in obj.relocations(text)
            ]
            found[rname] = (sym, body, rels)
        return found


def verify_wrapper(img: X.Image, copy: str, rname: str, idx: int, ent: dict, sym: str, body: bytes, rels: list[dict],
                   expected_sink: int) -> dict:
    start = ent["wrapper"]
    fde_s, fde_e = img.exact_fde(start)
    if fde_s != start or fde_e - fde_s != ent["size"]:
        raise ValueError(f"FDE mismatch for {copy} idx {idx} {start:#x}")
    target = bytes(img.blob[img.offset(fde_s):img.offset(fde_e)])
    if len(body) != len(target):
        raise ValueError(f"size mismatch for {copy} idx {idx} {start:#x}: src {len(body)} != tgt {len(target)}")

    rel_map = img.relative()
    helpers = SHARED_HELPERS[copy]
    rmask = set()
    bound = []
    sink_seen = False
    for r in rels:
        off, width, kind, rsym = r["offset"], r["width"], r["kind"], r["symbol"]
        for b in range(off, off + width):
            rmask.add(b)
        disp = struct.unpack_from("<i", img.blob, img.offset(start + off))[0]
        tva = start + off + 4 + disp
        if SINKS[rname] in rsym:
            if tva != expected_sink:
                raise ValueError(
                    f"sink mismatch for {copy} idx {idx} ({ent['variant']}) at {start:#x}+{off:#x}: "
                    f"actual {tva:#x} != expected {expected_sink:#x}"
                )
            sink_seen = True
        elif "anon." in rsym:
            if tva not in (0x6493B30, 0x924F14):
                raise ValueError(f"unexpected anon target {tva:#x} in {copy} idx {idx}")
        else:
            matched_helper = False
            for hkey, hva in helpers.items():
                if hkey in rsym:
                    if tva != hva:
                        raise ValueError(
                            f"helper {hkey} mismatch for {copy} idx {idx} at {start:#x}+{off:#x}: "
                            f"actual {tva:#x} != expected {hva:#x}"
                        )
                    matched_helper = True
                    break
            if not matched_helper:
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

    if not sink_seen:
        raise ValueError(f"sink relocation {SINKS[rname]} missing for {copy} idx {idx}")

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
        "root_template": rname,
        "symbol": sym,
        "start": fde_s,
        "end": fde_e,
        "size": len(target),
        "sink_va": expected_sink,
        "target_body_sha256": sha256_bytes(target),
        "source_body_sha256": sha256_bytes(body),
        "raw_equal_bytes": sum(a == b for a, b in zip(body, target)),
        "non_reloc_equal_bytes": len(nonrel),
        "non_reloc_total_bytes": len(nonrel),
        "relocations": bound,
    }


def build_all(img: X.Image) -> tuple[bytes, dict, list[str]]:
    evm = load_mod("evm_base", EVM_DIR / "verify.py")
    deps, eq_rlib, im_rlib = ensure_deps(evm)
    entries = load_entries()

    blob = bytearray()
    recs = []
    lines = [f"node115 {X.SHA256}"]

    for copy, shift in (("timed", 0), ("recording", 0xB70)):
        for profile_name, flags, root_map in (
            ("standard-thinlto", BASE_FLAGS, STANDARD_ROOTS),
            ("tail-dup-0-thinlto", TAIL_DUP0_FLAGS, TAIL_DUP0_ROOTS),
        ):
            compiled = compile_copy(evm, deps, eq_rlib, im_rlib, shift, flags, list(root_map))
            # Store each unique compiled template body once in rebuilt.hex; record its exact source_offset.
            offsets = {}
            for rname, (sym, body, rels) in compiled.items():
                offsets[rname] = (len(blob), len(body))
                blob.extend(body)
            for rname, idxs in root_map.items():
                sym, body, rels = compiled[rname]
                off, length = offsets[rname]
                for idx in idxs:
                    ent = entries[(copy, idx)]
                    expected_sink = SHARED_ABSTRACT[copy] if rname in ("enable", "agent") else ent["handler"]
                    rec = verify_wrapper(img, copy, rname, idx, ent, sym, body, rels, expected_sink)
                    rec["build_profile"] = profile_name
                    rec["source_offset"] = off
                    rec["source_length"] = length
                    recs.append(rec)
                    lines.append(
                        f"{rec['id']} {rec['start']:#x}..{rec['end']:#x} {rec['size']} B "
                        f"nonrel={rec['non_reloc_equal_bytes']}/{rec['non_reloc_total_bytes']} "
                        f"relocs={len(rec['relocations'])} sink={expected_sink:#x} ({profile_name})"
                    )

    total_b = sum(r["size"] for r in recs)
    lines.append(f"{len(recs)} FDEs {total_b} bytes verified (100% non-reloc + 100% bound relocations)")
    doc = {
        "schema_version": 1,
        "target_sha256": X.SHA256,
        "rustc": subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
        "flags_standard": BASE_FLAGS,
        "flags_tail_dup_0": TAIL_DUP0_FLAGS,
        "rebuilt_sha256": sha256_bytes(bytes(blob)),
        "records": recs,
    }
    return bytes(blob), doc, lines


# Only these archived IndexMap hash / anonymous constant pairs acquired new ThinLTO
# module numbers in the two #115 replays. All other symbol spellings remain literal.
_RENUMBERED = {"16127630586317816639", "10906116128934448105",
               "11919588648705376319", "13929986849370889798"}
_LLVM_NAME = re.compile(r"(.+)\.llvm\.(0|[1-9][0-9]{0,19})")


def verify_report(archived: bytes, fresh: dict) -> dict[str, str]:
    """Bind every repeated relocation suffix in both directions, then compare the entire report."""
    reference = json.loads(archived)
    normalized = copy.deepcopy(fresh)
    forward, reverse = {}, {}
    for old, new in zip(reference["records"], normalized["records"], strict=True):
        for prior, actual in zip(old["relocations"], new["relocations"], strict=True):
            before = _LLVM_NAME.fullmatch(prior["symbol"])
            if before is None:
                continue  # Remains literal in the final comparison.
            after = _LLVM_NAME.fullmatch(actual["symbol"])
            if after is None or before[1] != after[1] or int(after[2]) >= 1 << 64:
                raise ValueError("changed LLVM relocation symbol or malformed module suffix")
            a, b = before[2], after[2]
            # Include unchanged pairs, so renumbering cannot absorb a stable module.
            if forward.setdefault(a, b) != b or reverse.setdefault(b, a) != a:
                raise ValueError("inconsistent or colliding LLVM module suffix")
            if a != b and a not in _RENUMBERED:
                raise ValueError("unexpected LLVM module renumbering")
            actual["symbol"] = prior["symbol"]
    if (json.dumps(normalized, indent=2) + "\n").encode() != archived:
        raise ValueError("records.json differs outside LLVM relocation suffixes")
    return {a: b for a, b in forward.items() if a != b}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    img = X.load_image()
    blob, doc, lines = build_all(img)
    hex_text = blob.hex() + "\n"
    rec_text = json.dumps(doc, indent=2) + "\n"
    log_text = "\n".join(lines) + "\n"

    if args.write:
        REBUILT.write_text(hex_text, encoding="utf-8")
        RECORDS.write_text(rec_text, encoding="utf-8")
        OFFLINE_LOG.write_text(log_text, encoding="utf-8")
        print(lines[-1])
        return

    if not REBUILT.is_file() or REBUILT.read_text(encoding="utf-8") != hex_text:
        raise SystemExit("rebuilt.hex mismatch vs fresh offline rustc 1.95.0 build")
    changed = verify_report(RECORDS.read_bytes(), doc)
    if changed:
        print("Verified LLVM relocation suffix pairs", changed)
    print(lines[-1])


if __name__ == "__main__":
    main()
