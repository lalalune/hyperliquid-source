#!/usr/bin/env python3
"""Relocation placement (values decoded from #115 sections) for 80 node #115 `orderbook`
windows (Issue #3915, Wave 1).

Scope (80 active `orderbook` windows, 39,268 B total):
  - 22 windows (14,535 B) from `RE-006-node115-orderbook-fde-rebuild`
    (`lib_jem.rs` + `lib_pie.rs` + `stubs.rs`, rustc +1.95.0, 0 external crates).
  - 58 windows (24,733 B) from `RE-001-node115-first-party-wave4-consolidation`
    (origin `RE-006-node115-stream-e1-thinlto-byte-matches/main.rs`, rustc +1.95.0,
    0 external crates).

Placement reads no target `.text` before all placements are frozen; the values
come from other #115 sections and registered windows:
  1. Pure ELF `.plt`/`.plt.sec` indirect jump -> `.rela.plt` (`_Unwind_Resume`).
  2. Pure ELF `.rela.dyn` `R_X86_64_GLOB_DAT` (`memcpy`).
  3. Pure ELF `.rela.dyn` `R_X86_64_RELATIVE` GOT -> unique registered
     `foundation` windows (`_rjem_malloc`, `_rjem_sdallocx`, `handle_error`,
     `panic_in_cleanup`, `panic_bounds_check`, `option::unwrap_failed`,
     `result::unwrap_failed`, `format_inner`, `DebugStruct::field`).
  4. Pure ELF `.rodata` unique literal match (unlinked `.o` `.rodata*` bytes
     appearing exactly once in `#115` `.rodata`, length >= 4 for `.rodata..Lanon`/
     `.rodata.cst*`/`.rodata.str1.1` from `stream-e1` and >= 6 from `ob-fde`).

Post-promotion idempotent: `previous.json` pins the exact pre-wave window specs
and unlinked `.o` relocation symbols (verified against each source packet's
immutable `bodies.bin` SHA-256). Pass `--extract-previous` to rebuild all `.o`
files from source via `rustc +1.95.0` and regenerate `previous.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress as bp  # noqa: E402
sys.path.append(str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
from moved import restore  # noqa: E402  (windows moved to other components since this packet was built)

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_BIN = ROOT / TARGET_REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

PREV_PATH = PACKET_DIR / "previous.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
COMP_PATH = PACKET_DIR / "comparison.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

# Explicit foundation symbol -> unique registered foundation window id
# Resolved purely via ELF `.rela.dyn` R_X86_64_RELATIVE unique GOT slot.
FND_GOT_MAP: dict[str, str] = {
    "_rjem_malloc": "node115-native-w3-tls-0315",
    "_rjem_sdallocx": "node115-native-w3-tls-0320",
    "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error": "node115-std-141e264",
    "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup": "node115-std-1680cab",
    "_RNvNtCsgEmfK2I1SDS_4core9panicking18panic_bounds_check": "node115-std-1680cbf",
    "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed": "node115-std-1680c10",
    "_RNvNtCsgEmfK2I1SDS_4core6result13unwrap_failed": "node115-std-1680c30",
    "_RNvNvNtCslNYArtu3iFV_5alloc3fmt6format12format_inner": "node115-std-141f2a0",
    "_RNvMs1_NtNtCsgEmfK2I1SDS_4core3fmt8buildersNtB5_11DebugStruct5field": "node115-libcore-parent",
}

DYN_GOT_SYMS = {"memcpy"}
PLT_SYMS = {"_Unwind_Resume"}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_elf_sections(raw: bytes) -> dict[str, tuple[int, int, int, int, int, int, int, int, int, int]]:
    e_shoff, = struct.unpack_from("<Q", raw, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shs = [
        struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = shs[e_shstrndx][4]
    out = {}
    for s in shs:
        p = shstr_off + s[0]
        name = raw[p : raw.index(b"\x00", p)].decode("utf-8", "replace")
        out[name] = s
    return out


def parse_non_text_elf_tables(
    raw: bytes, secs: dict[str, tuple]
) -> tuple[bytes, int, dict[int, list[int]], dict[str, list[int]], dict[str, int]]:
    """Read ONLY non-.text ELF metadata: .rodata, .dynsym, .dynstr, .rela.dyn, .got, .rela.plt, .plt/.plt.sec."""
    ro_va, ro_off, ro_sz = secs[".rodata"][3:6]
    ro_data = raw[ro_off : ro_off + ro_sz]
    got_lo = secs[".got"][3]
    got_hi = got_lo + secs[".got"][5]

    dynsym_sh = secs[".dynsym"]
    dynstr_off = secs[".dynstr"][4]
    dynsyms = []
    for pos in range(dynsym_sh[4], dynsym_sh[4] + dynsym_sh[5], dynsym_sh[9]):
        st_name, = struct.unpack_from("<I", raw, pos)
        p = dynstr_off + st_name
        dynsyms.append(raw[p : raw.index(b"\x00", p)].decode("utf-8", "replace"))

    target_to_got: dict[int, list[int]] = defaultdict(list)
    sym_to_got: dict[str, list[int]] = defaultdict(list)
    rela_dyn = secs[".rela.dyn"]
    for pos in range(rela_dyn[4], rela_dyn[4] + rela_dyn[5], rela_dyn[9]):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, pos)
        rt = r_info & 0xFFFFFFFF
        si = r_info >> 32
        if rt == 8 and got_lo <= r_off < got_hi:
            target_to_got[r_add].append(r_off)
        elif rt == 6:
            sym_to_got[dynsyms[si]].append(r_off)

    gotplt_to_sym: dict[int, str] = {}
    rela_plt = secs[".rela.plt"]
    for pos in range(rela_plt[4], rela_plt[4] + rela_plt[5], rela_plt[9]):
        r_off, r_info, _ = struct.unpack_from("<QQq", raw, pos)
        gotplt_to_sym[r_off] = dynsyms[r_info >> 32]

    sym_to_plt: dict[str, int] = {}
    for pname in (".plt.sec", ".plt"):
        if pname in secs:
            pva, poff, psz = secs[pname][3:6]
            pdata = raw[poff : poff + psz]
            for off in range(0, psz - 6):
                if pdata[off : off + 2] == b"\xff\x25":
                    disp, = struct.unpack_from("<i", pdata, off + 2)
                    gva = pva + off + 6 + disp
                    if gva in gotplt_to_sym:
                        sym_to_plt[gotplt_to_sym[gva]] = (pva + off) & ~0xF

    return ro_data, ro_va, target_to_got, sym_to_got, sym_to_plt


def parse_obj_dir(obj_dir: Path) -> tuple[dict[str, tuple[bytes, list[dict]]], dict[str, tuple[str, bytes, list[dict]]]]:
    """Parse ELF64 .o files into section-name and body-sha256 maps with relocation metadata."""
    by_sec: dict[str, tuple[bytes, list[dict]]] = {}
    by_sha: dict[str, tuple[str, bytes, list[dict]]] = {}
    for o in sorted(obj_dir.rglob("*.o")):
        data = o.read_bytes()
        e_shoff, = struct.unpack_from("<Q", data, 40)
        e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", data, 58)
        shs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shent) for i in range(e_shnum)]
        shstr_off = shs[e_shstr][4]
        names = [
            data[shstr_off + s[0] : data.index(b"\x00", shstr_off + s[0])].decode("utf-8", "replace")
            for s in shs
        ]
        symtab_idx = next((i for i, s in enumerate(shs) if s[1] == 2), None)
        if symtab_idx is None:
            continue
        strtab_off = shs[shs[symtab_idx][6]][4]
        syms = []
        for pos in range(shs[symtab_idx][4], shs[symtab_idx][4] + shs[symtab_idx][5], shs[symtab_idx][9]):
            st_name, st_info, _, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", data, pos)
            p = strtab_off + st_name
            sn = data[p : data.index(b"\x00", p)].decode("utf-8", "replace")
            syms.append((sn, st_info & 0xF, st_shndx, st_val, st_size))
        sec_data = {i: data[s[4] : s[4] + s[5]] for i, s in enumerate(shs) if s[1] != 8}
        sec_rels: dict[int, list[dict]] = defaultdict(list)
        for s in shs:
            if s[1] == 4:
                tidx = s[7]
                for pos in range(s[4], s[4] + s[5], s[9]):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", data, pos)
                    sn, _, ssh, sv, ssz = syms[r_info >> 32]
                    sname_eff = sn if sn else (names[ssh] if ssh < len(names) else "")
                    ssec_n = names[ssh] if 0 < ssh < len(names) else ""
                    sbytes = sec_data.get(ssh) if 0 < ssh < len(names) else None
                    ro_hex = None
                    if ssec_n.startswith(".rodata") and sbytes is not None:
                        if ssec_n.startswith(".rodata..Lanon"):
                            lit = sbytes
                        elif ssec_n == ".rodata.cst4":
                            lit = sbytes[sv : sv + 4]
                        elif ssec_n == ".rodata.cst8":
                            lit = sbytes[sv : sv + 8]
                        elif ssec_n == ".rodata.cst16":
                            lit = sbytes[sv : sv + 16]
                        elif ssec_n == ".rodata.str1.1":
                            end0 = sbytes.find(b"\x00", sv)
                            lit = sbytes[sv:end0] if end0 >= 0 else sbytes[sv:]
                        else:
                            lit = sbytes[sv : sv + ssz] if ssz else sbytes[sv:]
                        ro_hex = lit.hex()
                    entry = {
                        "offset": int(r_off),
                        "kind": int(r_info & 0xFFFFFFFF),
                        "width": 4,
                        "addend": int(r_add),
                        "symbol": sname_eff,
                    }
                    if ro_hex is not None:
                        entry["rodata_hex"] = ro_hex
                    sec_rels[tidx].append(entry)
        for i in range(e_shnum):
            if names[i].startswith(".text.") and i in sec_data:
                body = sec_data[i]
                rels = sorted(sec_rels.get(i, []), key=lambda x: x["offset"])
                by_sec[names[i]] = (body, rels)
                z = bytearray(body)
                for rr in rels:
                    z[rr["offset"] : rr["offset"] + 4] = b"\x00\x00\x00\x00"
                by_sha[sha256_bytes(body)] = (names[i], body, rels)
                by_sha[sha256_bytes(bytes(z))] = (names[i], body, rels)
    return by_sec, by_sha


def extract_previous() -> dict:
    """Rebuild both 0-dep orderbook packets via rustc +1.95.0 and freeze previous.json."""
    reg = bp.load_registry(ROOT)
    wins = restore(reg["windows"])
    with tempfile.TemporaryDirectory(prefix="ob_reloc_w1_") as tmp:
        tmp_p = Path(tmp)
        # 1. Build RE-006-node115-orderbook-fde-rebuild
        fde_dir = tmp_p / "fde"
        fde_dir.mkdir()
        spec = importlib.util.spec_from_file_location(
            "ob_fde_census",
            ROOT / "research/work-items/RE-006-node115-orderbook-fde-rebuild/census.py",
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.build(fde_dir)
        _, fde_by_sha = parse_obj_dir(fde_dir)

        # 2. Build RE-006-node115-stream-e1-thinlto-byte-matches/main.rs
        e1_dir = tmp_p / "e1"
        e1_dir.mkdir()
        subprocess.run(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "lto=thin",
                "-C",
                "save-temps",
                "--crate-name",
                "stream_e1_thinlto",
                str(ROOT / "research/work-items/RE-006-node115-stream-e1-thinlto-byte-matches/main.rs"),
                "-o",
                str(e1_dir / "stream_e1_thinlto"),
            ],
            check=True,
        )
        e1_by_sec, _ = parse_obj_dir(e1_dir)

    e1_rec_map = {
        int(r["start"], 16): r
        for r in json.loads(
            (ROOT / "research/work-items/RE-006-node115-stream-e1-thinlto-byte-matches/records.json").read_text(encoding="utf-8")
        )["windows"]
    }

    rows = []
    for w in wins:
        if w.get("component") != "orderbook" or not w.get("relocations"):
            continue
        src = w.get("source") or {}
        sp = str(src.get("path", ""))
        if "RE-006-node115-orderbook-fde-rebuild/bodies.bin" in sp:
            sha = src["body_sha256"]
            sec_n, _, rels = fde_by_sha[sha]
            rows.append(
                {
                    "id": w["id"],
                    "label": w["label"],
                    "origin": "ob-fde-rebuild",
                    "start": w["start"],
                    "end": w["end"],
                    "target_body_sha256": w["target_body_sha256"],
                    "source": src,
                    "compiled_section": sec_n,
                    "min_rodata_len": 6,
                    "relocations": rels,
                }
            )
        elif "RE-001-node115-first-party-wave4-consolidation/bodies.bin" in sp:
            st = w["start"]
            er = e1_rec_map[st]
            sec = er["compiled_section"]
            hit = e1_by_sec.get(sec)
            if hit is None:
                stem = sec.rsplit("17h", 1)[0]
                cands = [v for k, v in e1_by_sec.items() if k.startswith(stem)]
                if len(cands) != 1:
                    raise RuntimeError(f"Ambiguous stream-e1 section for {sec}")
                hit = cands[0]
            _, rels = hit
            rows.append(
                {
                    "id": w["id"],
                    "label": w["label"],
                    "origin": "stream-e1-thinlto",
                    "start": w["start"],
                    "end": w["end"],
                    "target_body_sha256": w["target_body_sha256"],
                    "source": src,
                    "compiled_section": sec,
                    "min_rodata_len": 4,
                    "relocations": rels,
                }
            )

    rows.sort(key=lambda r: r["start"])
    if len(rows) != 80:
        raise RuntimeError(f"Expected 80 active orderbook windows, found {len(rows)}")
    payload = {
        "schema_version": 1,
        "work_item": "RE-006-i3915-orderbook-relocations-wave1",
        "target_sha256": TARGET_SHA256,
        "windows": rows,
    }
    PREV_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def resolve_relocation(
    rel: dict,
    min_rodata_len: int,
    fnd_by_id: dict[str, dict],
    ro_data: bytes,
    ro_va: int,
    target_to_got: dict[int, list[int]],
    sym_to_got: dict[str, list[int]],
    sym_to_plt: dict[str, int],
) -> tuple[int, str] | None:
    """Resolver that never reads target `.text`; values come from other #115 sections."""
    rt = rel["kind"]
    sym = rel.get("symbol", "")
    if rt == 4 and sym in PLT_SYMS and sym in sym_to_plt:
        return sym_to_plt[sym], f"plt:{sym}"
    if rt == 9 and sym in DYN_GOT_SYMS:
        gs = sym_to_got.get(sym, [])
        if len(gs) == 1:
            return gs[0], f"dyngot:{sym}"
    if rt == 9 and sym in FND_GOT_MAP:
        wid = FND_GOT_MAP[sym]
        w = fnd_by_id.get(wid)
        if w is not None:
            gs = target_to_got.get(w["start"], [])
            if len(gs) == 1:
                return gs[0], f"fndgot:{wid}"
    if rt == 2 and "rodata_hex" in rel:
        lit = bytes.fromhex(rel["rodata_hex"])
        if len(lit) >= min_rodata_len:
            p1 = ro_data.find(lit)
            if p1 >= 0 and ro_data.find(lit, p1 + 1) < 0:
                return ro_va + p1, "rodata:unique"
    return None


def place_all(
    prev: dict,
    raw: bytes,
    secs: dict[str, tuple],
    fnd_by_id: dict[str, dict],
    va_shift: int = 0,
) -> tuple[bytes, list[dict], dict]:
    """Phase 1 (no target .text reads): freeze all placed bodies using ONLY non-.text ELF sections + foundation."""
    ro_data, ro_va, target_to_got, sym_to_got, sym_to_plt = parse_non_text_elf_tables(raw, secs)
    bcache: dict[str, bytes] = {}
    placed_chunks: list[bytes] = []
    frozen: list[dict] = []
    rule_counts: dict[str, int] = defaultdict(int)
    cursor = 0

    for row in prev["windows"]:
        src = row["source"]
        sp = src["path"]
        if sp not in bcache:
            bcache[sp] = (ROOT / sp).read_bytes()
        sz = row["end"] - row["start"]
        unlinked = bcache[sp][src["offset"] : src["offset"] + sz]
        if sha256_bytes(unlinked) != src["body_sha256"]:
            raise RuntimeError(f"Source body SHA mismatch for {row['id']}")

        buf = bytearray(unlinked)
        placed_list = []
        remaining = []
        eff_start = row["start"] + va_shift

        for rel in row["relocations"]:
            off = rel["offset"]
            add = rel["addend"]
            hit = resolve_relocation(
                rel,
                row["min_rodata_len"],
                fnd_by_id,
                ro_data,
                ro_va,
                target_to_got,
                sym_to_got,
                sym_to_plt,
            )
            if hit is not None:
                dest_va, rule = hit
                disp = dest_va - (eff_start + off - add)
                struct.pack_into("<i", buf, off, disp)
                placed_list.append(
                    {
                        "offset": off,
                        "kind": rel["kind"],
                        "addend": add,
                        "destination": dest_va,
                        "rule": rule,
                    }
                )
                rule_counts[rule] += 1
            else:
                remaining.append(
                    {
                        "offset": off,
                        "kind": rel["kind"],
                        "width": rel["width"],
                        "addend": add,
                    }
                )

        body = bytes(buf)
        placed_chunks.append(body)
        frozen.append(
            {
                "id": row["id"],
                "label": row["label"],
                "origin": row["origin"],
                "component": "orderbook",
                "target": "node115",
                "start": row["start"],
                "end": row["end"],
                "bytes": sz,
                "source_offset": cursor,
                "unlinked_sha256": src["body_sha256"],
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": row["target_body_sha256"],
                "placed": placed_list,
                "relocations": remaining,
            }
        )
        cursor += sz

    return b"".join(placed_chunks), frozen, dict(sorted(rule_counts.items()))


def verify_against_target(placed_bin: bytes, frozen: list[dict], raw: bytes, secs: dict[str, tuple]) -> dict:
    """Phase 2 (post-placement verification against `#115` `.text`)."""
    text_va, text_off, _ = secs[".text"][3:6]
    tot_bytes = 0
    tot_raw_before = 0
    tot_raw_after = 0
    tot_placed = 0
    tot_remaining = 0
    tot_non_reloc_diffs = 0
    tot_mismatched_placed = 0
    full_raw_after = 0

    bcache: dict[str, bytes] = {}
    prev_by_id = {w["id"]: w for w in json.loads(PREV_PATH.read_text(encoding="utf-8"))["windows"]}

    for rec in frozen:
        st, en = rec["start"], rec["end"]
        sz = en - st
        tbody = raw[text_off + (st - text_va) : text_off + (en - text_va)]
        if sha256_bytes(tbody) != rec["target_body_sha256"]:
            raise RuntimeError(f"Target body SHA mismatch for {rec['id']}")

        pbody = placed_bin[rec["source_offset"] : rec["source_offset"] + sz]
        pw = prev_by_id[rec["id"]]
        sp = pw["source"]["path"]
        if sp not in bcache:
            bcache[sp] = (ROOT / sp).read_bytes()
        ubody = bcache[sp][pw["source"]["offset"] : pw["source"]["offset"] + sz]

        raw_before = sum(1 for a, b in zip(ubody, tbody) if a == b)
        raw_after = sum(1 for a, b in zip(pbody, tbody) if a == b)

        rem_mask = set()
        for r in rec["relocations"]:
            for k in range(r["width"]):
                rem_mask.add(r["offset"] + k)
        non_reloc_diffs = sum(1 for i in range(sz) if i not in rem_mask and pbody[i] != tbody[i])

        mismatched = 0
        for pl in rec["placed"]:
            o = pl["offset"]
            if pbody[o : o + 4] != tbody[o : o + 4]:
                mismatched += 1

        rec["raw_equal_before"] = raw_before
        rec["raw_equal_bytes"] = raw_after
        rec["raw_equal"] = raw_after == sz
        rec["non_reloc_diffs"] = non_reloc_diffs
        rec["mismatched_placed"] = mismatched

        tot_bytes += sz
        tot_raw_before += raw_before
        tot_raw_after += raw_after
        tot_placed += len(rec["placed"])
        tot_remaining += len(rec["relocations"])
        tot_non_reloc_diffs += non_reloc_diffs
        tot_mismatched_placed += mismatched
        if raw_after == sz:
            full_raw_after += 1

    return {
        "windows": len(frozen),
        "total_bytes": tot_bytes,
        "placed_relocations": tot_placed,
        "remaining_relocations": tot_remaining,
        "raw_equal_bytes_before": tot_raw_before,
        "raw_equal_bytes_after": tot_raw_after,
        "net_raw_equal_gain": tot_raw_after - tot_raw_before,
        "full_raw_equal_windows": full_raw_after,
        "non_reloc_diffs": tot_non_reloc_diffs,
        "mismatched_placed": tot_mismatched_placed,
    }


def run_negative_controls(
    prev: dict, raw: bytes, secs: dict[str, tuple], fnd_by_id: dict[str, dict], placed_bin: bytes, frozen: list[dict]
) -> dict:
    """Negative controls: shift8, bitflip, va_shift1, reversibility."""
    text_va, text_off, _ = secs[".text"][3:6]
    # 1. shift8 on every placed relocation slot must break byte match
    shift8_rejected = 0
    bitflip_rejected = 0
    for rec in frozen:
        st, en = rec["start"], rec["end"]
        sz = en - st
        tbody = raw[text_off + (st - text_va) : text_off + (en - text_va)]
        pbody = placed_bin[rec["source_offset"] : rec["source_offset"] + sz]
        if rec["placed"]:
            o0 = rec["placed"][0]["offset"]
            mut = bytearray(pbody)
            d0, = struct.unpack_from("<i", mut, o0)
            struct.pack_into("<i", mut, o0, d0 + 8)
            if bytes(mut[o0 : o0 + 4]) != tbody[o0 : o0 + 4]:
                shift8_rejected += 1
        mut2 = bytearray(pbody)
        mut2[0] ^= 0x01
        if bytes(mut2) != tbody:
            bitflip_rejected += 1

    # 2. va_shift1 must break every placed slot
    shifted_bin, shifted_frozen, _ = place_all(prev, raw, secs, fnd_by_id, va_shift=1)
    shifted_summary = verify_against_target(shifted_bin, shifted_frozen, raw, secs)

    # 3. reversibility: zeroing placed slots must reproduce unlinked bytes
    reversibility_ok = 0
    bcache: dict[str, bytes] = {}
    prev_by_id = {w["id"]: w for w in prev["windows"]}
    for rec in frozen:
        sz = rec["end"] - rec["start"]
        pbody = bytearray(placed_bin[rec["source_offset"] : rec["source_offset"] + sz])
        pw = prev_by_id[rec["id"]]
        sp = pw["source"]["path"]
        if sp not in bcache:
            bcache[sp] = (ROOT / sp).read_bytes()
        ubody = bytearray(bcache[sp][pw["source"]["offset"] : pw["source"]["offset"] + sz])
        for pl in rec["placed"]:
            o = pl["offset"]
            pbody[o : o + 4] = b"\x00\x00\x00\x00"
            ubody[o : o + 4] = b"\x00\x00\x00\x00"
        if bytes(pbody) == bytes(ubody):
            reversibility_ok += 1

    with_placed = sum(1 for r in frozen if r["placed"])
    return {
        "shift8_rejected": shift8_rejected,
        "shift8_expected": with_placed,
        "bitflip_rejected": bitflip_rejected,
        "bitflip_expected": len(frozen),
        "va_shift1_mismatched_placed": shifted_summary["mismatched_placed"],
        "va_shift1_expected": sum(len(r["placed"]) for r in frozen),
        "reversibility_ok": reversibility_ok,
        "reversibility_expected": len(frozen),
    }


def write_manifest() -> None:
    files = sorted(
        p.name
        for p in PACKET_DIR.iterdir()
        if p.is_file() and p.name != "MANIFEST.sha256"
    )
    lines = [f"{sha256_bytes((PACKET_DIR / f).read_bytes())}  {f}" for f in files]
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_once(prev: dict, raw: bytes, secs: dict[str, tuple], fnd_by_id: dict[str, dict]) -> tuple[bytes, dict]:
    placed_bin, frozen, rule_counts = place_all(prev, raw, secs, fnd_by_id)
    summary = verify_against_target(placed_bin, frozen, raw, secs)
    if summary["non_reloc_diffs"] != 0 or summary["mismatched_placed"] != 0:
        raise RuntimeError(f"Verification failed: {summary}")
    neg = run_negative_controls(prev, raw, secs, fnd_by_id, placed_bin, frozen)
    if (
        neg["shift8_rejected"] != neg["shift8_expected"]
        or neg["bitflip_rejected"] != neg["bitflip_expected"]
        or neg["va_shift1_mismatched_placed"] != neg["va_shift1_expected"]
        or neg["reversibility_ok"] != neg["reversibility_expected"]
    ):
        raise RuntimeError(f"Negative control failed: {neg}")
    comp = {
        "schema_version": 1,
        "work_item": "RE-006-i3915-orderbook-relocations-wave1",
        "component": "orderbook",
        "issue": 3915,
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "placed_bin_sha256": sha256_bytes(placed_bin),
        "rule_counts": rule_counts,
        "summary": summary,
        "negative_controls": neg,
        "records": frozen,
    }
    return placed_bin, comp


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--extract-previous", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    args = ap.parse_args()

    if args.extract_previous:
        prev = extract_previous()
    else:
        prev = json.loads(PREV_PATH.read_text(encoding="utf-8"))

    raw = TARGET_BIN.read_bytes()
    if sha256_bytes(raw) != TARGET_SHA256:
        raise RuntimeError("Target binary SHA-256 mismatch")
    secs = parse_elf_sections(raw)

    reg = bp.load_registry(ROOT)
    fnd_by_id = {w["id"]: w for w in restore(reg["windows"]) if w.get("component") == "foundation"}

    placed1, comp1 = build_once(prev, raw, secs, fnd_by_id)
    if args.double_build:
        placed2, comp2 = build_once(prev, raw, secs, fnd_by_id)
        if placed1 != placed2 or json.dumps(comp1, sort_keys=True) != json.dumps(comp2, sort_keys=True):
            raise RuntimeError("Double-build mismatch")

    if args.write:
        PLACED_PATH.write_bytes(placed1)
        COMP_PATH.write_text(json.dumps(comp1, indent=2) + "\n", encoding="utf-8")
        write_manifest()
        print("WRITE_PASS", json.dumps(comp1["summary"]))
    if args.check:
        if PLACED_PATH.read_bytes() != placed1:
            raise RuntimeError("placed.bin drift vs fresh build")
        if COMP_PATH.read_text(encoding="utf-8") != json.dumps(comp1, indent=2) + "\n":
            raise RuntimeError("comparison.json drift vs fresh build")
        print("CHECK_PASS", json.dumps(comp1["summary"]))
    if not args.write and not args.check:
        print("DRY_RUN", json.dumps(comp1["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
