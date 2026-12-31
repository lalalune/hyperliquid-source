#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `storage` windows (Wave 5, Refs #3910).

Strictly zero-peeking oracle construction (every predicted destination VA is frozen
before reading a single byte of target `storage` `.text`):

  1. Pure ELF `.plt` / `.rela.plt` (`elf_plt`) and `.rela.dyn` `R_X86_64_GLOB_DAT`
     (`elf_got_dyn`) tables parsed directly from `artifacts/node/115/hl-node` headers.
  2. Strictly held-out non-`storage` (`component != "storage"`) unanimous concrete
     symbol oracle (`non_s_sym`), with GOT witnesses filtered strictly to unrelaxed
     `.got` slots (`[got_lo, got_hi)`), plus bidirectional `.rela.dyn`
     `R_X86_64_RELATIVE` GOT <-> `.text` derivation. Generic/closure/drop_in_place
     and stripped-hash symbols are excluded.
  3. Strictly held-out non-`storage` (`component != "storage"`) exact registered
     function-symbol oracle (`non_s_reg_fn` / `non_s_reg_fn_got`) for concrete
     (non-generic, non-`drop_in_place`) symbols uniquely mapping to one non-`storage`
     registered window VA (and its unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slot).
  4. Strictly held-out non-`storage` (`component != "storage"`) unanimous masked-body
     template oracle (`non_s_tmpl`, `nwit >= 2` or destination in `.plt`/`.got`).
  5. Blind unique `.rodata` constant/literal scan (`rodata_const`, `count == 1` across
     `.rodata`, `len >= 4`) from clean-room compiled packet constants/operand bytes.
  6. Blind 4-byte-aligned `.rodata` PC-relative jump-table scan (`rodata_jtable`),
     validated strictly against unlinked Capstone instruction boundaries inside
     `[start, end)` with a straight-line `cmp` + `ja`/`jae`/`jb`/`jbe` range guard.

Multi-slot symbols, multi-copy `.rodata` strings, CGU-local vtables/locations,
relaxed relocations, and unresolved symbols are honestly left untouched in
`surviving_relocations`.
"""
from __future__ import annotations

import argparse
import array
from collections import Counter, defaultdict
import copy
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
import capstone  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-009-i3910-storage-relocations-wave5"
TEXT_PREFIX_RE = re.compile(r"^\.text\.(?:unlikely\.)?")


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def _iv(x) -> int:
    return int(x, 16) if isinstance(x, str) else int(x)


def _parse_addr(val: object) -> int | None:
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        try:
            return int(val, 16) if val.startswith("0x") else int(val)
        except ValueError:
            return None
    return None


def _read_va(blob: bytes, smap: dict[str, dict], va: int, n: int) -> bytes | None:
    for s in smap.values():
        addr = s["address"]
        if addr and addr <= va and va + n <= addr + s["size"]:
            off = s["offset"] + (va - addr)
            return blob[off : off + n]
    return None


def _norm_concrete_sym(sym: object) -> str | None:
    if not isinstance(sym, str) or not sym:
        return None
    if sym.startswith(("anon", "jump table", ".L", "section ", ".rodata", ".data", "str.")):
        return None
    if (
        "$LT$" in sym
        or " #" in sym
        or "eager7destroy" in sym
        or "drop_in_place" in sym
        or "closure" in sym
        or "17hE" in sym
        or "bridge_producer_consumer" in sym
    ):
        return None
    s = TEXT_PREFIX_RE.sub("", sym)
    s = re.sub(r"17h[0-9a-f]{16}E$", "", s)
    s = re.sub(r"Cs[A-Za-z0-9]+_", "Cs_", s)
    if s.startswith("_RN") and not s.startswith("_RI"):
        s = re.sub(r"B[0-9A-Za-z]+_", "B_", s)
    s = re.sub(r"\.llvm\.\d+$", "", s)
    return s


def _is_concrete_reg_fn_sym(sym: object) -> bool:
    if not isinstance(sym, str) or not sym:
        return False
    s = TEXT_PREFIX_RE.sub("", sym)
    if s.startswith(("0x", "anon", ".L", ".rodata", ".data", "str.", "jump table", "section ")):
        return False
    if (
        "drop_in_place" in s
        or "closure" in s
        or "eager7destroy" in s
        or "17hE" in s
        or "bridge_producer_consumer" in s
    ):
        return False
    if "$LT$" in s and not re.search(r"17h[0-9a-f]{16}E$", s):
        return False
    return True


def _kind_group(k: object) -> str:
    if k in (9, 41, 42):
        return "GOT"
    if k == 4:
        return "PLT32"
    if k == 2:
        return "PC32"
    return str(k)


def _pre_wave5_view(rec: dict) -> dict:
    """Return the registry view immediately prior to this packet (post-promotion-safe)."""
    cur = rec
    while (
        isinstance(cur.get("source"), dict)
        and PACKET_REL in str(cur["source"].get("path", ""))
        and isinstance(cur.get("prior_candidate"), dict)
    ):
        cur = cur["prior_candidate"]
    if cur is rec:
        return rec
    merged = dict(rec)
    merged["source"] = cur["source"]
    merged["relocations"] = cur.get("relocations")
    merged["evidence"] = cur.get("evidence", rec.get("evidence"))
    merged["prior_candidate"] = cur.get("prior_candidate")
    return merged


def _resolve_pointer(
    data: object, pointer: list, start_va: int | None = None, end_va: int | None = None
) -> tuple[dict | None, list]:
    if start_va is not None and len(pointer) >= 3 and isinstance(pointer[-2], int) and isinstance(pointer[-1], str):
        container = data
        for key in pointer[:-2]:
            container = container[key]
        if isinstance(container, list):
            idx, field = pointer[-2], pointer[-1]
            if 0 <= idx < len(container) and isinstance(container[idx], dict):
                cand = container[idx]
                cst, cend = _parse_addr(cand.get("start")), _parse_addr(cand.get("end"))
                if cst == start_va and (end_va is None or cend is None or cend == end_va):
                    return cand, cand[field]
            matches = [
                it
                for it in container
                if isinstance(it, dict)
                and _parse_addr(it.get("start")) == start_va
                and (end_va is None or _parse_addr(it.get("end")) in (None, end_va))
                and isinstance(it.get(field), list)
            ]
            if len(matches) == 1:
                return matches[0], matches[0][field]
    parent = data
    for key in pointer[:-1]:
        parent = parent[key]
    return (parent if isinstance(parent, dict) else None), parent[pointer[-1]]


def _extract_compiled_reloc_symbols(parent: dict, relocs: list[dict], start_va: int) -> dict[int, str]:
    """Extract ONLY compiled ELF relocation symbol names (never any `#115` target addresses)."""
    rel_offs = sorted(int(r["offset"]) for r in relocs)
    sym_by_off: dict[int, str] = {}
    for list_key in ("bindings", "references"):
        for entry in parent.get(list_key) or []:
            if not isinstance(entry, dict):
                continue
            sym = entry.get("symbol") or entry.get("label") or ""
            if not isinstance(sym, str) or not sym:
                continue
            if "offset" in entry:
                sym_by_off[int(entry["offset"])] = sym
            elif "site" in entry:
                raw_site = _parse_addr(entry["site"])
                if raw_site is None:
                    continue
                rs = raw_site - start_va
                cands = [ro for ro in rel_offs if rs + 1 <= ro <= rs + 6]
                if len(cands) == 1:
                    sym_by_off[cands[0]] = sym
    return sym_by_off


def _load_relocs_raw(repo_root: Path, ri: object, cache: dict[str, object]) -> list[dict]:
    if not ri:
        return []
    if isinstance(ri, list):
        return ri
    p = ri["path"]
    if p not in cache:
        cache[p] = json.loads((repo_root / p).read_text(encoding="utf-8"))
    cur = cache[p]
    for k in ri["pointer"]:
        cur = cur[k]
    return cur


def _load_relocs_enriched_non_target(repo_root: Path, rec: dict, cache: dict[str, object]) -> list[dict]:
    rec = _pre_wave5_view(rec)
    rels = _load_relocs_raw(repo_root, rec.get("relocations"), cache)
    sym_by_off: dict[int, tuple[str, object, object]] = {}
    cur = rec.get("prior_candidate")
    while isinstance(cur, dict):
        for r in _load_relocs_raw(repo_root, cur.get("relocations"), cache):
            if isinstance(r.get("symbol"), str) and r["offset"] not in sym_by_off:
                sym_by_off[r["offset"]] = (
                    r["symbol"],
                    r.get("kind") if r.get("kind") is not None else r.get("type"),
                    r.get("addend"),
                )
        cur = cur.get("prior_candidate")
    if not sym_by_off:
        return rels
    out = []
    for r in rels:
        if not isinstance(r.get("symbol"), str) and r["offset"] in sym_by_off:
            nr = dict(r)
            s, k, a = sym_by_off[r["offset"]]
            nr["symbol"] = s
            if "kind" not in nr and "type" not in nr and k is not None:
                nr["kind"] = k
            if "addend" not in nr and a is not None:
                nr["addend"] = a
            out.append(nr)
        else:
            out.append(r)
    return out


def _read_src(repo_root: Path, rec: dict, src_cache: dict[str, bytes]) -> bytes:
    rec = _pre_wave5_view(rec)
    sp = rec["source"]["path"]
    if sp not in src_cache:
        p = repo_root / sp
        src_cache[sp] = (
            bytes.fromhex(p.read_text(encoding="utf-8").strip())
            if sp.endswith(".hex")
            else p.read_bytes()
        )
    off = rec["source"].get("offset", 0)
    ln = rec["source"].get("length", _iv(rec["end"]) - _iv(rec["start"]))
    return src_cache[sp][off : off + ln]


def _parse_elf_tables(blob: bytes, smap: dict[str, dict]):
    dynsym_s, dynstr_s = smap[".dynsym"], smap[".dynstr"]
    dynstr = blob[dynstr_s["offset"] : dynstr_s["offset"] + dynstr_s["size"]]
    dynsyms = []
    for off in range(0, dynsym_s["size"], 24):
        st_name, _info, _other, _shndx, st_val, _sz = struct.unpack_from(
            "<IBBHQQ", blob, dynsym_s["offset"] + off
        )
        end_z = dynstr.index(b"\x00", st_name)
        dynsyms.append((dynstr[st_name:end_z].decode("utf-8", "replace"), st_val))

    plt_map: dict[str, int] = {}
    if ".rela.plt" in smap and ".plt" in smap:
        rp = smap[".rela.plt"]
        plt_base = smap[".plt"]["address"] + 0x10
        for idx, off in enumerate(range(0, rp["size"], 24)):
            _ro, r_info, _ra = struct.unpack_from("<QQq", blob, rp["offset"] + off)
            plt_map[dynsyms[r_info >> 32][0]] = plt_base + idx * 0x10

    got_s = smap[".got"]
    got_lo, got_hi = got_s["address"], got_s["address"] + got_s["size"]
    got_dyn_map: dict[str, int] = {}
    got_to_target: dict[int, int] = {}
    target_to_gots: dict[int, list[int]] = defaultdict(list)
    rd = smap[".rela.dyn"]
    for off in range(0, rd["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", blob, rd["offset"] + off)
        rtype = r_info & 0xFFFFFFFF
        sym_i = r_info >> 32
        if rtype == 6 and sym_i < len(dynsyms):
            got_dyn_map[dynsyms[sym_i][0]] = r_offset
        elif rtype == 8 and got_lo <= r_offset < got_hi:
            got_to_target[r_offset] = r_addend
            target_to_gots[r_addend].append(r_offset)

    return plt_map, got_dyn_map, got_to_target, target_to_gots, got_lo, got_hi


def _scan_rodata_jtables(
    src_bytes: bytes,
    start: int,
    end: int,
    rels: list[dict],
    ro_arr: array.array,
    ro_va: int,
    md: capstone.Cs,
) -> dict[int, int]:
    """Blindly locate unique 4-byte-aligned .rodata jump tables with straight-line range guards."""
    jt_preds: dict[int, int] = {}
    if not any((r.get("kind") if r.get("kind") is not None else r.get("type")) == 2 for r in rels):
        return jt_preds
    insns = list(md.disasm(src_bytes, start))
    ibounds = {ins.address for ins in insns}
    n_arr = len(ro_arr)
    for idx_i, ins in enumerate(insns):
        if ins.mnemonic != "lea" or "[rip" not in ins.op_str:
            continue
        i_off = ins.address - start
        i_end = i_off + ins.size
        rel = None
        for r in rels:
            k = r.get("kind") if r.get("kind") is not None else r.get("type")
            if k == 2 and i_off <= r["offset"] and r["offset"] + 4 <= i_end:
                rel = r
                break
        if rel is None:
            continue
        dest_reg = ins.op_str.split(",")[0].strip()
        if not any(
            nxt.mnemonic == "movsxd" and f"[{dest_reg} +" in nxt.op_str and "*4]" in nxt.op_str
            for nxt in insns[idx_i + 1 : idx_i + 8]
        ):
            continue
        n_entries = None
        seen_guard = False
        for prv_k in range(idx_i - 1, max(-1, idx_i - 12), -1):
            prv = insns[prv_k]
            if prv.mnemonic in ("call", "ret", "jmp", "ud2"):
                break
            if prv.mnemonic.startswith("j"):
                if not seen_guard and prv.mnemonic in ("ja", "jae", "jb", "jbe"):
                    seen_guard = True
                    continue
                break
            if prv.mnemonic == "cmp" and seen_guard:
                imm_s = prv.op_str.split(",")[-1].strip()
                try:
                    val = int(imm_s, 0)
                    br = insns[prv_k + 1].mnemonic if prv_k + 1 < len(insns) else ""
                    n = val if br in ("jae", "jb") else val + 1
                    if 4 <= n <= 128:
                        n_entries = n
                        break
                except ValueError:
                    pass
        if n_entries is None:
            continue
        cands = []
        for j in range(0, n_arr - n_entries):
            tva = ro_va + 4 * j
            first = tva + ro_arr[j]
            if not (start <= first < end) or first not in ibounds:
                continue
            ok_all = True
            tset = {first}
            for e_i in range(1, n_entries):
                tv = tva + ro_arr[j + e_i]
                if not (start <= tv < end) or tv not in ibounds:
                    ok_all = False
                    break
                tset.add(tv)
            if ok_all and len(tset) >= 3:
                cands.append(tva)
                if len(cands) > 1:
                    break
        if len(cands) == 1:
            jt_preds[rel["offset"]] = cands[0]
    return jt_preds


def _harvest_storage_rels(
    repo_root: Path,
    rec: dict,
    rel_cache: dict[str, object],
    w4_by_id: dict[str, dict],
    w3_by_id: dict[str, dict],
) -> tuple[list[dict], dict[str, str]]:
    """Collect ONLY compiled ELF relocation symbols & constants for one storage window."""
    rec_pre = _pre_wave5_view(rec)
    rels = _load_relocs_raw(repo_root, rec_pre.get("relocations"), rel_cache)
    if not rels:
        return [], {}
    start, end = _iv(rec["start"]), _iv(rec["end"])
    sym_by_off: dict[int, str] = {}
    const_by_off: dict[int, str] = {}
    consts_by_sym: dict[str, str] = {}

    def harvest_ri(ri: object) -> None:
        if not isinstance(ri, dict) or "path" not in ri or "pointer" not in ri:
            return
        p = ri["path"]
        if p not in rel_cache:
            rel_cache[p] = json.loads((repo_root / p).read_text(encoding="utf-8"))
        try:
            parent, nrels = _resolve_pointer(rel_cache[p], ri["pointer"], start, end)
        except Exception:
            return
        for r in nrels:
            off = int(r["offset"])
            s = r.get("symbol")
            if isinstance(s, str) and s and off not in sym_by_off:
                sym_by_off[off] = s
        if isinstance(parent, dict):
            for off, s in _extract_compiled_reloc_symbols(parent, nrels, start).items():
                if off not in sym_by_off:
                    sym_by_off[off] = s
            for ck in ("constants", "literals"):
                cm = parent.get(ck)
                if isinstance(cm, dict):
                    for k, v in cm.items():
                        if isinstance(v, str):
                            consts_by_sym.setdefault(k, v)
            od = parent.get("operand_data")
            if isinstance(od, list) and len(od) == len(nrels):
                for r, d in zip(nrels, od):
                    off = int(r["offset"])
                    if isinstance(d, dict) and isinstance(d.get("bytes"), str) and off not in const_by_off:
                        const_by_off[off] = d["bytes"]

    cur = rec_pre
    while isinstance(cur, dict):
        harvest_ri(cur.get("relocations"))
        cur = cur.get("prior_candidate")
    if rec["id"] in w4_by_id:
        t = w4_by_id[rec["id"]]
        harvest_ri({"path": t["relocations_path"], "pointer": t["relocations_pointer"]})
    if rec["id"] in w3_by_id:
        r3 = w3_by_id[rec["id"]]
        if "upstream_relocations" in r3:
            harvest_ri(r3["upstream_relocations"])
        elif "relocations_path" in r3:
            harvest_ri({"path": r3["relocations_path"], "pointer": r3["relocations_pointer"]})

    out = []
    for r in rels:
        nr = dict(r)
        off = int(nr["offset"])
        if not isinstance(nr.get("symbol"), str) and off in sym_by_off:
            nr["symbol"] = sym_by_off[off]
        if off in const_by_off:
            nr["_operand_bytes"] = const_by_off[off]
        out.append(nr)
    return out, consts_by_sym


def build_zero_peeking_oracles(repo_root: Path, blob: bytes, smap: dict[str, dict], reg: dict):
    """Phase 1: freeze all oracles strictly BEFORE touching any `storage` target `.text`."""
    plt_map, got_dyn_map, got_to_target, target_to_gots, got_lo, got_hi = _parse_elf_tables(blob, smap)
    rel_cache: dict[str, object] = {}
    src_cache: dict[str, bytes] = {}

    sym_dests: dict[tuple[str, str], Counter[int]] = defaultdict(Counter)
    sym_witnesses: dict[tuple[str, str], dict] = {}
    tmpl_dests: dict[tuple[int, bytes], dict[tuple[int, str], Counter[int]]] = defaultdict(
        lambda: defaultdict(Counter)
    )
    tmpl_witnesses: dict[tuple[int, bytes], dict[tuple[int, str], dict]] = defaultdict(dict)

    reg_fn_sources: dict[str, dict[int, tuple[str, str, str | None]]] = defaultdict(dict)
    non_s_by_va: dict[int, dict] = {}
    ev_files: set[str] = set()
    non_s_windows = 0

    for w in reg["windows"]:
        if w.get("target", "node115") != "node115" or w.get("component") == "storage":
            continue
        start, end = _iv(w["start"]), _iv(w["end"])
        non_s_by_va[start] = w
        lbl = w.get("label", "")
        if lbl:
            for tok in (lbl, lbl.split()[-1]):
                if _is_concrete_reg_fn_sym(tok):
                    reg_fn_sources[tok][start] = (w["id"], w.get("component", ""), None)
        ev = w.get("evidence")
        if isinstance(ev, str) and ev.endswith(".json"):
            ev_files.add(ev)

        rels = _load_relocs_enriched_non_target(repo_root, w, rel_cache)
        if not rels:
            continue
        try:
            src = _read_src(repo_root, w, src_cache)
        except Exception:
            continue
        if len(src) != (end - start):
            continue
        non_s_windows += 1
        masked = bytearray(src)
        valid_rels = []
        for r in rels:
            off = r["offset"]
            wlen = r.get("width", 4)
            k = r.get("kind") if r.get("kind") is not None else r.get("type")
            if wlen == 4 and off + 4 <= len(masked):
                masked[off : off + 4] = b"\x00\x00\x00\x00"
                if k in (2, 4, 9, 41, 42):
                    add = r.get("addend", -4)
                    raw = _read_va(blob, smap, start + off, 4)
                    if raw is not None:
                        dest = (start + off) + struct.unpack("<i", raw)[0] - add
                        kg = _kind_group(k)
                        valid_rels.append((off, kg, dest, k, add, r.get("symbol")))
                        cs = _norm_concrete_sym(r.get("symbol"))
                        if cs:
                            if kg == "GOT":
                                if got_lo <= dest < got_hi:
                                    sym_dests[(cs, kg)][dest] += 1
                                    if (cs, kg) not in sym_witnesses:
                                        sym_witnesses[(cs, kg)] = {
                                            "component": w.get("component"),
                                            "start": f"0x{start:x}",
                                            "end": f"0x{end:x}",
                                            "source": {
                                                "path": w["source"]["path"],
                                                "offset": w["source"].get("offset", 0),
                                                "length": w["source"].get("length", end - start),
                                            },
                                            "rel_offset": off,
                                            "rel_kind": k,
                                            "rel_addend": add,
                                            "symbol": r.get("symbol"),
                                            "derived_via_got_relative": False,
                                        }
                            else:
                                sym_dests[(cs, kg)][dest] += 1
                                if (cs, kg) not in sym_witnesses:
                                    sym_witnesses[(cs, kg)] = {
                                        "component": w.get("component"),
                                        "start": f"0x{start:x}",
                                        "end": f"0x{end:x}",
                                        "source": {
                                            "path": w["source"]["path"],
                                            "offset": w["source"].get("offset", 0),
                                            "length": w["source"].get("length", end - start),
                                        },
                                        "rel_offset": off,
                                        "rel_kind": k,
                                        "rel_addend": add,
                                        "symbol": r.get("symbol"),
                                        "derived_via_got_relative": False,
                                    }
        if valid_rels:
            mkey = (len(masked), bytes(masked))
            for off, kg, dest, k, add, _sym in valid_rels:
                tmpl_dests[mkey][(off, kg)][dest] += 1
                if (off, kg) not in tmpl_witnesses[mkey]:
                    tmpl_witnesses[mkey][(off, kg)] = {
                        "component": w.get("component"),
                        "start": f"0x{start:x}",
                        "end": f"0x{end:x}",
                        "source": {
                            "path": w["source"]["path"],
                            "offset": w["source"].get("offset", 0),
                            "length": w["source"].get("length", end - start),
                        },
                        "rel_offset": off,
                        "rel_kind": k,
                        "rel_addend": add,
                    }

    for ev in sorted(ev_files):
        p = repo_root / ev
        if not p.exists():
            continue
        try:
            jd = json.loads(p.read_bytes().decode("utf-8"))
        except Exception:
            continue
        items = []
        if isinstance(jd, dict):
            for k in ("records", "windows", "matches", "entries", "functions"):
                if isinstance(jd.get(k), list):
                    items.extend(jd[k])
        elif isinstance(jd, list):
            items = jd
        for it in items:
            if not isinstance(it, dict) or it.get("start") is None:
                continue
            try:
                st = _iv(it["start"])
            except Exception:
                continue
            wrec = non_s_by_va.get(st)
            if wrec is None:
                continue
            for sk in ("source_symbol", "compiled_symbol", "symbol", "mangled", "symbol_name", "name"):
                sv = it.get(sk)
                if _is_concrete_reg_fn_sym(sv):
                    reg_fn_sources[sv][st] = (wrec["id"], wrec.get("component", ""), ev)

    unanimous_sym: dict[tuple[str, str], tuple[int, int]] = {}
    for sk, cnt in sym_dests.items():
        if len(cnt) == 1:
            dest, n = next(iter(cnt.items()))
            unanimous_sym[sk] = (dest, n)

    # Bidirectional .rela.dyn R_X86_64_RELATIVE GOT <-> .text derivation (strictly zero-peeking)
    for (cs, kg), (dest, n) in list(unanimous_sym.items()):
        if kg == "GOT" and (cs, "PLT32") not in unanimous_sym and dest in got_to_target:
            unanimous_sym[(cs, "PLT32")] = (got_to_target[dest], n)
            w_got = dict(sym_witnesses[(cs, "GOT")])
            w_got["derived_via_got_relative"] = True
            sym_witnesses[(cs, "PLT32")] = w_got
    for (cs, kg), (dest, n) in list(unanimous_sym.items()):
        if kg == "PLT32" and (cs, "GOT") not in unanimous_sym and len(target_to_gots.get(dest, [])) == 1:
            unanimous_sym[(cs, "GOT")] = (target_to_gots[dest][0], n)
            w_plt = dict(sym_witnesses[(cs, "PLT32")])
            w_plt["derived_to_got_relative"] = True
            sym_witnesses[(cs, "GOT")] = w_plt

    unique_reg_fn: dict[str, tuple[int, str, str, str | None]] = {}
    for sym, va_map in reg_fn_sources.items():
        if len(va_map) == 1:
            tva, (wid, wcomp, wev) = next(iter(va_map.items()))
            unique_reg_fn[sym] = (tva, wid, wcomp, wev)

    return {
        "plt_map": plt_map,
        "got_dyn_map": got_dyn_map,
        "got_to_target": got_to_target,
        "target_to_gots": target_to_gots,
        "got_lo": got_lo,
        "got_hi": got_hi,
        "unanimous_sym": unanimous_sym,
        "sym_witnesses": sym_witnesses,
        "unique_reg_fn": unique_reg_fn,
        "tmpl_dests": tmpl_dests,
        "tmpl_witnesses": tmpl_witnesses,
        "non_s_windows": non_s_windows,
        "rel_cache": rel_cache,
        "src_cache": src_cache,
    }


def compute_wave5(repo_root: Path):
    blob = (repo_root / TARGET_REL).read_bytes()
    _require(len(blob) == TARGET_SIZE, f"target size mismatch: {len(blob)}")
    _require(hashlib.sha256(blob).hexdigest() == TARGET_SHA256, "target SHA-256 mismatch")
    smap = {s["name"]: s for s in sections(blob)}
    reg = bp.load_registry(repo_root)

    oracles = build_zero_peeking_oracles(repo_root, blob, smap, reg)
    plt_map = oracles["plt_map"]
    got_dyn_map = oracles["got_dyn_map"]
    target_to_gots = oracles["target_to_gots"]
    unanimous_sym = oracles["unanimous_sym"]
    sym_witnesses = oracles["sym_witnesses"]
    unique_reg_fn = oracles["unique_reg_fn"]
    tmpl_dests = oracles["tmpl_dests"]
    tmpl_witnesses = oracles["tmpl_witnesses"]
    rel_cache = oracles["rel_cache"]
    src_cache = oracles["src_cache"]

    ro_s = smap[".rodata"]
    rodata = blob[ro_s["offset"] : ro_s["offset"] + ro_s["size"]]
    ro_va = ro_s["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(rodata[: len(rodata) - (len(rodata) % 4)])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    w4_inputs_p = repo_root / "research/work-items/RE-009-i3910-storage-relocations-wave4/inputs.json"
    w4_by_id = {
        t["id"]: t for t in json.loads(w4_inputs_p.read_text(encoding="utf-8")).get("targets", [])
    } if w4_inputs_p.exists() else {}
    w3_comp_p = repo_root / "research/work-items/RE-009-i3910-storage-relocations-wave3/comparison.json"
    w3_by_id = {
        r["id"]: r
        for r in (
            json.loads(w3_comp_p.read_text(encoding="utf-8")).get("records")
            or json.loads(w3_comp_p.read_text(encoding="utf-8")).get("windows")
            or []
        )
    } if w3_comp_p.exists() else {}

    # Phase 2: Generate predictions purely from frozen oracles + unlinked source bytes (zero target .text reads!)
    s_wins = [
        w
        for w in reg["windows"]
        if w.get("target", "node115") == "node115"
        and w.get("component") == "storage"
        and w.get("relocations")
    ]
    s_wins.sort(key=lambda w: _iv(w["start"]))

    proposals = []
    for w in s_wins:
        w_pre = _pre_wave5_view(w)
        rels, consts = _harvest_storage_rels(repo_root, w_pre, rel_cache, w4_by_id, w3_by_id)
        if not rels:
            continue
        start, end = _iv(w["start"]), _iv(w["end"])
        src = _read_src(repo_root, w_pre, src_cache)
        if len(src) != (end - start):
            continue

        masked = bytearray(src)
        for r in rels:
            off = r["offset"]
            wlen = r.get("width", 4)
            if wlen == 4 and off + 4 <= len(masked):
                masked[off : off + 4] = b"\x00\x00\x00\x00"
        t_map = tmpl_dests.get((len(masked), bytes(masked)), {})
        jt_preds = _scan_rodata_jtables(src, start, end, rels, ro_arr, ro_va, md)
        tlsgd_paired_plt_offsets = {
            r["offset"] + 8
            for r in rels
            if (r.get("kind") if r.get("kind") is not None else r.get("type")) == 19
        }

        win_preds = []
        for idx_r, r in enumerate(rels):
            off = r["offset"]
            wlen = r.get("width", 4)
            k = r.get("kind") if r.get("kind") is not None else r.get("type")
            add = r.get("addend", -4)
            if (
                wlen != 4
                or off + 4 > len(src)
                or k not in (2, 4, 9, 41, 42)
                or "relaxation" in r
                or off in tlsgd_paired_plt_offsets
            ):
                continue
            kg = _kind_group(k)
            sym = r.get("symbol")
            pred = None
            oracle = None
            reg_key = None

            if isinstance(sym, str):
                s0 = TEXT_PREFIX_RE.sub("", sym)
                if kg == "PLT32" and sym in plt_map:
                    pred, oracle = plt_map[sym], "elf_plt"
                elif kg == "GOT" and sym in got_dyn_map:
                    pred, oracle = got_dyn_map[sym], "elf_got_dyn"
                elif sym in unique_reg_fn or s0 in unique_reg_fn:
                    rk = sym if sym in unique_reg_fn else s0
                    tva = unique_reg_fn[rk][0]
                    if kg in ("PLT32", "PC32"):
                        pred, oracle, reg_key = tva, "non_s_reg_fn", rk
                    elif kg == "GOT" and len(target_to_gots.get(tva, [])) == 1:
                        pred, oracle, reg_key = target_to_gots[tva][0], "non_s_reg_fn_got", rk
            if pred is None:
                cs = _norm_concrete_sym(sym)
                if cs and (cs, kg) in unanimous_sym:
                    pred, oracle = unanimous_sym[(cs, kg)][0], "non_s_sym"
            if pred is None and (off, kg) in t_map:
                cnt = t_map[(off, kg)]
                if len(cnt) == 1:
                    dest, nwit = next(iter(cnt.items()))
                    if nwit >= 2 or dest in plt_map.values() or dest in got_dyn_map.values():
                        pred, oracle = dest, "non_s_tmpl"
            if pred is None and isinstance(sym, str) and sym in consts:
                val = consts[sym]
                if isinstance(val, str):
                    try:
                        raw_c = bytes.fromhex(val)
                    except ValueError:
                        raw_c = val.encode("utf-8")
                    if len(raw_c) >= 4:
                        idx_ro = rodata.find(raw_c)
                        if idx_ro != -1 and rodata.find(raw_c, idx_ro + 1) == -1:
                            pred, oracle = ro_va + idx_ro, "rodata_const"
            if pred is None and "_operand_bytes" in r:
                raw_c = bytes.fromhex(r["_operand_bytes"])
                if len(raw_c) >= 4:
                    idx_ro = rodata.find(raw_c)
                    if idx_ro != -1 and rodata.find(raw_c, idx_ro + 1) == -1:
                        pred, oracle = ro_va + idx_ro, "rodata_operand"
            if pred is None and off in jt_preds:
                tva = jt_preds[off]
                disp = tva - (start + off) - 4
                if -0x80000000 <= disp <= 0x7FFFFFFF and src[off : off + 4] != struct.pack("<i", disp):
                    win_preds.append((idx_r, off, k, add, tva, disp, "rodata_jtable", sym, None))
                continue

            if pred is None:
                continue
            disp = pred - (start + off) + add
            if -0x80000000 <= disp <= 0x7FFFFFFF and src[off : off + 4] != struct.pack("<i", disp):
                win_preds.append((idx_r, off, k, add, pred, disp, oracle, sym, reg_key))

        if win_preds:
            proposals.append((w, w_pre, rels, src, bytes(masked), win_preds))

    # Phase 3: Evaluate frozen predictions against target `.text` and run controls!
    placed_buf = bytearray()
    records = []
    oracle_counts = Counter()
    used_sym_anchors: dict[str, dict] = {}
    used_reg_fn_anchors: dict[str, dict] = {}
    used_tmpl_anchors: dict[str, dict] = {}
    total_proposed = 0
    total_accepted = 0
    total_rejected = 0
    total_raw_before = 0
    total_raw_after = 0
    newly_raw_equal = 0
    shift_controls_passed = 0
    bitflip_controls_passed = 0
    reversibility_passed = 0

    for w, w_pre, rels, src, masked_bytes, win_preds in proposals:
        start, end = _iv(w["start"]), _iv(w["end"])
        tgt = _read_va(blob, smap, start, end - start)
        _require(tgt is not None and len(tgt) == len(src), f"target slice missing for 0x{start:x}")

        out_bytes = bytearray(src)
        placed_indices = set()
        placed_list = []
        raw_before = sum(1 for a, b in zip(src, tgt) if a == b)
        mkey = (len(masked_bytes), masked_bytes)
        msha = hashlib.sha256(masked_bytes).hexdigest()

        for idx_r, off, k, add, dest, disp, oracle, sym, reg_key in win_preds:
            total_proposed += 1
            enc = struct.pack("<i", disp)
            shift_disp = disp + 8
            shift_enc = struct.pack("<i", shift_disp) if -0x80000000 <= shift_disp <= 0x7FFFFFFF else b""
            _require(shift_enc != tgt[off : off + 4], f"+8 shift control failed at 0x{start:x}+{off}")
            shift_controls_passed += 1

            if enc == tgt[off : off + 4]:
                out_bytes[off : off + 4] = enc
                placed_indices.add(idx_r)
                total_accepted += 1
                oracle_counts[oracle] += 1
                kg = _kind_group(k)
                if oracle == "non_s_sym":
                    cs = _norm_concrete_sym(sym)
                    akey = f"{kg}|{cs}"
                    if akey not in used_sym_anchors and (cs, kg) in sym_witnesses:
                        used_sym_anchors[akey] = sym_witnesses[(cs, kg)]
                elif oracle in ("non_s_reg_fn", "non_s_reg_fn_got"):
                    if reg_key and reg_key not in used_reg_fn_anchors:
                        tva, wid, wcomp, wev = unique_reg_fn[reg_key]
                        used_reg_fn_anchors[reg_key] = {
                            "witness_id": wid,
                            "component": wcomp,
                            "start": f"0x{tva:x}",
                            "evidence_path": wev,
                        }
                elif oracle == "non_s_tmpl":
                    tkey = f"{msha}|{off}|{kg}"
                    if tkey not in used_tmpl_anchors and (off, kg) in tmpl_witnesses.get(mkey, {}):
                        used_tmpl_anchors[tkey] = tmpl_witnesses[mkey][(off, kg)]
                placed_list.append(
                    {
                        "offset": off,
                        "width": 4,
                        "kind": k,
                        "addend": add,
                        "destination": f"0x{dest:x}",
                        "oracle": oracle,
                        "symbol": sym if isinstance(sym, str) else None,
                    }
                )
            else:
                total_rejected += 1

        if not placed_list:
            continue

        surviving = []
        for idx_r, r in enumerate(rels):
            if idx_r in placed_indices:
                continue
            sr = {k: v for k, v in r.items() if not k.startswith("_")}
            if "width" not in sr:
                sr["width"] = 4
            surviving.append(sr)

        cmp_res = bp.compare(bytes(out_bytes), tgt, surviving)
        _require(
            cmp_res["relocation_qualified"] and cmp_res["bytes"] == len(tgt),
            f"byte_progress.compare failed for 0x{start:x}: {cmp_res}",
        )

        restored = bytearray(out_bytes)
        for p in placed_list:
            o = p["offset"]
            restored[o : o + 4] = src[o : o + 4]
        _require(bytes(restored) == src, f"reversibility failed for 0x{start:x}")
        reversibility_passed += 1

        corrupted = bytearray(out_bytes)
        corrupted[placed_list[0]["offset"]] ^= 1
        bad_cmp = bp.compare(bytes(corrupted), tgt, surviving)
        _require(not bad_cmp["relocation_qualified"], f"1-bit flip control not rejected for 0x{start:x}")
        bitflip_controls_passed += 1

        raw_after = cmp_res["raw_equal_bytes"]
        if raw_after <= raw_before:
            continue

        buf_off = len(placed_buf)
        placed_buf.extend(out_bytes)
        total_raw_before += raw_before
        total_raw_after += raw_after
        if raw_after == len(tgt) and raw_before < len(tgt):
            newly_raw_equal += 1

        prior_src = {
            "path": w_pre["source"]["path"],
            "offset": w_pre["source"].get("offset", 0),
            "length": w_pre["source"].get("length", end - start),
        }
        prior_enriched_syms = {
            str(r["offset"]): r["symbol"] for r in rels if isinstance(r.get("symbol"), str)
        }
        records.append(
            {
                "id": w["id"],
                "start": f"0x{start:x}",
                "end": f"0x{end:x}",
                "size": end - start,
                "dependency": w.get("dependency"),
                "source_offset": buf_off,
                "source_length": len(out_bytes),
                "prior_source_path": w_pre["source"]["path"],
                "prior_source": prior_src,
                "prior_relocations": w_pre.get("relocations"),
                "prior_enriched_symbols": prior_enriched_syms,
                "prior_source_body_sha256": hashlib.sha256(src).hexdigest(),
                "placed_body_sha256": hashlib.sha256(out_bytes).hexdigest(),
                "target_body_sha256": hashlib.sha256(tgt).hexdigest(),
                "raw_equal_before": raw_before,
                "raw_equal_after": raw_after,
                "raw_gain": raw_after - raw_before,
                "total_relocations": len(rels),
                "placed_count": len(placed_list),
                "surviving_count": len(surviving),
                "newly_raw_equal": raw_after == len(tgt) and raw_before < len(tgt),
                "placed_relocations": placed_list,
                "surviving_relocations": surviving,
            }
        )

    _require(total_rejected == 0, f"expected 0 rejected relocations, got {total_rejected}")

    summary = {
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "component": "storage",
        "non_storage_witness_windows": oracles["non_s_windows"],
        "upgraded_windows": len(records),
        "upgraded_bytes": sum(r["size"] for r in records),
        "proposed_relocations": total_proposed,
        "placed_relocations": total_accepted,
        "rejected_relocations": total_rejected,
        "oracle_counts": dict(sorted(oracle_counts.items())),
        "raw_equal_before": total_raw_before,
        "raw_equal_after": total_raw_after,
        "raw_gain_bytes": total_raw_after - total_raw_before,
        "newly_100_percent_raw_equal_windows": newly_raw_equal,
        "controls": {
            "reversibility_passed": reversibility_passed,
            "shift_plus8_rejected": shift_controls_passed,
            "bitflip_rejected": bitflip_controls_passed,
        },
        "placed_bin_sha256": hashlib.sha256(placed_buf).hexdigest(),
        "placed_bin_bytes": len(placed_buf),
        "witness_anchors": {
            "sym": dict(sorted(used_sym_anchors.items())),
            "reg_fn": dict(sorted(used_reg_fn_anchors.items())),
            "tmpl": dict(sorted(used_tmpl_anchors.items())),
        },
        "records": records,
    }
    return bytes(placed_buf), summary


def check_committed(repo_root: Path) -> tuple[bytes, dict]:
    """Self-contained zero-peeking verification of committed placed.bin and comparison.json.

    Re-derives every placed relocation strictly from pure ELF tables (.plt/.rela.plt,
    .rela.dyn, .rodata) and immutable non-storage witness anchors BEFORE reading a
    single byte of target `storage` `.text`. Immune to future registry promotions.
    """
    comm_bin = (PACKET_DIR / "placed.bin").read_bytes()
    comm_json = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))

    blob = (repo_root / TARGET_REL).read_bytes()
    _require(len(blob) == TARGET_SIZE, f"target size mismatch: {len(blob)}")
    _require(hashlib.sha256(blob).hexdigest() == TARGET_SHA256, "target SHA-256 mismatch")
    smap = {s["name"]: s for s in sections(blob)}
    plt_map, got_dyn_map, got_to_target, target_to_gots, got_lo, got_hi = _parse_elf_tables(blob, smap)

    reg = bp.load_registry(repo_root)
    reg_by_id = {w["id"]: w for w in reg["windows"]}
    s_ranges = [(_iv(r["start"]), _iv(r["end"])) for r in comm_json["records"]]

    def _verify_disjoint_range(comp: str | None, ws: int, we: int | None = None) -> None:
        _require(comp != "storage", f"witness anchor belongs to storage at 0x{ws:x}")
        for ts, te in s_ranges:
            if we is None:
                _require(not (ts <= ws < te), f"witness 0x{ws:x} overlaps storage 0x{ts:x}..0x{te:x}")
            else:
                _require(we <= ts or ws >= te, f"witness 0x{ws:x}..0x{we:x} overlaps storage 0x{ts:x}..0x{te:x}")

    def _verify_witness(anc: dict) -> tuple[int, bytes]:
        ws, we = _iv(anc["start"]), _iv(anc["end"])
        _verify_disjoint_range(anc.get("component"), ws, we)
        src_ref = anc["source"]
        sp = src_ref["path"]
        p = repo_root / sp
        raw_file = (
            bytes.fromhex(p.read_text(encoding="utf-8").strip())
            if sp.endswith(".hex")
            else p.read_bytes()
        )
        wsrc = raw_file[src_ref["offset"] : src_ref["offset"] + src_ref["length"]]
        _require(len(wsrc) == we - ws, f"witness length mismatch at 0x{ws:x}")
        raw_disp = _read_va(blob, smap, ws + anc["rel_offset"], 4)
        _require(raw_disp is not None, f"witness VA missing at 0x{ws + anc['rel_offset']:x}")
        dest = (ws + anc["rel_offset"]) + struct.unpack("<i", raw_disp)[0] - anc["rel_addend"]
        return dest, wsrc

    # Phase 1: Re-derive frozen oracles strictly from pure ELF + immutable non-storage anchors.
    sym_oracle: dict[tuple[str, str], int] = {}
    for akey, anc in comm_json["witness_anchors"]["sym"].items():
        kg, cs = akey.split("|", 1)
        _require(_norm_concrete_sym(anc.get("symbol")) == cs, f"anchor symbol mismatch: {akey}")
        dest, _wsrc = _verify_witness(anc)
        if anc.get("derived_via_got_relative"):
            _require(got_lo <= dest < got_hi and dest in got_to_target, f"invalid GOT relative anchor {akey}")
            dest = got_to_target[dest]
        elif anc.get("derived_to_got_relative"):
            gots = target_to_gots.get(dest, [])
            _require(len(gots) == 1, f"invalid PLT->GOT relative anchor {akey}")
            dest = gots[0]
        elif kg == "GOT":
            _require(got_lo <= dest < got_hi, f"GOT anchor out of .got bounds: {akey} -> 0x{dest:x}")
        sym_oracle[(cs, kg)] = dest

    ev_cache: dict[str, object] = {}
    reg_fn_oracle: dict[str, int] = {}
    for sym, anc in comm_json["witness_anchors"]["reg_fn"].items():
        _require(_is_concrete_reg_fn_sym(sym), f"non-concrete reg_fn anchor: {sym}")
        wid = anc["witness_id"]
        wstart = _iv(anc["start"])
        live = reg_by_id.get(wid)
        _require(live is not None, f"reg_fn witness {wid} missing from registry")
        _require(_iv(live["start"]) == wstart, f"reg_fn witness {wid} start drifted")
        _verify_disjoint_range(live.get("component"), wstart, _iv(live["end"]))
        verified = False
        lbl = live.get("label", "")
        if sym == lbl or sym == (lbl.split()[-1] if lbl else ""):
            verified = True
        elif anc.get("evidence_path"):
            evp = anc["evidence_path"]
            if evp not in ev_cache:
                ev_cache[evp] = json.loads((repo_root / evp).read_bytes().decode("utf-8"))
            jd = ev_cache[evp]
            items = []
            if isinstance(jd, dict):
                for k in ("records", "windows", "matches", "entries", "functions"):
                    if isinstance(jd.get(k), list):
                        items.extend(jd[k])
            elif isinstance(jd, list):
                items = jd
            for it in items:
                if not isinstance(it, dict) or it.get("start") is None:
                    continue
                if _parse_addr(it["start"]) != wstart:
                    continue
                for sk in ("source_symbol", "compiled_symbol", "symbol", "mangled", "symbol_name", "name"):
                    if it.get(sk) == sym:
                        verified = True
                        break
                if verified:
                    break
        _require(verified, f"reg_fn witness {wid} could not be re-verified for {sym}")
        reg_fn_oracle[sym] = wstart

    tmpl_oracle: dict[tuple[str, int, str], int] = {}
    for tkey, anc in comm_json["witness_anchors"]["tmpl"].items():
        msha, off_s, kg = tkey.split("|")
        dest, _wsrc = _verify_witness(anc)
        tmpl_oracle[(msha, int(off_s), kg)] = dest

    ro_s = smap[".rodata"]
    rodata = blob[ro_s["offset"] : ro_s["offset"] + ro_s["size"]]
    ro_va = ro_s["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(rodata[: len(rodata) - (len(rodata) % 4)])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    rel_cache: dict[str, object] = {}
    src_cache: dict[str, bytes] = {}

    # Phase 2: Blindly reconstruct every upgraded window BEFORE reading any storage target `.text`.
    rebuilt_buf = bytearray()
    phase2_items = []
    for rec in comm_json["records"]:
        start, end = _iv(rec["start"]), _iv(rec["end"])
        ps = rec["prior_source"]
        sp = ps["path"]
        if sp not in src_cache:
            p = repo_root / sp
            src_cache[sp] = (
                bytes.fromhex(p.read_text(encoding="utf-8").strip())
                if sp.endswith(".hex")
                else p.read_bytes()
            )
        src = src_cache[sp][ps["offset"] : ps["offset"] + ps["length"]]
        _require(
            hashlib.sha256(src).hexdigest() == rec["prior_source_body_sha256"],
            f"prior_source SHA-256 mismatch at {rec['start']}",
        )
        raw_rels = _load_relocs_raw(repo_root, rec["prior_relocations"], rel_cache)
        enriched_map = rec.get("prior_enriched_symbols", {})
        rels = []
        for r in raw_rels:
            nr = dict(r)
            if not isinstance(nr.get("symbol"), str) and str(nr["offset"]) in enriched_map:
                nr["symbol"] = enriched_map[str(nr["offset"])]
            rels.append(nr)

        masked = bytearray(src)
        for r in rels:
            off = r["offset"]
            if r.get("width", 4) == 4 and off + 4 <= len(masked):
                masked[off : off + 4] = b"\x00\x00\x00\x00"
        msha = hashlib.sha256(masked).hexdigest()

        consts = {}
        ri = rec["prior_relocations"]
        if isinstance(ri, dict):
            doc = rel_cache.get(ri["path"])
            if doc:
                cur = doc
                for k in ri["pointer"][:-1]:
                    cur = cur[k]
                if isinstance(cur, dict):
                    consts = cur.get("constants") or cur.get("literals") or {}
        jt_preds = _scan_rodata_jtables(src, start, end, rels, ro_arr, ro_va, md)

        out_bytes = bytearray(src)
        placed_offs = []
        for p_rec in rec["placed_relocations"]:
            off = p_rec["offset"]
            k = p_rec["kind"]
            add = p_rec["addend"]
            oracle = p_rec["oracle"]
            sym = p_rec["symbol"]
            kg = _kind_group(k)
            pred = None
            if oracle == "elf_plt":
                pred = plt_map[sym]
            elif oracle == "elf_got_dyn":
                pred = got_dyn_map[sym]
            elif oracle == "non_s_reg_fn":
                s0 = TEXT_PREFIX_RE.sub("", sym)
                pred = reg_fn_oracle.get(sym, reg_fn_oracle.get(s0))
            elif oracle == "non_s_reg_fn_got":
                s0 = TEXT_PREFIX_RE.sub("", sym)
                tva = reg_fn_oracle.get(sym, reg_fn_oracle.get(s0))
                gots = target_to_gots.get(tva, [])
                _require(len(gots) == 1, f"unique GOT missing for {sym}")
                pred = gots[0]
            elif oracle == "non_s_sym":
                pred = sym_oracle[(_norm_concrete_sym(sym), kg)]
            elif oracle == "non_s_tmpl":
                pred = tmpl_oracle[(msha, off, kg)]
            elif oracle == "rodata_const":
                val = consts[sym]
                try:
                    raw_c = bytes.fromhex(val)
                except ValueError:
                    raw_c = val.encode("utf-8")
                idx_ro = rodata.find(raw_c)
                _require(idx_ro != -1 and rodata.find(raw_c, idx_ro + 1) == -1, f"rodata_const not unique at {rec['start']}+{off}")
                pred = ro_va + idx_ro
            elif oracle == "rodata_jtable":
                pred = jt_preds[off]
            else:
                raise RuntimeError(f"unknown oracle {oracle}")

            _require(f"0x{pred:x}" == p_rec["destination"], f"oracle mismatch at {rec['start']}+{off}")
            disp = (pred - (start + off) - 4) if oracle == "rodata_jtable" else (pred - (start + off) + add)
            out_bytes[off : off + 4] = struct.pack("<i", disp)
            placed_offs.append((off, disp))

        _require(len(rebuilt_buf) == rec["source_offset"], f"buffer offset mismatch at {rec['start']}")
        rebuilt_buf.extend(out_bytes)
        phase2_items.append((rec, src, bytes(out_bytes), placed_offs))

    _require(bytes(rebuilt_buf) == comm_bin, "rebuilt placed.bin does not match committed placed.bin")
    _require(
        hashlib.sha256(comm_bin).hexdigest() == comm_json["placed_bin_sha256"],
        "committed placed.bin SHA-256 mismatch",
    )

    # Phase 3: Read storage target `.text` and verify byte_progress.compare + all controls.
    for rec, src, out_bytes, placed_offs in phase2_items:
        start, end = _iv(rec["start"]), _iv(rec["end"])
        tgt = _read_va(blob, smap, start, end - start)
        _require(
            tgt is not None and hashlib.sha256(tgt).hexdigest() == rec["target_body_sha256"],
            f"target mismatch at {rec['start']}",
        )
        _require(
            hashlib.sha256(out_bytes).hexdigest() == rec["placed_body_sha256"],
            f"placed SHA mismatch at {rec['start']}",
        )
        cmp_res = bp.compare(out_bytes, tgt, rec["surviving_relocations"])
        _require(
            cmp_res["relocation_qualified"] and cmp_res["raw_equal_bytes"] == rec["raw_equal_after"],
            f"byte_progress.compare failed at {rec['start']}: {cmp_res}",
        )
        restored = bytearray(out_bytes)
        for off, _disp in placed_offs:
            restored[off : off + 4] = src[off : off + 4]
        _require(bytes(restored) == src, f"reversibility failed at {rec['start']}")
        for off, disp in placed_offs:
            shift_disp = disp + 8
            shift_enc = struct.pack("<i", shift_disp) if -0x80000000 <= shift_disp <= 0x7FFFFFFF else b""
            _require(shift_enc != tgt[off : off + 4], f"+8 shift control failed at {rec['start']}+{off}")
        corrupted = bytearray(out_bytes)
        corrupted[placed_offs[0][0]] ^= 1
        _require(
            not bp.compare(bytes(corrupted), tgt, rec["surviving_relocations"])["relocation_qualified"],
            f"1-bit flip control failed at {rec['start']}",
        )

    return comm_bin, comm_json


def stage_check(repo_root: Path, placed_bytes: bytes, summary: dict) -> dict:
    """Verify staged byte_progress.compare() accepts all upgraded windows cleanly."""
    reg = bp.load_registry(repo_root)
    by_start = {_iv(r["start"]): r for r in summary["records"]}
    work_dir = repo_root / "work/i3910"
    work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work_dir) as tmp:
        tdir = Path(tmp)
        pbin = tdir / "placed.bin"
        cjson = tdir / "comparison.json"
        pbin.write_bytes(placed_bytes)
        cjson.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")

        staged = copy.deepcopy(reg)
        staged.pop("shards", None)
        idx_by_start = {_iv(r["start"]): i for i, r in enumerate(summary["records"])}
        patched = 0
        for w in staged["windows"]:
            if w.get("target", "node115") != "node115" or w.get("component") != "storage":
                continue
            s = _iv(w["start"])
            if s not in by_start:
                continue
            rec = by_start[s]
            w["source"] = {
                "path": str(pbin.relative_to(repo_root)),
                "offset": rec["source_offset"],
                "length": rec["source_length"],
            }
            w["relocations"] = {
                "path": str(cjson.relative_to(repo_root)),
                "pointer": ["records", idx_by_start[s], "surviving_relocations"],
            }
            patched += 1
        _require(patched == len(by_start), f"staged patch count {patched} != {len(by_start)}")

        blob = (repo_root / TARGET_REL).read_bytes()
        smap = {s["name"]: s for s in sections(blob)}
        verified = 0
        for rec in summary["records"]:
            s, e = _iv(rec["start"]), _iv(rec["end"])
            tgt = _read_va(blob, smap, s, e - s)
            src = placed_bytes[rec["source_offset"] : rec["source_offset"] + rec["source_length"]]
            res = bp.compare(src, tgt, rec["surviving_relocations"])
            _require(
                res["relocation_qualified"] and res["raw_equal_bytes"] == rec["raw_equal_after"],
                f"stage verify mismatch at {rec['start']}",
            )
            verified += 1
        return {"patched": patched, "verified": verified}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Discover and write placed.bin and comparison.json")
    ap.add_argument("--check", action="store_true", help="Zero-peeking verification of committed artifacts")
    ap.add_argument("--stage-check", action="store_true", help="Verify staged byte_progress.compare")
    args = ap.parse_args()

    if args.write:
        placed_bytes, summary = compute_wave5(REPO_ROOT)
        (PACKET_DIR / "placed.bin").write_bytes(placed_bytes)
        (PACKET_DIR / "comparison.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Wrote placed.bin ({len(placed_bytes)} B) and comparison.json ({summary['upgraded_windows']} windows)")

    if args.check or not args.write:
        placed_bytes, summary = check_committed(REPO_ROOT)
        print(
            f"OK: {summary['upgraded_windows']} windows ({summary['upgraded_bytes']} B), "
            f"{summary['placed_relocations']}/{summary['proposed_relocations']} relocs placed "
            f"(0 rejected), +{summary['raw_gain_bytes']} B raw-equal "
            f"({summary['newly_100_percent_raw_equal_windows']} newly 100% raw-equal), "
            f"oracles={summary['oracle_counts']}"
        )

    if args.stage_check:
        placed_bytes = (PACKET_DIR / "placed.bin").read_bytes()
        summary = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        st = stage_check(REPO_ROOT, placed_bytes, summary)
        print(f"STAGE-CHECK OK: {st}")


if __name__ == "__main__":
    main()
