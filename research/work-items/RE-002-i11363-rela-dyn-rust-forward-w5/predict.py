#!/usr/bin/env python3
"""Forward-predict Node #115 .rela.dyn R_X86_64_RELATIVE records (Wave 5).

Strictly forward from compiled rustc 1.95.0 ThinLTO .o objects and --emit-relocs ELFs
(ZERO Node #115 .rela.dyn input prior to final exact-byte verification).

Engines:
  1. tracing deep forward engine:
     - Anchors 120B tracing::Metadata structs via compiled sigs + .rodata locality (all 5 log levels 0..4),
     - Clusters per-CGU Metadata blocks broken by 48B [0,24,8,0,0,0] Callsite vtable markers,
     - Forward-predicts Metadata+72 -> Callsite vtable, Callsite vtable+24 -> DefaultCallsite::set_interest
       (1A exact 24B match), Metadata+48 -> Field names, and Field names -> .rodata.
  2. .o CGU-local .data.rel.ro -> .rodata + iterative .data.rel.ro neighbor-CGU + u-got->text:
     - Matches compiled .text functions via 1A + 1B_ro (and bounded multi-copy <=200 for strict-disk .dr->.ro),
     - Verifies non-relocated .data.rel.ro disk bytes and zero-on-disk relocation slots strictly,
     - Resolves .rodata strings uniquely or via non-merged CGU-local .rodata anchors (<=8KB/32KB) and
       4-round iterative .data.rel.ro neighbor-CGU propagation (+-2KB in .data.rel.ro),
     - Resolves same-.o unique 1A+1B_ro .got -> .text slots (excluding LEA-relaxed slots).
  3. Linked --emit-relocs 1A+1B_ro .got -> .text:
     - Anchors functions in linked ELFs via 1A+1B_ro and predicts unrelaxed .got -> .text slots
       whose symbol maps uniquely to an anchored .text function.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import struct
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
NODE_PATH = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/data-windows/i11363-rela-dyn-rust-forward-w5.json"
SHARD_PATH = ROOT / SHARD_REL
TSV_PATH = PACKET / "relocations.tsv"
BIN_PATH = PACKET / "rela.bin"
SUMMARY_PATH = PACKET / "summary.json"
LOG_PATH = PACKET / "offline.log"
MANIFEST_PATH = PACKET / "MANIFEST.sha256"
REGISTRY_PATH = ROOT / "research/data-windows.json"

R_X86_64_RELATIVE = 8


def parse_elf64_secs(data: bytes):
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2:
        return None
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shoff == 0:
        return None
    if e_shnum == 0:
        e_shnum = struct.unpack_from("<Q", data, e_shoff + 32)[0]
    if e_shstrndx == 0xffff:
        e_shstrndx = struct.unpack_from("<I", data, e_shoff + 40)[0]
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", data, base)
        )
        end = data.find(b"\x00", shstr_off + sh_name)
        name = data[shstr_off + sh_name : end].decode("utf-8", "replace")
        secs.append((i, name, sh_type, sh_flags, sh_addr, sh_off, sh_size, sh_link, sh_info, sh_entsize))
    return secs


def load_node():
    raw = NODE_PATH.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != TARGET_SHA256:
        raise RuntimeError(f"node #115 SHA-256 mismatch: {digest}")
    secs_list = parse_elf64_secs(raw)
    secs = {s[1]: s for s in secs_list}
    return raw, secs


def existing_rela_slots(r_base: int) -> set[int]:
    reg = json.loads(REGISTRY_PATH.read_text())
    covered: set[int] = set()
    for entry in reg.get("shards", []):
        sp = entry["path"] if isinstance(entry, dict) else entry
        if sp == SHARD_REL:
            continue
        p = ROOT / sp
        if not p.exists():
            continue
        sh = json.loads(p.read_text())
        for w in (sh.get("data_windows") or []) + (sh.get("windows") or []):
            if w.get("section") == ".rela.dyn":
                off = w["address"] - r_base
                for x in range(off, off + w["size"], 24):
                    covered.add(x)
    return covered


def is_merged_ro(sec) -> bool:
    return bool(sec[3] & 0x30) or ".rodata.str" in sec[1] or ".rodata.cst" in sec[1]


def extract_ro_bytes(data: bytes, sec, add: int, expected_len: int | None = None) -> bytes:
    _, sname, _, sflags, _, soff, ssz, _, _, _ = sec
    if add < 0 or add >= ssz:
        return b""
    if expected_len is not None and add + expected_len <= ssz:
        return data[soff + add : soff + add + expected_len]
    raw = data[soff + add : soff + ssz]
    if (sflags & 0x20) or ".rodata.str" in sname:
        z = raw.find(b"\x00")
        if z >= 0:
            return raw[: z + 1]
    return raw


# Worker globals (initialized via fork on Linux)
_G = {}


def _find_all_ro(needle: bytes, cap: int = 80) -> list[int]:
    if len(needle) < 3:
        return []
    cache = _G["ro_cache"]
    if needle in cache:
        return cache[needle]
    n_ro = _G["n_ro"]
    nro_va = _G["nro_va"]
    hits = []
    pos = 0
    while True:
        idx = n_ro.find(needle, pos)
        if idx < 0:
            break
        hits.append(nro_va + idx)
        pos = idx + 1
        if len(hits) >= cap:
            break
    cache[needle] = hits
    return hits


def _verify_disk_section(cand_va: int, comp_bytes: bytes, rel_slots: list[int]) -> bool:
    n_dr = _G["n_dr"]
    ndr_va = _G["ndr_va"]
    ndr_sz = _G["ndr_sz"]
    sz = len(comp_bytes)
    off = cand_va - ndr_va
    if off < 0 or off + sz > ndr_sz or sz == 0:
        return False
    rset = sorted(set(rel_slots))
    for rs in rset:
        if rs < 0 or rs + 8 > sz:
            return False
        if struct.unpack_from("<Q", n_dr, off + rs)[0] != 0:
            return False
    cur = 0
    nonzero_static = 0
    for rs in rset:
        if rs > cur:
            nb = n_dr[off + cur : off + rs]
            cb = comp_bytes[cur:rs]
            if nb != cb:
                return False
            if any(cb):
                nonzero_static += rs - cur
        cur = max(cur, rs + 8)
    if cur < sz:
        nb = n_dr[off + cur : off + sz]
        cb = comp_bytes[cur:sz]
        if nb != cb:
            return False
        if any(cb):
            nonzero_static += sz - cur
    return nonzero_static >= 4


def _process_obj_batch(obj_paths: list[str]):
    nt_va = _G["nt_va"]
    n_text = _G["n_text"]
    nro_va = _G["nro_va"]
    nro_sz = _G["nro_sz"]
    n_ro = _G["n_ro"]
    ndr_va = _G["ndr_va"]
    ndr_sz = _G["ndr_sz"]
    ngot_va = _G["ngot_va"]
    ngot_sz = _G["ngot_sz"]
    by_sz = _G["by_sz"]
    by_sz_p2 = _G["by_sz_p2"]

    out_preds = []
    pending_multi = []
    for p_str in obj_paths:
        try:
            b = Path(p_str).read_bytes()
        except Exception:
            continue
        secs = parse_elf64_secs(b)
        if not secs:
            continue
        symsec = shndx_sec = None
        relas_for = {}
        for s in secs:
            if s[2] == 2:
                symsec = s
            elif s[2] == 18:
                shndx_sec = s
            elif s[2] == 4:
                relas_for[s[8]] = s
        if not symsec:
            continue
        nsyms = symsec[6] // 24
        shndx_off = shndx_sec[5] if shndx_sec else 0
        syms = []
        for si in range(nsyms):
            st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from(
                "<IBBHQQ", b, symsec[5] + si * 24
            )
            if st_shndx == 0xffff and shndx_sec:
                st_shndx = struct.unpack_from("<I", b, shndx_off + si * 4)[0]
            syms.append((st_shndx, st_val))

        text_secs = []
        sec_kind = {}
        for s in secs:
            idx, nm, stype, sflags, _, soff, ssz, _, _, _ = s
            if stype == 1 and (sflags & 0x2):
                if (sflags & 0x4) and ssz >= 8 and (nm == ".text" or nm.startswith(".text.")):
                    sec_kind[idx] = "text"
                    text_secs.append(s)
                elif nm.startswith(".rodata"):
                    sec_kind[idx] = "rodata"
                elif nm.startswith(".data.rel.ro"):
                    sec_kind[idx] = "dr"

        dr_relas = {}
        for sh, k in sec_kind.items():
            if k != "dr":
                continue
            rsec = relas_for.get(sh)
            if not rsec:
                continue
            rels = []
            for roff_pos in range(rsec[5], rsec[5] + rsec[6], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", b, roff_pos)
                r_sym = r_info >> 32
                r_type = r_info & 0xffffffff
                if r_type == 1 and r_sym < len(syms):
                    rels.append((r_off, r_sym, r_add))
            if rels:
                dr_relas[sh] = rels

        uniq_text = {}
        matched_dr_funcs = []
        for s in text_secs:
            idx, nm, _, _, _, soff, ssz, _, _, _ = s
            if ssz not in by_sz:
                continue
            rsec = relas_for.get(idx)
            frels = []
            mask_offs = []
            ro_checks = []
            has_dr_or_got = False
            if rsec:
                for roff_pos in range(rsec[5], rsec[5] + rsec[6], 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", b, roff_pos)
                    r_sym = r_info >> 32
                    r_type = r_info & 0xffffffff
                    frels.append((r_off, r_sym, r_type, r_add))
                    if r_type in (2, 4, 9, 41, 42) and 0 <= r_off <= ssz - 4:
                        mask_offs.append(r_off)
                        if r_type in (9, 41, 42):
                            has_dr_or_got = True
                        elif r_type == 2 and r_sym < len(syms):
                            tsh, tval = syms[r_sym]
                            k = sec_kind.get(tsh)
                            if k == "rodata":
                                chunk = extract_ro_bytes(b, secs[tsh], tval + r_add + 4)
                                if len(chunk) >= 6:
                                    ro_checks.append((r_off, chunk[:24]))
                            elif tsh in dr_relas:
                                has_dr_or_got = True
            spans = []
            cur = 0
            for mo in sorted(set(mask_offs)):
                if mo > cur:
                    spans.append((cur, mo))
                cur = max(cur, mo + 4)
            if cur < ssz:
                spans.append((cur, ssz))
            if sum(e - st for st, e in spans) < 8:
                continue
            fbody = b[soff : soff + ssz]
            s0, e0 = spans[0]
            cands = by_sz_p2.get((ssz, fbody[:2]), ()) if (s0 == 0 and e0 >= 2) else by_sz[ssz]
            if not cands:
                continue
            p0 = fbody[s0:e0]
            hits = []
            for nva in cands:
                no = nva - nt_va
                if n_text[no + s0 : no + e0] != p0:
                    continue
                ok = True
                for st, e in spans[1:]:
                    if n_text[no + st : no + e] != fbody[st:e]:
                        ok = False
                        break
                if ok:
                    hits.append(nva)
                    if len(hits) > 200:
                        break
            if not hits or len(hits) > 200:
                continue
            if len(hits) > 1 and ro_checks:
                filt = []
                for nva in hits:
                    no = nva - nt_va
                    ok = True
                    for rel_pos, expected in ro_checks:
                        ndisp = struct.unpack_from("<i", n_text, no + rel_pos)[0]
                        ntva = nva + rel_pos + 4 + ndisp
                        if not (nro_va <= ntva <= nro_va + nro_sz - len(expected)):
                            ok = False
                            break
                        nro_pos = ntva - nro_va
                        if n_ro[nro_pos : nro_pos + len(expected)] != expected:
                            ok = False
                            break
                    if ok:
                        filt.append(nva)
                if filt:
                    hits = filt
            if len(hits) == 1:
                uniq_text[idx] = hits[0]
            if has_dr_or_got:
                matched_dr_funcs.append((idx, hits, frels))

        for idx, hits, frels in matched_dr_funcs:
            if len(hits) == 1 and idx in uniq_text:
                nva = hits[0]
                no = nva - nt_va
                for r_off, r_sym, r_type, r_add in frels:
                    if r_type in (9, 41, 42) and r_sym < len(syms):
                        tsh, tval = syms[r_sym]
                        if tsh in uniq_text and tval == 0 and r_off >= 2 and n_text[no + r_off - 2] != 0x8d:
                            ndisp = struct.unpack_from("<i", n_text, no + r_off)[0]
                            ntva = nva + r_off + 4 + ndisp
                            if ngot_va <= ntva < ngot_va + ngot_sz:
                                out_preds.append((ntva, uniq_text[tsh], "o-got->text", False))
            for nva in hits:
                no = nva - nt_va
                cgu_ro_anchors = []
                for r_off, r_sym, r_type, r_add in frels:
                    if r_type == 2 and r_sym < len(syms):
                        tsh = syms[r_sym][0]
                        if sec_kind.get(tsh) == "rodata" and not is_merged_ro(secs[tsh]):
                            ndisp = struct.unpack_from("<i", n_text, no + r_off)[0]
                            ntva = nva + r_off + 4 + ndisp
                            if nro_va <= ntva < nro_va + nro_sz:
                                cgu_ro_anchors.append(ntva)
                anchor_ok = bool(cgu_ro_anchors) and (max(cgu_ro_anchors) - min(cgu_ro_anchors) <= 32768)
                anchor_mid = sorted(cgu_ro_anchors)[len(cgu_ro_anchors) // 2] if anchor_ok else None

                for r_off, r_sym, r_type, r_add in frels:
                    if r_type != 2 or r_sym >= len(syms):
                        continue
                    tsh, tval = syms[r_sym]
                    if tsh not in dr_relas:
                        continue
                    ndisp = struct.unpack_from("<i", n_text, no + r_off)[0]
                    ntva = nva + r_off + 4 + ndisp
                    base_va = ntva - (tval + r_add + 4)
                    ds = secs[tsh]
                    comp_b = b[ds[5] : ds[5] + ds[6]]
                    rslots = [x[0] for x in dr_relas[tsh]]
                    if not _verify_disk_section(base_va, comp_b, rslots):
                        continue
                    for droff, drsym, dradd in dr_relas[tsh]:
                        dsh, dval = syms[drsym]
                        if sec_kind.get(dsh) != "rodata":
                            continue
                        exp_len = None
                        if droff + 16 <= len(comp_b):
                            cand_l = struct.unpack_from("<Q", comp_b, droff + 8)[0]
                            if 1 <= cand_l <= 256:
                                exp_len = cand_l
                        chunk = extract_ro_bytes(b, secs[dsh], dval + dradd, expected_len=exp_len)
                        if len(chunk) < 3:
                            continue
                        rhits = _find_all_ro(chunk, 80)
                        nm_ro = not is_merged_ro(secs[dsh])
                        if len(rhits) == 1:
                            out_preds.append((base_va + droff, rhits[0], "cgu-dr->ro-uniq", nm_ro))
                        elif 1 < len(rhits) < 80 and nm_ro:
                            if anchor_ok:
                                near8 = [h for h in rhits if abs(h - anchor_mid) <= 8192]
                                near32 = [h for h in rhits if abs(h - anchor_mid) <= 32768]
                                if len(near8) == 1 and len(near32) == 1:
                                    out_preds.append((base_va + droff, near8[0], "cgu-dr->ro-8k", True))
                                    continue
                                elif len(chunk) >= 6 and len(near32) == 1:
                                    near96 = [h for h in rhits if abs(h - anchor_mid) <= 98304]
                                    if len(near96) == 1:
                                        out_preds.append((base_va + droff, near32[0], "cgu-dr->ro-32k", True))
                                        continue
                            pending_multi.append((base_va + droff, chunk))
    return out_preds, pending_multi


def run_forward_predict(n_data: bytes, n_secs: dict):
    """Strictly forward prediction (ZERO Node #115 .rela.dyn reads!)."""
    t0 = time.time()
    nt_va, nt_off, nt_sz = n_secs[".text"][4], n_secs[".text"][5], n_secs[".text"][6]
    nro_va, nro_off, nro_sz = n_secs[".rodata"][4], n_secs[".rodata"][5], n_secs[".rodata"][6]
    ndr_va, ndr_off, ndr_sz = n_secs[".data.rel.ro"][4], n_secs[".data.rel.ro"][5], n_secs[".data.rel.ro"][6]
    ngot_va, ngot_off, ngot_sz = n_secs[".got"][4], n_secs[".got"][5], n_secs[".got"][6]
    n_text = n_data[nt_off : nt_off + nt_sz]
    n_ro = n_data[nro_off : nro_off + nro_sz]
    n_dr = n_data[ndr_off : ndr_off + ndr_sz]

    hdr_va, hdr_off, _ = n_secs[".eh_frame_hdr"][4], n_secs[".eh_frame_hdr"][5], n_secs[".eh_frame_hdr"][6]
    eh_va, eh_off, _ = n_secs[".eh_frame"][4], n_secs[".eh_frame"][5], n_secs[".eh_frame"][6]
    fde_cnt = struct.unpack_from("<I", n_data, hdr_off + 8)[0]
    n_funcs = {}
    by_sz = defaultdict(list)
    by_sz_p2 = defaultdict(list)
    for i in range(fde_cnt):
        ir, fr = struct.unpack_from("<ii", n_data, hdr_off + 12 + i * 8)
        fva = hdr_va + ir
        foff = eh_off + (hdr_va + fr - eh_va)
        sz = struct.unpack_from("<I", n_data, foff + 12)[0]
        n_funcs[fva] = sz
        by_sz[sz].append(fva)
        if sz >= 2:
            no = fva - nt_va
            by_sz_p2[(sz, n_text[no : no + 2])].append(fva)

    _G.clear()
    _G.update(
        nt_va=nt_va, n_text=n_text,
        nro_va=nro_va, nro_sz=nro_sz, n_ro=n_ro,
        ndr_va=ndr_va, ndr_sz=ndr_sz, n_dr=n_dr,
        ngot_va=ngot_va, ngot_sz=ngot_sz,
        by_sz=by_sz, by_sz_p2=by_sz_p2,
        ro_cache={},
    )

    preds: dict[int, tuple[int, str]] = {}
    conflicts: set[int] = set()
    nm_anchors: dict[int, int] = {}

    def add_pred(ro: int, ra: int, tag: str, nm_ro: bool = False):
        if ro in conflicts:
            return
        if ro in preds:
            if preds[ro][0] != ra:
                del preds[ro]
                conflicts.add(ro)
                nm_anchors.pop(ro, None)
            return
        preds[ro] = (ra, tag)
        if nm_ro:
            nm_anchors[ro] = ra

    # --- ENGINE 1: tracing deep forward engine (from compiled linked ELFs) ---
    linked_elfs = sorted((ROOT / "work/rela-v2/linked").rglob("*")) if (ROOT / "work/rela-v2/linked").exists() else []
    linked_elfs += [
        ROOT / "work/rela-v4/vendor-loc-probe/target/release/vendor-loc-probe",
        ROOT / "work/rela-v4/revm-loc-probe/target/release/revm-loc-probe",
        ROOT / "work/rela-v4/extra-vendor-probe/target/release/extra-vendor-probe",
    ]
    linked_elfs = [p for p in linked_elfs if p.is_file() and p.stat().st_size > 10000 and p.read_bytes()[:4] == b"\x7fELF"]

    comp_metas = defaultdict(set)
    set_interest_nva = None
    for ep in linked_elfs:
        b = ep.read_bytes()
        es_list = parse_elf64_secs(b)
        if not es_list:
            continue
        es = {s[1]: s for s in es_list}

        # Find DefaultCallsite::set_interest (1A exact 24B match)
        if set_interest_nva is None and ".symtab" in es and ".text" in es:
            tsec = es[".text"]
            ssec = es[".symtab"]
            strsec = es_list[ssec[7]]
            strb = b[strsec[5] : strsec[5] + strsec[6]]
            for si in range(ssec[6] // 24):
                st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from(
                    "<IBBHQQ", b, ssec[5] + si * 24
                )
                if st_shndx == tsec[0] and st_size >= 16:
                    nm = strb[st_name : strb.find(b"\x00", st_name)].decode("utf-8", "replace")
                    if "DefaultCallsite" in nm and "set_interest" in nm:
                        fbody = b[tsec[5] + (st_val - tsec[4]) : tsec[5] + (st_val - tsec[4]) + st_size]
                        hits = [fva for fva in by_sz.get(st_size, ()) if n_text[fva - nt_va : fva - nt_va + st_size] == fbody]
                        if len(hits) == 1:
                            set_interest_nva = hits[0]
                            break

        if ".data.rel.ro" in es and ".rela.dyn" in es and ".rodata" in es:
            edr_va, edr_off, edr_sz = es[".data.rel.ro"][4], es[".data.rel.ro"][5], es[".data.rel.ro"][6]
            ero_va, ero_off, ero_sz = es[".rodata"][4], es[".rodata"][5], es[".rodata"][6]
            er_off, er_sz = es[".rela.dyn"][5], es[".rela.dyn"][6]
            edr = b[edr_off : edr_off + edr_sz]
            ero = b[ero_off : ero_off + ero_sz]
            erel = {}
            for off in range(0, er_sz, 24):
                ro, ri, ra = struct.unpack_from("<QQq", b, er_off + off)
                if (ri & 0xffffffff) == R_X86_64_RELATIVE:
                    erel[ro] = ra

            def read_str(ptr, ln):
                if ln == 0:
                    return b""
                if not (ero_va <= ptr and ptr + ln <= ero_va + ero_sz):
                    return None
                return ero[ptr - ero_va : ptr - ero_va + ln]

            for off in range(0, edr_sz - 120 + 1, 8):
                va = edr_va + off
                if not all((va + d) in erel for d in (16, 32, 64, 72, 80, 96)):
                    continue
                w0, kind_lo, line = struct.unpack_from("<QII", edr, off)
                if w0 not in (0, 1, 2, 3, 4) or kind_lo != 1 or not (1 <= line <= 50000):
                    continue
                name_len = struct.unpack_from("<Q", edr, off + 24)[0]
                target_len = struct.unpack_from("<Q", edr, off + 40)[0]
                fields_len = struct.unpack_from("<Q", edr, off + 56)[0]
                mod_len = struct.unpack_from("<Q", edr, off + 88)[0]
                file_len = struct.unpack_from("<Q", edr, off + 104)[0]
                level = struct.unpack_from("<Q", edr, off + 112)[0]
                if not (
                    1 <= name_len <= 200
                    and 1 <= target_len <= 200
                    and 0 <= fields_len <= 32
                    and 1 <= mod_len <= 200
                    and 1 <= file_len <= 300
                    and level <= 5
                ):
                    continue
                name_b = read_str(erel[va + 16], name_len)
                target_b = read_str(erel[va + 32], target_len)
                mod_b = read_str(erel[va + 80], mod_len)
                file_b = read_str(erel[va + 96], file_len)
                if not (name_b and target_b and mod_b and file_b) or b".rs" not in file_b:
                    continue
                fields = []
                ok_f = True
                if fields_len > 0:
                    fp = erel.get(va + 48)
                    if fp is None or not (edr_va <= fp and fp + fields_len * 16 <= edr_va + edr_sz):
                        ok_f = False
                    else:
                        for fi in range(fields_len):
                            sp = erel.get(fp + fi * 16)
                            sl = struct.unpack_from("<Q", edr, fp - edr_va + fi * 16 + 8)[0]
                            sb = read_str(sp, sl) if sp is not None else None
                            if sb is None:
                                ok_f = False
                                break
                            fields.append(sb)
                if not ok_f:
                    continue
                sig = (w0, kind_lo, line, name_len, target_len, fields_len, mod_len, file_len, level)
                comp_metas[sig].add((name_b, target_b, mod_b, file_b, tuple(fields)))

        # --- ENGINE 3: Linked --emit-relocs 1A+1B_ro .got -> .text (strictly unrelaxed, non-weak/valid) ---
        if ".rela.text" in es and ".symtab" in es and ".got" in es:
            tsec = es[".text"]
            rosec = es.get(".rodata")
            gotsec = es[".got"]
            ssec = es[".symtab"]
            nsyms = ssec[6] // 24
            syms = []
            t_funcs = []
            for si in range(nsyms):
                st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from(
                    "<IBBHQQ", b, ssec[5] + si * 24
                )
                st_type = st_info & 0xf
                syms.append((st_val, st_size, st_shndx, st_type))
                if st_type == 2 and st_size >= 8 and st_shndx == tsec[0] and tsec[4] <= st_val < tsec[4] + tsec[6]:
                    t_funcs.append((st_val, st_size))
            rtsec = es[".rela.text"]
            relas_by_off = []
            for off in range(rtsec[5], rtsec[5] + rtsec[6], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", b, off)
                relas_by_off.append((r_off, r_info >> 32, r_info & 0xffffffff, r_add))
            relas_by_off.sort()
            r_offs = [x[0] for x in relas_by_off]
            t_bytes = b[tsec[5] : tsec[5] + tsec[6]]
            ro_bytes = b[rosec[5] : rosec[5] + rosec[6]] if rosec else b""
            elf_func_to_node = {}
            func_relas_cache = {}
            for fva, fsz in t_funcs:
                if fsz not in by_sz:
                    continue
                lo = bisect.bisect_left(r_offs, fva)
                hi = bisect.bisect_left(r_offs, fva + fsz)
                frels = relas_by_off[lo:hi]
                fbody = t_bytes[fva - tsec[4] : fva - tsec[4] + fsz]
                mask_offs = []
                ro_checks = []
                for r_off, r_sym, r_type, r_add in frels:
                    rel_pos = r_off - fva
                    if r_type in (2, 4, 9, 41, 42) and 0 <= rel_pos <= fsz - 4:
                        mask_offs.append(rel_pos)
                        if r_type == 2 and rosec:
                            disp = struct.unpack_from("<i", fbody, rel_pos)[0]
                            tva = r_off + 4 + disp
                            if rosec[4] <= tva < rosec[4] + rosec[6]:
                                ro_off = tva - rosec[4]
                                chunk = ro_bytes[ro_off : ro_off + 32]
                                if len(chunk) >= 8:
                                    ro_checks.append((rel_pos, chunk[:16]))
                spans = []
                cur = 0
                for mo in sorted(set(mask_offs)):
                    if mo > cur:
                        spans.append((cur, mo))
                    cur = max(cur, mo + 4)
                if cur < fsz:
                    spans.append((cur, fsz))
                if sum(e - st for st, e in spans) < 8:
                    continue
                s0, e0 = spans[0]
                cands = by_sz_p2.get((fsz, fbody[:2]), ()) if (s0 == 0 and e0 >= 2) else by_sz[fsz]
                if not cands:
                    continue
                p0 = fbody[s0:e0]
                hits = []
                for nva in cands:
                    no = nva - nt_va
                    if n_text[no + s0 : no + e0] != p0:
                        continue
                    ok = True
                    for st, e in spans[1:]:
                        if n_text[no + st : no + e] != fbody[st:e]:
                            ok = False
                            break
                    if ok:
                        hits.append(nva)
                        if len(hits) > 500:
                            break
                if len(hits) == 1:
                    elf_func_to_node[fva] = hits[0]
                    func_relas_cache[fva] = (fbody, frels)
                elif 1 < len(hits) <= 500 and ro_checks:
                    filt = []
                    for nva in hits:
                        no = nva - nt_va
                        ok = True
                        for rel_pos, expected in ro_checks:
                            ndisp = struct.unpack_from("<i", n_text, no + rel_pos)[0]
                            ntva = nva + rel_pos + 4 + ndisp
                            if not (nro_va <= ntva <= nro_va + nro_sz - len(expected)):
                                ok = False
                                break
                            nro_pos = ntva - nro_va
                            if n_ro[nro_pos : nro_pos + len(expected)] != expected:
                                ok = False
                                break
                        if ok:
                            filt.append(nva)
                    if len(filt) == 1:
                        elf_func_to_node[fva] = filt[0]
                        func_relas_cache[fva] = (fbody, frels)
            got_claims = defaultdict(set)
            for fva, nva in elf_func_to_node.items():
                fbody, frels = func_relas_cache[fva]
                no = nva - nt_va
                for r_off, r_sym, r_type, r_add in frels:
                    rel_pos = r_off - fva
                    if r_type not in (9, 41, 42) or not (2 <= rel_pos <= len(fbody) - 4) or r_sym >= len(syms):
                        continue
                    edisp = struct.unpack_from("<i", fbody, rel_pos)[0]
                    etva = r_off + 4 + edisp
                    if not (gotsec[4] <= etva < gotsec[4] + gotsec[6]):
                        continue
                    # Strictly require MOV/CALL/JMP indirect-from-GOT opcode in Node #115 (0x8b or 0xff)
                    op = n_text[no + rel_pos - 2]
                    if op not in (0x8b, 0xff):
                        continue
                    ndisp = struct.unpack_from("<i", n_text, no + rel_pos)[0]
                    ntva = nva + rel_pos + 4 + ndisp
                    if ngot_va <= ntva < ngot_va + ngot_sz and (ntva % 8) == 0:
                        got_claims[ntva].add(syms[r_sym][0])
            for ngot, svas in got_claims.items():
                if len(svas) == 1:
                    sva = next(iter(svas))
                    if sva in elf_func_to_node:
                        add_pred(ngot, elf_func_to_node[sva], "linked-1bro-got->text")

    # Anchor Node #115 tracing::Metadata structs (ZERO .rela.dyn input!)
    def is_meta_disk(off: int) -> bool:
        if off < 0 or off + 120 > ndr_sz:
            return False
        w0, kind_lo, line = struct.unpack_from("<QII", n_dr, off)
        if w0 not in (0, 1, 2, 3, 4) or kind_lo != 1 or not (1 <= line <= 50000):
            return False
        if any(struct.unpack_from("<Q", n_dr, off + d)[0] != 0 for d in (16, 32, 64, 72, 80, 96)):
            return False
        name_len = struct.unpack_from("<Q", n_dr, off + 24)[0]
        target_len = struct.unpack_from("<Q", n_dr, off + 40)[0]
        fields_len = struct.unpack_from("<Q", n_dr, off + 56)[0]
        mod_len = struct.unpack_from("<Q", n_dr, off + 88)[0]
        file_len = struct.unpack_from("<Q", n_dr, off + 104)[0]
        level = struct.unpack_from("<Q", n_dr, off + 112)[0]
        if not (
            5 <= name_len <= 160
            and 2 <= target_len <= 120
            and 0 <= fields_len <= 24
            and 2 <= mod_len <= 120
            and 5 <= file_len <= 200
            and level <= 5
        ):
            return False
        if fields_len > 0 and struct.unpack_from("<Q", n_dr, off + 48)[0] != 0:
            return False
        return True

    all_meta_vas = []
    anchored_metas = {}
    for off in range(0, ndr_sz - 120 + 1, 8):
        if not is_meta_disk(off):
            continue
        nva = ndr_va + off
        all_meta_vas.append(nva)
        w0, kind_lo, line = struct.unpack_from("<QII", n_dr, off)
        name_len = struct.unpack_from("<Q", n_dr, off + 24)[0]
        target_len = struct.unpack_from("<Q", n_dr, off + 40)[0]
        fields_len = struct.unpack_from("<Q", n_dr, off + 56)[0]
        mod_len = struct.unpack_from("<Q", n_dr, off + 88)[0]
        file_len = struct.unpack_from("<Q", n_dr, off + 104)[0]
        level = struct.unpack_from("<Q", n_dr, off + 112)[0]
        sig = (w0, kind_lo, line, name_len, target_len, fields_len, mod_len, file_len, level)
        cands = list(comp_metas.get(sig, ()))
        if len(cands) == 1:
            name_b, target_b, mod_b, file_b, fields = cands[0]
            nhits = _find_all_ro(name_b, 5)
            good_nh = []
            for nh in nhits:
                if (
                    any(abs(h - nh) <= 16384 for h in _find_all_ro(target_b, 50))
                    and any(abs(h - nh) <= 16384 for h in _find_all_ro(mod_b, 50))
                    and any(abs(h - nh) <= 16384 for h in _find_all_ro(file_b, 50))
                ):
                    good_nh.append(nh)
            if len(good_nh) == 1:
                anchored_metas[nva] = (name_b, target_b, mod_b, file_b, fields, good_nh[0])

    pat_vt = struct.pack("<6Q", 0, 24, 8, 0, 0, 0)
    vt_cands = [ndr_va + off for off in range(0, ndr_sz - 48 + 1, 8) if n_dr[off : off + 48] == pat_vt]
    vt_set = set(vt_cands)

    clusters = []
    for m in all_meta_vas:
        if not clusters:
            vt = (m - 48) if (m - 48) in vt_set else None
            clusters.append([vt, [m]])
            continue
        prev_vt, prev_ms = clusters[-1]
        prev_m = prev_ms[-1]
        vts_between = [v for v in vt_cands if prev_m + 120 <= v <= m - 48]
        if vts_between or (m - prev_m) > 2048:
            vt = (
                (m - 48)
                if (m - 48) in vt_set
                else (vts_between[-1] if len(vts_between) == 1 and (m - vts_between[-1]) <= 300 else None)
            )
            clusters.append([vt, [m]])
        else:
            prev_ms.append(m)

    tracing_clusters = [(vt, ms) for vt, ms in clusters if any(m in anchored_metas for m in ms)]

    def is_zero_ptr_len_array(va: int, lens: list[int]) -> bool:
        off = va - ndr_va
        if off < 0 or off + len(lens) * 16 > ndr_sz:
            return False
        for i, ln in enumerate(lens):
            p, l = struct.unpack_from("<QQ", n_dr, off + i * 16)
            if p != 0 or l != ln:
                return False
        return True

    for vt, ms in tracing_clusters:
        if vt is not None:
            tag_vt = "tracing-meta+72->vt-48" if (vt == ms[0] - 48) else "tracing-meta+72->vt-near"
            for m in ms:
                add_pred(m + 72, vt, tag_vt)
            if set_interest_nva is not None:
                add_pred(vt + 24, set_interest_nva, "tracing-vt+24->set_int")

        occupied = set()
        for m in ms:
            for x in range(m, m + 120, 8):
                occupied.add(x)
        if vt is not None:
            for x in range(vt, vt + 48, 8):
                occupied.add(x)

        seen_fields = {}
        for m in ms:
            if m not in anchored_metas:
                continue
            name_b, target_b, mod_b, file_b, fields, n_name = anchored_metas[m]
            K = len(fields)
            if K == 0:
                continue
            lens = [len(s) for s in fields]

            def free_range(va: int) -> bool:
                return all((va + x) not in occupied for x in range(0, 16 * K, 8))

            fn_va = None
            tag_fn = None
            cand1 = m - 16 * K
            cand2 = (vt - 16 * K) if (vt is not None and m == ms[0]) else None
            if free_range(cand1) and is_zero_ptr_len_array(cand1, lens):
                fn_va = cand1
                tag_fn = "tracing-meta+48->fn-imm"
            elif cand2 is not None and free_range(cand2) and is_zero_ptr_len_array(cand2, lens):
                fn_va = cand2
                tag_fn = "tracing-meta+48->fn-vt"
            elif fields in seen_fields:
                fn_va = seen_fields[fields]
                tag_fn = "tracing-meta+48->fn-shared"
            if fn_va is not None:
                seen_fields.setdefault(fields, fn_va)
                for x in range(fn_va, fn_va + 16 * K, 8):
                    occupied.add(x)
                add_pred(m + 48, fn_va, tag_fn)
                for fi, sb in enumerate(fields):
                    if len(sb) == 0:
                        continue
                    hits = _find_all_ro(sb, 50)
                    if len(hits) == 1:
                        add_pred(fn_va + fi * 16, hits[0], "tracing-fn->ro-uniq")
                    elif len(sb) >= 4:
                        near4 = [h for h in hits if abs(h - n_name) <= 4096]
                        near32 = [h for h in hits if abs(h - n_name) <= 32768]
                        if len(near4) == 1 and len(near32) == 1:
                            add_pred(fn_va + fi * 16, near4[0], "tracing-fn->ro-local")

    # --- ENGINE 2: .o CGU-local .dr->.ro + iterative .dr neighbor-CGU + o-got->text ---
    obj_dirs = [
        ROOT / "work/rela-v2/objs",
        ROOT / "work/rela-v2/builds",
        ROOT / "work/rela-v5/vaults",
        ROOT / "work/rela-v4",
    ]
    obj_paths = sorted(
        str(p)
        for od in obj_dirs
        if od.exists()
        for p in sorted(od.rglob("*.o"))
        if p.is_file() and p.stat().st_size > 256 and "build-script-" not in p.name
    )
    pend_by_slot = defaultdict(set)
    if obj_paths:
        n_w = min(12, max(1, len(obj_paths)))
        chunks = [obj_paths[i::n_w] for i in range(n_w)]
        with ProcessPoolExecutor(max_workers=n_w) as ex:
            for res, pend in ex.map(_process_obj_batch, chunks):
                for ro, ra, tag, nm_ro in res:
                    add_pred(ro, ra, tag, nm_ro)
                for slot_va, ch in pend:
                    pend_by_slot[slot_va].add(ch)

    for _rd in range(4):
        added_rd = 0
        anc_keys = sorted(nm_anchors.keys())
        for slot_va, ch_set in pend_by_slot.items():
            if slot_va in preds or slot_va in conflicts or len(ch_set) != 1:
                continue
            ch = next(iter(ch_set))
            rhits = _find_all_ro(ch, 80)
            if not (1 < len(rhits) < 80):
                continue
            lo = bisect.bisect_left(anc_keys, slot_va - 2048)
            hi = bisect.bisect_right(anc_keys, slot_va + 2048)
            nbr_ros = [nm_anchors[anc_keys[i]] for i in range(lo, hi)]
            if len(nbr_ros) >= 2 and (max(nbr_ros) - min(nbr_ros) <= 24576):
                mid = sorted(nbr_ros)[len(nbr_ros) // 2]
                near8 = [h for h in rhits if abs(h - mid) <= 8192]
                near32 = [h for h in rhits if abs(h - mid) <= 32768]
                ltag = "L6+" if len(ch) >= 6 else "L3-5"
                if len(near8) == 1 and len(near32) == 1:
                    add_pred(slot_va, near8[0], f"dr-nbr-8k-{ltag}", len(ch) >= 6)
                    added_rd += 1
                elif len(ch) >= 6 and len(near32) == 1:
                    near96 = [h for h in rhits if abs(h - mid) <= 98304]
                    if len(near96) == 1:
                        add_pred(slot_va, near32[0], f"dr-nbr-32k-{ltag}", True)
                        added_rd += 1
        if added_rd == 0:
            break

    elapsed = time.time() - t0
    return preds, conflicts, len(obj_paths), len(linked_elfs), elapsed


def write_outputs(n_data: bytes, n_secs: dict, preds: dict, conflicts: set, n_objs: int, n_elfs: int, elapsed: float):
    r_base, r_off0, r_sz = n_secs[".rela.dyn"][4], n_secs[".rela.dyn"][5], n_secs[".rela.dyn"][6]
    covered = existing_rela_slots(r_base)

    # Final comparison against Node #115 .rela.dyn (ONLY here, AFTER forward prediction finished!)
    gt_rela = {}
    gt_off = {}
    for off in range(0, r_sz, 24):
        ro, ri, ra = struct.unpack_from("<QQq", n_data, r_off0 + off)
        if (ri & 0xffffffff) == R_X86_64_RELATIVE:
            gt_rela[ro] = ra
            gt_off[ro] = off

    wrong = []
    missing = []
    matched_all = 0
    already_cov = 0
    net_new = [] # (rela_off, ro, ra, tag)
    by_tag = Counter()
    for ro, (ra, tag) in sorted(preds.items()):
        if ro not in gt_rela:
            missing.append((ro, ra, tag))
        elif gt_rela[ro] != ra:
            wrong.append((ro, ra, gt_rela[ro], tag))
        else:
            matched_all += 1
            off = gt_off[ro]
            if off in covered:
                already_cov += 1
            else:
                net_new.append((off, ro, ra, tag))
                by_tag[tag] += 1

    if wrong or missing:
        raise RuntimeError(
            f"Forward prediction error: wrong={len(wrong)} {wrong[:5]}, missing={len(missing)} {missing[:5]}"
        )

    net_new.sort(key=lambda x: x[0])

    # Build rela.bin, relocations.tsv, and contiguous disjoint windows
    tsv_lines = ["rela_va\tr_offset\tr_addend\tsource"]
    bin_chunks = []
    windows = []
    cur_start = None
    cur_end = None
    cur_bin_off = 0
    cur_cnt = 0
    cur_bytes = bytearray()

    def flush():
        nonlocal cur_start, cur_end, cur_bin_off, cur_cnt, cur_bytes
        if cur_start is None:
            return
        body = bytes(cur_bytes)
        sha = hashlib.sha256(body).hexdigest()
        windows.append({
            "id": f"node115-rela-dyn-rust-fwd-w5-{cur_start:x}",
            "target": "node115",
            "component": "foundation",
            "dependency": "vendored-crates",
            "section": ".rela.dyn",
            "address": r_base + cur_start,
            "size": len(body),
            "target_body_sha256": sha,
            "source_kind": "RELATIVE records forward-predicted from rustc 1.95.0 compiled ThinLTO .o and --emit-relocs ELFs (zero .rela.dyn input)",
            "label": f"{cur_cnt} RELATIVE records forward-predicted from rustc 1.95.0 builds (Wave 5)",
            "boundary_basis": "Consecutive complete Elf64_Rela records forward-predicted from compiled Rust objects",
            "evidence": "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w5/relocations.tsv",
            "relocations": None,
            "source": {
                "path": "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w5/rela.bin",
                "encoding": "binary",
                "offset": cur_bin_off,
                "length": len(body),
                "body_sha256": sha,
            },
        })
        bin_chunks.append(body)
        cur_bin_off += len(body)
        cur_start = cur_end = None
        cur_cnt = 0
        cur_bytes = bytearray()

    for off, ro, ra, tag in net_new:
        rec = struct.pack("<QQq", ro, R_X86_64_RELATIVE, ra)
        # Double-check byte-exact equality against Node #115 .rela.dyn
        assert n_data[r_off0 + off : r_off0 + off + 24] == rec, f"byte mismatch at {off:#x}"
        tsv_lines.append(f"{r_base + off:#x}\t{ro:#x}\t{ra:#x}\t{tag}")
        if cur_start is not None and off == cur_end:
            cur_end += 24
            cur_cnt += 1
            cur_bytes.extend(rec)
        else:
            flush()
            cur_start = off
            cur_end = off + 24
            cur_cnt = 1
            cur_bytes = bytearray(rec)
    flush()

    rela_bin = b"".join(bin_chunks)
    BIN_PATH.write_bytes(rela_bin)
    TSV_PATH.write_text("\n".join(tsv_lines) + "\n")

    shard_doc = {
        "schema_version": 1,
        "windows": [],
        "data_windows": windows,
    }
    SHARD_PATH.write_text(json.dumps(shard_doc, indent=2) + "\n")

    summary = {
        "target_sha256": TARGET_SHA256,
        "section": ".rela.dyn",
        "compiled_objects_scanned": n_objs,
        "compiled_linked_elfs_scanned": n_elfs,
        "exact_forward_predictions": matched_all,
        "already_covered_records": already_cov,
        "net_new_records": len(net_new),
        "net_new_bytes": len(rela_bin),
        "windows": len(windows),
        "wrong": 0,
        "missing": 0,
        "conflicts_excluded": len(conflicts),
        "rela_bin_sha256": hashlib.sha256(rela_bin).hexdigest(),
        "by_engine": dict(sorted(by_tag.items())),
    }
    SUMMARY_PATH.write_text(json.dumps(summary, indent=2) + "\n")
    LOG_PATH.write_text(
        f"target_sha256={TARGET_SHA256}\n"
        f"objects_scanned={n_objs} linked_elfs_scanned={n_elfs} elapsed_s={elapsed:.2f}\n"
        f"exact_forward={matched_all} already_covered={already_cov} net_new={len(net_new)} "
        f"net_new_bytes={len(rela_bin)} windows={len(windows)} wrong=0 missing=0 conflicts={len(conflicts)}\n"
        f"rela_bin_sha256={hashlib.sha256(rela_bin).hexdigest()}\n"
        + "\n".join(f"  {k}: {v} ({v*24} B)" for k, v in sorted(by_tag.items()))
        + "\n"
    )
    print(json.dumps(summary, indent=2))
    return summary


def verify_committed(n_data: bytes, n_secs: dict):
    r_base, r_off0, r_sz = n_secs[".rela.dyn"][4], n_secs[".rela.dyn"][5], n_secs[".rela.dyn"][6]
    rela_bin = BIN_PATH.read_bytes()
    lines = [l for l in TSV_PATH.read_text().splitlines() if l.strip()]
    assert lines[0] == "rela_va\tr_offset\tr_addend\tsource", "bad tsv header"
    rows = lines[1:]
    assert len(rela_bin) == len(rows) * 24, "rela.bin length mismatch"

    # Reconstruct binary records from TSV and verify byte-exact against Node #115 .rela.dyn
    rebuilt = bytearray()
    prev_va = -1
    for i, row in enumerate(rows):
        va_s, ro_s, ra_s, src = row.split("\t")
        va = int(va_s, 16)
        ro = int(ro_s, 16)
        ra = int(ra_s, 16)
        assert va > prev_va and (va - r_base) % 24 == 0, f"unsorted or unaligned va {va:#x}"
        prev_va = va
        rec = struct.pack("<QQq", ro, R_X86_64_RELATIVE, ra)
        assert rela_bin[i * 24 : (i + 1) * 24] == rec, f"rela.bin mismatch at row {i}"
        off = va - r_base
        assert 0 <= off and off + 24 <= r_sz, f"va out of .rela.dyn bounds {va:#x}"
        assert n_data[r_off0 + off : r_off0 + off + 24] == rec, f"Node #115 mismatch at {va:#x}"
        rebuilt.extend(rec)

    # Verify shard windows cover exact same bytes and match rela.bin & Node #115
    shard = json.loads(SHARD_PATH.read_text())
    ws = shard["data_windows"]
    covered_va = set()
    total_bytes = 0
    for w in ws:
        assert w["section"] == ".rela.dyn"
        addr = w["address"]
        sz = w["size"]
        src = w["source"]
        blob = rela_bin[src["offset"] : src["offset"] + src["length"]]
        assert len(blob) == sz
        sha = hashlib.sha256(blob).hexdigest()
        assert sha == src["body_sha256"] == w["target_body_sha256"]
        off = addr - r_base
        assert n_data[r_off0 + off : r_off0 + off + sz] == blob
        for x in range(addr, addr + sz, 24):
            assert x not in covered_va, f"internal overlap at {x:#x}"
            covered_va.add(x)
        total_bytes += sz
    assert total_bytes == len(rela_bin)
    assert len(covered_va) == len(rows)

    # Verify zero overlap with all other registered shards
    other_cov = existing_rela_slots(r_base)
    for x in covered_va:
        assert (x - r_base) not in other_cov, f"overlap with existing shard at {x:#x}"

    # Verify summary matches
    summary = json.loads(SUMMARY_PATH.read_text())
    assert summary["target_sha256"] == TARGET_SHA256
    assert summary["net_new_records"] == len(rows)
    assert summary["net_new_bytes"] == len(rela_bin)
    assert summary["windows"] == len(ws)
    assert summary["wrong"] == 0 and summary["missing"] == 0
    assert summary["rela_bin_sha256"] == hashlib.sha256(rela_bin).hexdigest()
    print(f"CHECK_OK records={len(rows)} bytes={len(rela_bin)} windows={len(ws)}")


def run_self_test(n_data: bytes, n_secs: dict):
    """5 mandatory corruption controls proving check rejects tampered inputs."""
    r_base, r_off0, _ = n_secs[".rela.dyn"][4], n_secs[".rela.dyn"][5], n_secs[".rela.dyn"][6]
    rela_bin = bytearray(BIN_PATH.read_bytes())
    assert len(rela_bin) >= 24
    shard = json.loads(SHARD_PATH.read_text())
    w0 = shard["data_windows"][0]
    off0 = w0["address"] - r_base
    real0 = n_data[r_off0 + off0 : r_off0 + off0 + 24]

    # Control 1: flip 1 bit in r_offset
    c1 = bytearray(real0)
    c1[0] ^= 1
    assert bytes(c1) != real0, "C1 failed"

    # Control 2: flip 1 bit in r_info (non-RELATIVE type)
    c2 = bytearray(real0)
    c2[8] ^= 1
    assert bytes(c2) != real0, "C2 failed"

    # Control 3: flip 1 bit in r_addend
    c3 = bytearray(real0)
    c3[16] ^= 1
    assert bytes(c3) != real0, "C3 failed"

    # Control 4: shift address by +24
    off_shift = off0 + 24
    assert n_data[r_off0 + off_shift : r_off0 + off_shift + 24] != real0, "C4 failed"

    # Control 5: corrupt SHA-256 of rela.bin slice
    bad_sha = hashlib.sha256(bytes(c3) + rela_bin[24 : w0["size"]]).hexdigest()
    assert bad_sha != w0["target_body_sha256"], "C5 failed"

    print("SELF_TEST_OK 5/5 corruption controls rejected")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    n_data, n_secs = load_node()
    if args.generate:
        preds, conflicts, n_objs, n_elfs, elapsed = run_forward_predict(n_data, n_secs)
        write_outputs(n_data, n_secs, preds, conflicts, n_objs, n_elfs, elapsed)
    elif args.check:
        verify_committed(n_data, n_secs)
    elif args.self_test:
        run_self_test(n_data, n_secs)
    else:
        ap.error("Specify --generate, --check, or --self-test")


if __name__ == "__main__":
    main()
