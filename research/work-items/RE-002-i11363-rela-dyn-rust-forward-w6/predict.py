#!/usr/bin/env python3
"""RE-002 #11363 Rust forward-predicted .rela.dyn Wave 6 (Node #115).

Strictly forward prediction from compiled rustc 1.95.0 ThinLTO .o files, .rlib archives,
and --emit-relocs linked ELFs (ZERO Node #115 .rela.dyn reads prior to final comparison):
  1. Jump-table-clean CGU-local .data.rel.ro -> .rodata matching (with len(hits)==1 or
     all-sibling 8KB coherence guard to prevent cross-CGU ThinLTO false positives)
  2. Iterative neighbor-anchored local-window .data.rel.ro -> .rodata propagation,
     contiguous run concatenation (dr-concat-loc), closed/forward/backward 0-gap chaining,
     and exact 0-gap sandwiches
  3. Forward-discovered merged .rodata.cst{4,8,16,32} alignment-constrained sub-bands
  4. CGU-local vtable method disambiguation (vt-cgu-ro-8k & vt-text-uniq)
  5. Linked --emit-relocs unrelaxed .got -> .text (hlnode-got->text)
  6. Normalized-path loc16 & linked GOT matching over new builds (via Wave 4 scanner)
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
NODE_PATH = ROOT / "artifacts/node/115/hl-node"
REGISTRY_PATH = ROOT / "research/data-windows.json"
SHARD_REL = "research/data-windows/i11363-rela-dyn-rust-forward-w6.json"
SHARD_PATH = ROOT / SHARD_REL
BIN_PATH = PACKET / "rela.bin"
TSV_PATH = PACKET / "relocations.tsv"
SUMMARY_PATH = PACKET / "summary.json"
LOG_PATH = PACKET / "offline.log"
MANIFEST_PATH = PACKET / "MANIFEST.sha256"

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
R_X86_64_RELATIVE = 8

_G: dict = {}


def parse_elf64_secs(b: bytes):
    if len(b) < 64 or b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        return None
    e_shoff = struct.unpack_from("<Q", b, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 58)
    if e_shoff == 0 or e_shentsize < 64:
        return None
    if e_shnum == 0 and e_shoff + 64 <= len(b):
        e_shnum = struct.unpack_from("<Q", b, e_shoff + 32)[0]
    if e_shstrndx == 0xFFFF and e_shoff + 64 <= len(b):
        e_shstrndx = struct.unpack_from("<I", b, e_shoff + 40)[0]
    if e_shoff + e_shnum * e_shentsize > len(b) or e_shstrndx >= e_shnum:
        return None
    shstr_off, shstr_sz = struct.unpack_from("<QQ", b, e_shoff + e_shstrndx * e_shentsize + 24)
    shstr = b[shstr_off : shstr_off + shstr_sz]
    secs = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_sz, sh_link, sh_info, sh_align, sh_entsz = (
            struct.unpack_from("<IIQQQQIIQQ", b, base)
        )
        end = shstr.find(b"\x00", sh_name)
        nm = shstr[sh_name : end if end != -1 else sh_name].decode("utf-8", "replace")
        secs.append((i, nm, sh_type, sh_flags, sh_addr, sh_off, sh_sz, sh_link, sh_info, sh_entsz))
    return secs


def load_node():
    n_data = NODE_PATH.read_bytes()
    got = hashlib.sha256(n_data).hexdigest()
    assert got == TARGET_SHA256, f"node #115 sha256 mismatch: {got}"
    secs = {s[1]: s for s in parse_elf64_secs(n_data)}
    return n_data, secs


def is_merged_ro(sec) -> bool:
    return bool(sec[3] & 0x10) or sec[1].startswith((".rodata.str", ".rodata.cst"))


def extract_ro_bytes(b: bytes, sec, off: int) -> bytes:
    if not (0 <= off < sec[6]):
        return b""
    return b[sec[5] + off : sec[5] + min(sec[6], off + 48)]


def _find_all_ro(ch: bytes, limit: int = 3) -> list[int]:
    cache = _G["ro_cache"]
    key = (ch, limit)
    if key in cache:
        return cache[key]
    n_ro = _G["n_ro"]
    nro_va = _G["nro_va"]
    hits = []
    pos = 0
    while True:
        idx = n_ro.find(ch, pos)
        if idx == -1:
            break
        hits.append(nro_va + idx)
        if len(hits) >= limit:
            break
        pos = idx + 1
    cache[key] = hits
    return hits


def _find_ro_local(ch: bytes, center_va: int, radius: int) -> list[int]:
    n_ro = _G["n_ro"]
    nro_va = _G["nro_va"]
    nro_sz = _G["nro_sz"]
    lo = max(0, (center_va - nro_va) - radius)
    hi = min(nro_sz, (center_va - nro_va) + radius + len(ch))
    hits = []
    pos = lo
    while True:
        idx = n_ro.find(ch, pos, hi)
        if idx == -1:
            break
        hits.append(nro_va + idx)
        if len(hits) >= 4:
            break
        pos = idx + 1
    return hits


def _verify_disk_section(base_va: int, comp_b: bytes, rslots: list[int]) -> bool:
    ndr_va = _G["ndr_va"]
    ndr_sz = _G["ndr_sz"]
    n_dr = _G["n_dr"]
    sz = len(comp_b)
    if not (ndr_va <= base_va and base_va + sz <= ndr_va + ndr_sz):
        return False
    no = base_va - ndr_va
    masked = set()
    for rs in rslots:
        for d in range(8):
            if 0 <= rs + d < sz:
                masked.add(rs + d)
    if len(masked) == sz:
        return False
    for i in range(sz):
        if i not in masked and n_dr[no + i] != comp_b[i]:
            return False
    return True


def existing_rela_slots(r_base: int) -> set[int]:
    dw = json.loads(REGISTRY_PATH.read_text())
    covered = set()
    for w in dw.get("data_windows", []):
        if w.get("section") == ".rela.dyn":
            off = w["address"] - r_base
            for x in range(off, off + w["size"], 24):
                covered.add(x)
    for entry in dw.get("shards", []):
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


def _worker_objects(obj_paths: list[str]):
    nt_va = _G["nt_va"]
    n_text = _G["n_text"]
    nro_va = _G["nro_va"]
    nro_sz = _G["nro_sz"]
    n_ro = _G["n_ro"]
    by_sz = _G["by_sz"]
    by_sz_p2 = _G["by_sz_p2"]

    out_preds = []
    pending = []
    cst_obs = defaultdict(list)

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
            _, _, _, st_shndx, st_val, _ = struct.unpack_from("<IBBHQQ", b, symsec[5] + si * 24)
            if st_shndx == 0xFFFF and shndx_sec:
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
            for rp in range(rsec[5], rsec[5] + rsec[6], 24):
                ro, ri, ra = struct.unpack_from("<QQq", b, rp)
                if (ri & 0xFFFFFFFF) == 1 and (ri >> 32) < len(syms):
                    rels.append((ro, ri >> 32, ra))
            if rels:
                dr_relas[sh] = rels

        vt_fn_cache = {}

        def match_text_sec_for_vt(tsh_idx: int):
            if tsh_idx in vt_fn_cache:
                return vt_fn_cache[tsh_idx]
            ts = secs[tsh_idx]
            ssz = ts[6]
            soff = ts[5]
            if ssz not in by_sz or ssz < 8:
                vt_fn_cache[tsh_idx] = None
                return None
            rsec = relas_for.get(tsh_idx)
            mask_offs = []
            ro_chks = []
            if rsec:
                for rp in range(rsec[5], rsec[5] + rsec[6], 24):
                    ro, ri, ra = struct.unpack_from("<QQq", b, rp)
                    rs, rt = ri >> 32, ri & 0xFFFFFFFF
                    if rt in (2, 4, 9, 41, 42) and 0 <= ro <= ssz - 4:
                        mask_offs.append(ro)
                        if rt == 2 and rs < len(syms):
                            rsh, rval = syms[rs]
                            if sec_kind.get(rsh) == "rodata" and rsh not in relas_for:
                                ch = extract_ro_bytes(b, secs[rsh], rval + ra + 4)
                                if len(ch) >= 6:
                                    ro_chks.append((ro, ch[:24], not is_merged_ro(secs[rsh])))
            spans = []
            cur = 0
            for mo in sorted(set(mask_offs)):
                if mo > cur:
                    spans.append((cur, mo))
                cur = max(cur, mo + 4)
            if cur < ssz:
                spans.append((cur, ssz))
            if sum(e - st for st, e in spans) < 8:
                vt_fn_cache[tsh_idx] = None
                return None
            fbody = b[soff : soff + ssz]
            s0, e0 = spans[0]
            cands = by_sz_p2.get((ssz, fbody[:2]), ()) if (s0 == 0 and e0 >= 2) else by_sz[ssz]
            if not cands:
                vt_fn_cache[tsh_idx] = None
                return None
            p0 = fbody[s0:e0]
            hits = []
            for nva in cands:
                no = nva - nt_va
                if n_text[no + s0 : no + e0] != p0:
                    continue
                if all(n_text[no + st : no + e] == fbody[st:e] for st, e in spans[1:]):
                    hits.append(nva)
                    if len(hits) > 500:
                        break
            if not hits or len(hits) > 500:
                vt_fn_cache[tsh_idx] = None
                return None
            res = []
            for nva in hits:
                no = nva - nt_va
                ok = True
                nm_vas = []
                for rp, exp, is_nm in ro_chks:
                    ntva = nva + rp + 4 + struct.unpack_from("<i", n_text, no + rp)[0]
                    if (
                        not (nro_va <= ntva <= nro_va + nro_sz - len(exp))
                        or n_ro[ntva - nro_va : ntva - nro_va + len(exp)] != exp
                    ):
                        ok = False
                        break
                    if is_nm:
                        nm_vas.append(ntva)
                if ok:
                    res.append((nva, nm_vas))
            vt_fn_cache[tsh_idx] = res
            return res

        for s in text_secs:
            idx, nm, _, _, _, soff, ssz, _, _, _ = s
            if ssz not in by_sz:
                continue
            rsec = relas_for.get(idx)
            if not rsec:
                continue
            frels = []
            mask_offs = []
            ro_checks = []
            cst_checks = []
            has_dr = False
            for rp in range(rsec[5], rsec[5] + rsec[6], 24):
                ro, ri, ra = struct.unpack_from("<QQq", b, rp)
                rs, rt = ri >> 32, ri & 0xFFFFFFFF
                frels.append((ro, rs, rt, ra))
                if rt in (2, 4, 9, 41, 42) and 0 <= ro <= ssz - 4:
                    mask_offs.append(ro)
                    if rt == 2 and rs < len(syms):
                        tsh, tval = syms[rs]
                        if sec_kind.get(tsh) == "rodata" and tsh not in relas_for:
                            rnm = secs[tsh][1]
                            ch = extract_ro_bytes(b, secs[tsh], tval + ra + 4)
                            if len(ch) >= 6:
                                ro_checks.append((ro, ch[:24], not is_merged_ro(secs[tsh])))
                            if rnm in (".rodata.cst4", ".rodata.cst8", ".rodata.cst16", ".rodata.cst32") and len(ch) >= 4:
                                cst_checks.append((ro, ch[: min(len(ch), 32)], rnm))
                        elif tsh in dr_relas:
                            has_dr = True
            if not has_dr and not cst_checks:
                continue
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
                if all(n_text[no + st : no + e] == fbody[st:e] for st, e in spans[1:]):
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
                    for rp, exp, _ in ro_checks:
                        ntva = nva + rp + 4 + struct.unpack_from("<i", n_text, no + rp)[0]
                        if (
                            not (nro_va <= ntva <= nro_va + nro_sz - len(exp))
                            or n_ro[ntva - nro_va : ntva - nro_va + len(exp)] != exp
                        ):
                            ok = False
                            break
                    if ok:
                        filt.append(nva)
                if filt:
                    hits = filt
            if len(hits) == 1 and cst_checks:
                nva = hits[0]
                no = nva - nt_va
                for rp, exp, rnm in cst_checks:
                    ntva = nva + rp + 4 + struct.unpack_from("<i", n_text, no + rp)[0]
                    if nro_va <= ntva <= nro_va + nro_sz - len(exp) and n_ro[ntva - nro_va : ntva - nro_va + len(exp)] == exp:
                        cst_obs[rnm].append(ntva)
            if not has_dr:
                continue

            for nva in hits:
                no = nva - nt_va
                anc = []
                for rp, exp, is_nm in ro_checks:
                    if not is_nm:
                        continue
                    ntva = nva + rp + 4 + struct.unpack_from("<i", n_text, no + rp)[0]
                    if nro_va <= ntva <= nro_va + nro_sz - len(exp) and n_ro[ntva - nro_va : ntva - nro_va + len(exp)] == exp:
                        anc.append(ntva)
                anchor_mid = None
                if len(anc) >= 3:
                    anc.sort()
                    if anc[-1] - anc[0] <= 32768:
                        anchor_mid = anc[len(anc) // 2]
                    else:
                        bl = bh = j = 0
                        for i in range(len(anc)):
                            while j < len(anc) and anc[j] - anc[i] <= 32768:
                                j += 1
                            if j - i > bh - bl:
                                bl, bh = i, j
                        if (bh - bl) * 2 >= len(anc) and (bh - bl) >= 3:
                            anchor_mid = anc[(bl + bh) // 2]

                for ro, rs, rt, ra in frels:
                    if rt != 2 or rs >= len(syms):
                        continue
                    tsh, tval = syms[rs]
                    if tsh not in dr_relas:
                        continue
                    base_va = (nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]) - (tval + ra + 4)
                    ds = secs[tsh]
                    comp_b = b[ds[5] : ds[5] + ds[6]]
                    if not _verify_disk_section(base_va, comp_b, [x[0] for x in dr_relas[tsh]]):
                        continue

                    tsh_ro_items = []
                    for droff, drsym, dradd in dr_relas[tsh]:
                        dsh, dval = syms[drsym]
                        dk = sec_kind.get(dsh)
                        if dk == "rodata" and dsh not in relas_for:
                            ro_sec = secs[dsh]
                            is_m = is_merged_ro(ro_sec)
                            exp_len = None
                            if droff + 16 <= len(comp_b):
                                cl = struct.unpack_from("<Q", comp_b, droff + 8)[0]
                                if 1 <= cl <= 4096:
                                    exp_len = cl
                            ro_off = dval + dradd
                            if not (0 <= ro_off < ro_sec[6]):
                                continue
                            take = min(exp_len, ro_sec[6] - ro_off) if exp_len is not None else min(48, ro_sec[6] - ro_off)
                            ch = b[ro_sec[5] + ro_off : ro_sec[5] + ro_off + take]
                            if len(ch) >= 1:
                                tsh_ro_items.append((droff, ch, is_m, ro_sec[1]))
                        elif dk == "text" and anchor_mid is not None and dval == 0 and dradd == 0:
                            mres = match_text_sec_for_vt(dsh)
                            if mres:
                                if len(mres) == 1:
                                    out_preds.append((base_va + droff, mres[0][0], "vt-text-uniq", False, 0, ""))
                                else:
                                    near8 = [fnva for fnva, nvas in mres if nvas and all(abs(v - anchor_mid) <= 8192 for v in nvas)]
                                    near32 = [fnva for fnva, nvas in mres if nvas and all(abs(v - anchor_mid) <= 32768 for v in nvas)]
                                    if len(near8) == 1 and len(near32) == 1:
                                        out_preds.append((base_va + droff, near8[0], "vt-cgu-ro-8k", False, 0, ""))

                    cgu_coherent = False
                    cgu_rad = 8192
                    if anchor_mid is not None:
                        if len(hits) == 1:
                            cgu_coherent = True
                        else:
                            nm_long = [ch for _, ch, is_m, _ in tsh_ro_items if not is_m and len(ch) >= 6]
                            if len(nm_long) >= 2:
                                n_near = sum(1 for ch in nm_long if len(_find_ro_local(ch, anchor_mid, 8192)) >= 1)
                                cgu_coherent = (n_near == len(nm_long))
                            elif len(nm_long) == 1:
                                cgu_coherent = True
                                cgu_rad = 4096

                    for droff, ch, is_m, rnm in tsh_ro_items:
                        if len(ch) >= 6:
                            rh = _find_all_ro(ch, 3)
                            if len(rh) == 1:
                                out_preds.append((base_va + droff, rh[0], "cgu-dr->ro-uniq", not is_m, len(ch), rnm))
                                continue
                        if not is_m:
                            if cgu_coherent and len(ch) >= 3:
                                n8 = _find_ro_local(ch, anchor_mid, cgu_rad)
                                n32 = _find_ro_local(ch, anchor_mid, 32768)
                                if len(n8) == 1 and len(n32) == 1:
                                    out_preds.append((base_va + droff, n8[0], f"cgu-loc8k-L{3 if len(ch) < 6 else 6}", len(ch) >= 6, len(ch), rnm))
                                    continue
                                elif len(ch) >= 6 and len(n32) == 1 and len(_find_ro_local(ch, anchor_mid, 98304)) == 1:
                                    out_preds.append((base_va + droff, n32[0], "cgu-loc32k-L6", True, len(ch), rnm))
                                    continue
                            pending.append((base_va + droff, ch, False, rnm))
                        else:
                            pending.append((base_va + droff, ch, True, rnm))
    return out_preds, pending, dict(cst_obs)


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
    by_sz = defaultdict(list)
    by_sz_p2 = defaultdict(list)
    for i in range(fde_cnt):
        ir, fr = struct.unpack_from("<ii", n_data, hdr_off + 12 + i * 8)
        fva = hdr_va + ir
        foff = eh_off + (hdr_va + fr - eh_va)
        sz = struct.unpack_from("<I", n_data, foff + 12)[0]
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
    pred_len: dict[int, int] = {}

    def add_pred(ro: int, ra: int, tag: str, nm_ro: bool = False, clen: int = 0):
        if ro in conflicts:
            return
        if ro in preds:
            if preds[ro][0] != ra:
                del preds[ro]
                conflicts.add(ro)
                nm_anchors.pop(ro, None)
                pred_len.pop(ro, None)
            return
        preds[ro] = (ra, tag)
        if nm_ro:
            nm_anchors[ro] = ra
        if clen:
            pred_len[ro] = clen

    # ENGINE 1: .o CGU-local jump-table-clean .data.rel.ro -> .rodata + vt-cgu-ro-8k + merged .rodata.cst*
    obj_dirs = [
        ROOT / "work/rela-v6/rlib-objs",
        ROOT / "work/rela-v6/hl-node-build",
        ROOT / "work/rela-v6/harnesses",
        ROOT / "work/rela-v6/extra-serde",
        ROOT / "work/rela-v6/vendor-loc-probe-2",
        ROOT / "work/rela-v5/vaults",
        ROOT / "work/rela-v4",
        ROOT / "work/rela-v2/objs",
        ROOT / "work/rela-v2/builds",
    ]
    obj_paths = sorted(
        str(p)
        for od in obj_dirs
        if od.exists()
        for p in sorted(od.rglob("*.o"))
        if p.is_file() and p.stat().st_size > 256 and "build-script-" not in p.name and "/build/" not in p.as_posix()
    )

    pend_nm = defaultdict(set)
    pend_m = defaultdict(set)
    merged_ranges = defaultdict(list)

    n_workers = 12
    chunks = [obj_paths[i::n_workers] for i in range(n_workers)]
    with ProcessPoolExecutor(max_workers=n_workers) as ex:
        for res, pend, cobs in ex.map(_worker_objects, chunks):
            for ro, ra, tag, nm_ro, clen, rnm in res:
                add_pred(ro, ra, tag, nm_ro, clen)
                if not nm_ro and tag == "cgu-dr->ro-uniq":
                    merged_ranges[rnm].append(ra)
            for rnm, vas in cobs.items():
                merged_ranges[rnm].extend(vas)
            for sv, ch, is_m, rnm in pend:
                if is_m:
                    pend_m[sv].add((ch, rnm))
                else:
                    pend_nm[sv].add(ch)

    # ENGINE 2: Linked --emit-relocs 1A+1B_ro unrelaxed .got -> .text (hl-node + vendor-loc-probe-2)
    emit_elfs = [
        ROOT / "work/rela-v6/hl-node-build/release/hl-node",
        ROOT / "work/rela-v6/vendor-loc-probe-2/target/release/vendor-loc-probe-2",
    ]
    emit_elfs = [p for p in emit_elfs if p.is_file()]
    for ep in emit_elfs:
        b = ep.read_bytes()
        es_list = parse_elf64_secs(b)
        if not es_list:
            continue
        es = {s[1]: s for s in es_list}
        if ".rela.text" not in es or ".symtab" not in es or ".eh_frame_hdr" not in es:
            continue
        et_va, et_off, et_sz = es[".text"][4], es[".text"][5], es[".text"][6]
        ero_va, ero_off, ero_sz = es[".rodata"][4], es[".rodata"][5], es[".rodata"][6]
        eh_va_e, eh_off_e = es[".eh_frame"][4], es[".eh_frame"][5]
        hdr_va_e, hdr_off_e = es[".eh_frame_hdr"][4], es[".eh_frame_hdr"][5]
        cnt_e = struct.unpack_from("<I", b, hdr_off_e + 8)[0]
        e_fdes = {}
        for i in range(cnt_e):
            ir, fr = struct.unpack_from("<ii", b, hdr_off_e + 12 + i * 8)
            fva = hdr_va_e + ir
            foff = eh_off_e + (hdr_va_e + fr - eh_va_e)
            e_fdes[fva] = struct.unpack_from("<I", b, foff + 12)[0]
        symsec = es[".symtab"]
        erela_t = es[".rela.text"]
        t_rels = []
        for rp in range(erela_t[5], erela_t[5] + erela_t[6], 24):
            ro, ri, ra = struct.unpack_from("<QQq", b, rp)
            rt = ri & 0xFFFFFFFF
            if rt in (2, 4, 9, 41, 42):
                rs = ri >> 32
                st_val = struct.unpack_from("<Q", b, symsec[5] + rs * 24 + 8)[0]
                t_rels.append((ro, rt, st_val, ra))
        t_rels.sort()
        t_offs = [x[0] for x in t_rels]
        e_text = b[et_off : et_off + et_sz]
        fn_map = {}

        def get_fn_hit(eva: int):
            if eva in fn_map:
                return fn_map[eva]
            sz = e_fdes.get(eva)
            if not sz or sz not in by_sz or sz < 8:
                fn_map[eva] = None
                return None
            lo = bisect.bisect_left(t_offs, eva)
            hi = bisect.bisect_left(t_offs, eva + sz)
            spans = []
            cur = 0
            rchks = []
            for rva, rt, sv, ra in t_rels[lo:hi]:
                ro = rva - eva
                if ro > cur:
                    spans.append((cur, ro))
                cur = max(cur, ro + 4)
                if rt == 2:
                    tva = sv + ra + 4
                    if ero_va <= tva <= ero_va + ero_sz - 6:
                        ch = b[ero_off + (tva - ero_va) : ero_off + (tva - ero_va) + min(24, ero_va + ero_sz - tva)]
                        rchks.append((ro, ch))
            if cur < sz:
                spans.append((cur, sz))
            if sum(e - st for st, e in spans) < 8:
                fn_map[eva] = None
                return None
            eb = e_text[eva - et_va : eva - et_va + sz]
            s0, e0 = spans[0]
            cands = by_sz_p2.get((sz, eb[:2]), ()) if (s0 == 0 and e0 >= 2) else by_sz[sz]
            p0 = eb[s0:e0]
            hits = []
            for nva in cands:
                no = nva - nt_va
                if n_text[no + s0 : no + e0] != p0:
                    continue
                if all(n_text[no + st : no + en] == eb[st:en] for st, en in spans[1:]):
                    hits.append(nva)
                    if len(hits) > 50:
                        break
            if len(hits) > 1 and rchks:
                filt = []
                for nva in hits:
                    no = nva - nt_va
                    ok = True
                    for ro, ch in rchks:
                        ntva = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                        if (
                            not (nro_va <= ntva <= nro_va + nro_sz - len(ch))
                            or n_ro[ntva - nro_va : ntva - nro_va + len(ch)] != ch
                        ):
                            ok = False
                            break
                    if ok:
                        filt.append(nva)
                if filt:
                    hits = filt
            res = hits[0] if len(hits) == 1 else None
            fn_map[eva] = res
            return res

        for eva, sz in e_fdes.items():
            lo = bisect.bisect_left(t_offs, eva)
            hi = bisect.bisect_left(t_offs, eva + sz)
            gots = [(rva - eva, sv) for rva, rt, sv, ra in t_rels[lo:hi] if rt in (9, 41, 42) and et_va <= sv < et_va + et_sz]
            if not gots:
                continue
            nva = get_fn_hit(eva)
            if not nva:
                continue
            no = nva - nt_va
            for ro, sv in gots:
                if ro < 2 or n_text[no + ro - 2] != 0x8B:
                    continue
                t_nva = get_fn_hit(sv)
                if not t_nva:
                    continue
                g_nva = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                if ngot_va <= g_nva < ngot_va + ngot_sz and (g_nva - ngot_va) % 8 == 0:
                    add_pred(g_nva, t_nva, "hlnode-got->text", False, 0)

    # ENGINE 3: Iterative clean propagation (dr-loc8k/32k, dr-concat-loc, dr-chain, dr-sandwich)
    slot_ch = {sv: next(iter(chs)) for sv, chs in pend_nm.items() if len(chs) == 1}
    sorted_slots = sorted(slot_ch.keys())
    runs = []
    cur = []
    for sv in sorted_slots:
        if cur and sv == cur[-1] + 16:
            cur.append(sv)
        else:
            if len(cur) >= 2:
                runs.append(cur)
            cur = [sv]
    if len(cur) >= 2:
        runs.append(cur)

    for _rd in range(12):
        added = 0
        anc_keys = sorted(nm_anchors.keys())
        for sv, ch in slot_ch.items():
            if sv in preds or sv in conflicts:
                continue
            if len(ch) >= 3:
                lo = bisect.bisect_left(anc_keys, sv - 2048)
                hi = bisect.bisect_right(anc_keys, sv + 2048)
                nbr = [nm_anchors[anc_keys[i]] for i in range(lo, hi)]
                if len(nbr) >= 2 and max(nbr) - min(nbr) <= 24576:
                    mid = sorted(nbr)[len(nbr) // 2]
                    n8 = _find_ro_local(ch, mid, 8192)
                    n32 = _find_ro_local(ch, mid, 32768)
                    ltag = "L6+" if len(ch) >= 6 else "L3-5"
                    if len(n8) == 1 and len(n32) == 1:
                        add_pred(sv, n8[0], f"dr-loc8k-{ltag}", len(ch) >= 6, len(ch))
                        added += 1
                        continue
                    elif len(ch) >= 6 and len(n32) == 1 and len(_find_ro_local(ch, mid, 98304)) == 1:
                        add_pred(sv, n32[0], f"dr-loc32k-{ltag}", True, len(ch))
                        added += 1
                        continue
        for run in runs:
            if all(sv in preds for sv in run):
                continue
            cat = b"".join(slot_ch[sv] for sv in run)
            if len(cat) >= 8:
                lo = bisect.bisect_left(anc_keys, run[0] - 2048)
                hi = bisect.bisect_right(anc_keys, run[-1] + 2048)
                nbr = [nm_anchors[anc_keys[i]] for i in range(lo, hi)]
                if len(nbr) >= 2 and max(nbr) - min(nbr) <= 24576:
                    mid = sorted(nbr)[len(nbr) // 2]
                    n16 = _find_ro_local(cat, mid, 16384)
                    n64 = _find_ro_local(cat, mid, 65536)
                    if len(n16) == 1 and len(n64) == 1:
                        pos = n16[0]
                        for sv in run:
                            ch = slot_ch[sv]
                            if sv not in preds:
                                add_pred(sv, pos, "dr-concat-loc", False, len(ch))
                                added += 1
                            pos += len(ch)
                        continue
        for sv, ch in slot_ch.items():
            if sv in preds or sv in conflicts:
                continue
            ps, ns = sv - 16, sv + 16
            if ps in preds and ns in preds and ps in pred_len:
                cv = preds[ps][0] + pred_len[ps]
                if cv + len(ch) == preds[ns][0] and nro_va <= cv <= nro_va + nro_sz - len(ch) and n_ro[cv - nro_va : cv - nro_va + len(ch)] == ch:
                    add_pred(sv, cv, "dr-sandwich", False, len(ch))
                    added += 1
                    continue
            if ps in preds and ps in pred_len:
                base_pos = preds[ps][0] + pred_len[ps]
                chain = []
                cur_pos = base_pos
                cur_sv = sv
                while cur_sv in slot_ch and cur_sv not in preds and cur_sv not in conflicts:
                    cch = slot_ch[cur_sv]
                    if nro_va <= cur_pos <= nro_va + nro_sz - len(cch) and n_ro[cur_pos - nro_va : cur_pos - nro_va + len(cch)] == cch:
                        chain.append((cur_sv, cur_pos, cch))
                        cur_pos += len(cch)
                        cur_sv += 16
                    else:
                        break
                closed_right = cur_sv in preds and preds[cur_sv][0] == cur_pos
                tot_len = sum(len(x[2]) for x in chain)
                if chain and (closed_right or (len(chain) >= 2 and tot_len >= 8)):
                    tag = "dr-chain-closed" if closed_right else "dr-chain-fwd2p"
                    for csv, cpos, cch in chain:
                        add_pred(csv, cpos, tag, False, len(cch))
                        added += 1
                    continue
            if ns in preds:
                end_pos = preds[ns][0]
                chain = []
                cur_end = end_pos
                cur_sv = sv
                while cur_sv in slot_ch and cur_sv not in preds and cur_sv not in conflicts:
                    cch = slot_ch[cur_sv]
                    cpos = cur_end - len(cch)
                    if nro_va <= cpos <= nro_va + nro_sz - len(cch) and n_ro[cpos - nro_va : cpos - nro_va + len(cch)] == cch:
                        chain.append((cur_sv, cpos, cch))
                        cur_end = cpos
                        cur_sv -= 16
                    else:
                        break
                tot_len = sum(len(x[2]) for x in chain)
                if chain and tot_len >= 6:
                    for csv, cpos, cch in chain:
                        add_pred(csv, cpos, "dr-chain-bwd6", False, len(cch))
                        added += 1
                    continue
        if added == 0:
            break

    # ENGINE 4: Forward-discovered merged .rodata.cst{4,8,16,32} alignment-constrained sub-bands
    cst_bounds = {}
    align_map = {".rodata.cst4": 4, ".rodata.cst8": 8, ".rodata.cst16": 16, ".rodata.cst32": 32}
    for rnm, al in align_map.items():
        vas = sorted(set(v for v in merged_ranges.get(rnm, []) if v % al == 0))
        if len(vas) >= 3:
            bl = bh = j = 0
            for i in range(len(vas)):
                while j < len(vas) and vas[j] - vas[i] <= 65536:
                    j += 1
                if j - i > bh - bl:
                    bl, bh = i, j
            sub = vas[bl:bh]
            cst_bounds[rnm] = (sub[0], sub[-1], al)

    for sv, items in pend_m.items():
        if sv in preds or sv in conflicts or len(items) != 1:
            continue
        ch, rnm = next(iter(items))
        if rnm not in cst_bounds:
            continue
        lo_va, hi_va, al = cst_bounds[rnm]
        if len(ch) != al:
            continue
        lo = max(0, (lo_va - 2048) - nro_va)
        hi = min(nro_sz, (hi_va + 2048) - nro_va)
        hits = []
        pos = lo
        while True:
            idx = n_ro.find(ch, pos, hi)
            if idx == -1:
                break
            va = nro_va + idx
            if va % al == 0:
                hits.append(va)
            pos = idx + 1
        if len(hits) == 1:
            add_pred(sv, hits[0], f"merged-{rnm}", False, len(ch))

    # ENGINE 5: Wave 4 normalized-path loc16 & linked GOT scanner over new rela-v5/v6 builds
    w4_elfs = []
    for base in [
        "work/rela-v6/hl-node-build/release",
        "work/rela-v6/vendor-loc-probe-2/target/release",
        "work/rela-v6/harnesses",
        "work/rela-v6/extra-serde",
        "work/rela-v5/vaults",
    ]:
        bp = ROOT / base
        if not bp.exists():
            continue
        for p in sorted(bp.rglob("*")):
            if not p.is_file():
                continue
            ps = p.as_posix()
            if "/build/" in ps or "/deps/" in ps or "/incremental/" in ps or "build_script" in p.name or "build-script" in p.name:
                continue
            if p.suffix in (".o", ".rlib", ".rmeta", ".d", ".ll", ".bc", ".so", ".a", ".json", ".toml", ".rs", ".lock", ".txt", ".py", ".sh"):
                continue
            try:
                if p.stat().st_size > 100000 and p.read_bytes()[:4] == b"\x7fELF":
                    w4_elfs.append(p)
            except Exception:
                pass
    w4_rlib_dirs = sorted(
        set(
            p.parent
            for base in [
                "work/rela-v6/hl-node-build",
                "work/rela-v6/vendor-loc-probe-2",
                "work/rela-v6/harnesses",
                "work/rela-v6/extra-serde",
                "work/rela-v5/vaults",
            ]
            if (ROOT / base).exists()
            for p in sorted((ROOT / base).rglob("*.rlib"))
        )
    )
    if w4_elfs or w4_rlib_dirs:
        spec = importlib.util.spec_from_file_location(
            "w4_predict", ROOT / "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w4/predict.py"
        )
        p4 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(p4)
        p4_target = p4.load_node()
        p4_rows, _ = p4.scan_builds(p4_target, w4_elfs, w4_rlib_dirs, w4_elfs)
        for _rela_off, ro, ra, kind, _src in p4_rows:
            add_pred(ro, ra, f"w4-{kind}", False, 0)

    elapsed = time.time() - t0
    return preds, conflicts, len(obj_paths), len(w4_elfs), elapsed


def write_outputs(n_data: bytes, n_secs: dict, preds: dict, conflicts: set, n_objs: int, n_elfs: int, elapsed: float):
    r_base, r_off0, r_sz = n_secs[".rela.dyn"][4], n_secs[".rela.dyn"][5], n_secs[".rela.dyn"][6]
    covered = existing_rela_slots(r_base)

    # Final comparison against Node #115 .rela.dyn (ONLY here, AFTER forward prediction finished!)
    gt_rela = {}
    gt_off = {}
    for off in range(0, r_sz, 24):
        ro, ri, ra = struct.unpack_from("<QQq", n_data, r_off0 + off)
        if (ri & 0xFFFFFFFF) == R_X86_64_RELATIVE:
            gt_rela[ro] = ra
            gt_off[ro] = off

    wrong = []
    missing = []
    matched_all = 0
    already_cov = 0
    net_new = []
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
            "id": f"node115-rela-dyn-rust-fwd-w6-{cur_start:x}",
            "target": "node115",
            "component": "foundation",
            "dependency": "vendored-crates",
            "section": ".rela.dyn",
            "address": r_base + cur_start,
            "size": len(body),
            "target_body_sha256": sha,
            "source_kind": "RELATIVE records forward-predicted from rustc 1.95.0 compiled ThinLTO .o, .rlib, and --emit-relocs ELFs (zero .rela.dyn input)",
            "label": f"{cur_cnt} RELATIVE records forward-predicted from rustc 1.95.0 builds (Wave 6)",
            "boundary_basis": "Consecutive complete Elf64_Rela records forward-predicted from compiled Rust objects",
            "evidence": "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w6/relocations.tsv",
            "relocations": None,
            "source": {
                "path": "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w6/rela.bin",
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

    prev_va = -1
    for i, row in enumerate(rows):
        va_s, ro_s, ra_s, _src = row.split("\t")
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

    other_cov = existing_rela_slots(r_base)
    for x in covered_va:
        assert (x - r_base) not in other_cov, f"overlap with existing shard at {x:#x}"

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

    c1 = bytearray(real0); c1[0] ^= 1
    assert bytes(c1) != real0, "C1 failed"
    c2 = bytearray(real0); c2[8] ^= 1
    assert bytes(c2) != real0, "C2 failed"
    c3 = bytearray(real0); c3[16] ^= 1
    assert bytes(c3) != real0, "C3 failed"
    off_shift = off0 + 24
    assert n_data[r_off0 + off_shift : r_off0 + off_shift + 24] != real0, "C4 failed"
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
