#!/usr/bin/env python3
"""Wave 7 strictly-forward .rela.dyn prototype scanner (ZERO #115 .rela.dyn reads before final grading)."""
from __future__ import annotations

import argparse
import bisect
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
from pathlib import Path
import hashlib
import re
import shutil
import struct
import tempfile
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT
WT = ROOT
PACKET = Path(__file__).resolve().parent
BIN_PATH = PACKET / "rela.bin"
TSV_PATH = PACKET / "relocations.tsv"
SUMMARY_PATH = PACKET / "summary.json"
LOG_PATH = PACKET / "offline.log"
MANIFEST_PATH = PACKET / "MANIFEST.sha256"
SHARD_REL = "research/data-windows/rela-dyn-rust-forward-w7.json"
SHARD_PATH = ROOT / SHARD_REL
REG_PATH = ROOT / "research/data-windows.json"
NODE_PATH = BASE / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
R_X86_64_RELATIVE = 8

_G: dict = {}


def ar_objects(raw: bytes):
    if len(raw) < 8 or raw[:8] != b"!<arch>\n":
        return
    pos = 8
    while pos + 60 <= len(raw):
        hdr = raw[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            break
        try:
            size = int(hdr[48:58].strip())
        except ValueError:
            break
        body = raw[pos + 60 : pos + 60 + size]
        pos += 60 + size + (size & 1)
        if len(body) >= 64 and body[:6] == b"\x7fELF\x02\x01":
            yield body


def parse_elf64_secs(data: bytes):
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2:
        return None
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shoff == 0 or e_shoff + e_shentsize > len(data):
        return None
    if e_shnum == 0:
        e_shnum = struct.unpack_from("<Q", data, e_shoff + 32)[0]
    if e_shstrndx == 0xFFFF:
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


def is_merged_ro(sec) -> bool:
    return bool(sec[3] & 0x30) or ".rodata.str" in sec[1] or ".rodata.cst" in sec[1]


def load_node():
    raw = NODE_PATH.read_bytes()
    if hashlib.sha256(raw).hexdigest() != TARGET_SHA256:
        raise RuntimeError("node #115 SHA-256 mismatch")
    secs = {s[1]: s for s in parse_elf64_secs(raw)}
    return raw, secs


def existing_rela_slots(r_base: int) -> set[int]:
    reg = json.loads((BASE / "research/data-windows.json").read_text())
    covered: set[int] = set()
    for w in reg.get("data_windows", []):
        if w.get("section") == ".rela.dyn":
            off = w["address"] - r_base
            for x in range(off, off + w["size"], 24):
                covered.add(x)
    for entry in reg.get("shards", []):
        sp = entry["path"] if isinstance(entry, dict) else entry
        if sp == SHARD_REL:
            continue
        p = BASE / sp
        if not p.exists():
            continue
        sh = json.loads(p.read_text())
        for w in (sh.get("data_windows") or []) + (sh.get("windows") or []):
            if w.get("section") == ".rela.dyn":
                off = w["address"] - r_base
                for x in range(off, off + w["size"], 24):
                    covered.add(x)
    return covered


def init_node_globals(n_data: bytes, n_secs: dict):
    nt_va, nt_off, nt_sz = n_secs[".text"][4], n_secs[".text"][5], n_secs[".text"][6]
    nro_va, nro_off, nro_sz = n_secs[".rodata"][4], n_secs[".rodata"][5], n_secs[".rodata"][6]
    ndr_va, ndr_off, ndr_sz = n_secs[".data.rel.ro"][4], n_secs[".data.rel.ro"][5], n_secs[".data.rel.ro"][6]
    nda_va, nda_off, nda_sz = n_secs[".data"][4], n_secs[".data"][5], n_secs[".data"][6]
    ngot_va, ngot_off, ngot_sz = n_secs[".got"][4], n_secs[".got"][5], n_secs[".got"][6]
    n_text = n_data[nt_off : nt_off + nt_sz]
    n_ro = n_data[nro_off : nro_off + nro_sz]
    n_dr = n_data[ndr_off : ndr_off + ndr_sz]
    n_da = n_data[nda_off : nda_off + nda_sz]

    hdr_va, hdr_off, _ = n_secs[".eh_frame_hdr"][4], n_secs[".eh_frame_hdr"][5], n_secs[".eh_frame_hdr"][6]
    eh_va, eh_off, _ = n_secs[".eh_frame"][4], n_secs[".eh_frame"][5], n_secs[".eh_frame"][6]
    fde_cnt = struct.unpack_from("<I", n_data, hdr_off + 8)[0]
    by_sz = defaultdict(list)
    by_sz_p2 = defaultdict(list)
    fde_sz = {}
    for i in range(fde_cnt):
        ir, fr = struct.unpack_from("<ii", n_data, hdr_off + 12 + i * 8)
        fva = hdr_va + ir
        foff = eh_off + (hdr_va + fr - eh_va)
        sz = struct.unpack_from("<I", n_data, foff + 12)[0]
        fde_sz[fva] = sz
        by_sz[sz].append(fva)
        if sz >= 2:
            no = fva - nt_va
            by_sz_p2[(sz, n_text[no : no + 2])].append(fva)

    _G.clear()
    _G.update(
        nt_va=nt_va, nt_sz=nt_sz, n_text=n_text,
        nro_va=nro_va, nro_sz=nro_sz, n_ro=n_ro,
        ndr_va=ndr_va, ndr_sz=ndr_sz, n_dr=n_dr,
        nda_va=nda_va, nda_sz=nda_sz, n_da=n_da,
        ngot_va=ngot_va, ngot_sz=ngot_sz,
        by_sz=by_sz, by_sz_p2=by_sz_p2, fde_sz=fde_sz,
        ro_cache={},
    )


def _find_all_ro(needle: bytes, cap: int = 80) -> list[int]:
    if len(needle) < 3:
        return []
    cache = _G["ro_cache"]
    hit = cache.get(needle)
    if hit is not None:
        return hit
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


def _find_ro_local(needle: bytes, center_va: int, radius: int, cap: int = 4) -> list[int]:
    n_ro = _G["n_ro"]
    nro_va = _G["nro_va"]
    nro_sz = _G["nro_sz"]
    lo = max(0, (center_va - radius) - nro_va)
    hi = min(nro_sz, (center_va + radius) - nro_va + len(needle))
    hits = []
    pos = lo
    while True:
        idx = n_ro.find(needle, pos, hi)
        if idx < 0:
            break
        hits.append(nro_va + idx)
        pos = idx + 1
        if len(hits) >= cap:
            break
    return hits


def _reloc_mask_spans(sz: int, frels: list[tuple[int, int, int, int]]) -> list[tuple[int, int]] | None:
    ranges = []
    for ro, _rs, rt, _ra in frels:
        if rt in (2, 4, 9):
            lo, hi = ro, ro + 4
        elif rt in (41, 42):
            lo, hi = max(0, ro - 2), ro + 4
        elif rt == 22:
            lo, hi = max(0, ro - 3), ro + 4
        elif rt in (19, 20):
            lo, hi = max(0, ro - 4), min(sz, ro + 12)
        elif rt in (1, 10, 11):
            lo, hi = ro, ro + (8 if rt == 1 else 4)
        else:
            return None
        if hi > sz or lo < 0:
            return None
        ranges.append((lo, hi))
    ranges.sort()
    merged = []
    for lo, hi in ranges:
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    spans = []
    cur = 0
    for lo, hi in merged:
        if lo > cur:
            spans.append((cur, lo))
        cur = max(cur, hi)
    if cur < sz:
        spans.append((cur, sz))
    return spans


def _verify_disk_section(cand_va: int, comp_bytes: bytes, rel_slots: list[int], sec_kind: str = "dr") -> bool:
    if sec_kind == "dr":
        buf, va0, bsz = _G["n_dr"], _G["ndr_va"], _G["ndr_sz"]
    else:
        buf, va0, bsz = _G["n_da"], _G["nda_va"], _G["nda_sz"]
    sz = len(comp_bytes)
    off = cand_va - va0
    if off < 0 or off + sz > bsz or sz == 0:
        return False
    rset = sorted(set(rel_slots))
    for rs in rset:
        if rs < 0 or rs + 8 > sz:
            return False
        if struct.unpack_from("<Q", buf, off + rs)[0] != 0:
            return False
    cur = 0
    nonzero_static = 0
    for rs in rset:
        if rs > cur:
            nb = buf[off + cur : off + rs]
            cb = comp_bytes[cur:rs]
            if nb != cb:
                return False
            if any(cb):
                nonzero_static += rs - cur
        cur = max(cur, rs + 8)
    if cur < sz:
        nb = buf[off + cur : off + sz]
        cb = comp_bytes[cur:sz]
        if nb != cb:
            return False
        if any(cb):
            nonzero_static += sz - cur
    return nonzero_static >= 4


def _match_text_body(fbody: bytes, spans: list[tuple[int, int]], ro_checks: list[tuple[int, bytes, bool]], max_hits: int = 200, min_unmasked: int = 8) -> list[int]:
    sz = len(fbody)
    if not spans or sum(e - s for s, e in spans) < min_unmasked:
        return []
    by_sz = _G["by_sz"]
    by_sz_p2 = _G["by_sz_p2"]
    nt_va = _G["nt_va"]
    n_text = _G["n_text"]
    nro_va = _G["nro_va"]
    nro_sz = _G["nro_sz"]
    n_ro = _G["n_ro"]
    s0, e0 = spans[0]
    cands = by_sz_p2.get((sz, fbody[:2]), ()) if (s0 == 0 and e0 >= 2) else by_sz.get(sz, ())
    if not cands:
        return []
    p0 = fbody[s0:e0]
    hits = []
    for nva in cands:
        no = nva - nt_va
        if n_text[no + s0 : no + e0] != p0:
            continue
        if all(n_text[no + st : no + en] == fbody[st:en] for st, en in spans[1:]):
            hits.append(nva)
            if len(hits) > max_hits:
                break
    if not hits or len(hits) > max_hits:
        return []
    if len(hits) > 1 and ro_checks:
        filt = []
        for nva in hits:
            no = nva - nt_va
            ok = True
            for rp, exp, _ in ro_checks:
                ntva = nva + rp + 4 + struct.unpack_from("<i", n_text, no + rp)[0]
                if not (nro_va <= ntva <= nro_va + nro_sz - len(exp)) or n_ro[ntva - nro_va : ntva - nro_va + len(exp)] != exp:
                    ok = False
                    break
            if ok:
                filt.append(nva)
        if filt:
            hits = filt
    return hits


def _parse_obj_common(b: bytes):
    secs = parse_elf64_secs(b)
    if not secs:
        return None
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
        return None
    strsec = secs[symsec[7]]
    str_off = strsec[5]
    nsyms = symsec[6] // 24
    shndx_off = shndx_sec[5] if shndx_sec else 0
    syms = []
    sec_global_names = defaultdict(list)
    sec_subfuncs = defaultdict(list)  # shndx -> list of (st_val, st_size, bind, name) for multi-func .text sections
    for i in range(nsyms):
        st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", b, symsec[5] + i * 24)
        if st_shndx == 0xFFFF and shndx_sec:
            st_shndx = struct.unpack_from("<I", b, shndx_off + i * 4)[0]
        bind = st_info >> 4
        stype_sym = st_info & 0xF
        name = ""
        if st_name:
            end = b.find(b"\x00", str_off + st_name)
            name = b[str_off + st_name : end].decode("utf-8", "replace")
        syms.append((st_shndx, st_val, st_size, bind, name))
        if bind in (1, 2) and st_shndx != 0 and st_shndx < len(secs) and st_val == 0 and name:
            sec_global_names[st_shndx].append(name)
        if stype_sym == 2 and st_shndx != 0 and st_shndx < len(secs) and st_size >= 32 and name:
            sec_subfuncs[st_shndx].append((st_val, st_size, bind, name))

    sec_kind = {}
    for s in secs:
        nm, stype, sflags = s[1], s[2], s[3]
        if stype == 1 and (sflags & 4):
            sec_kind[s[0]] = "text"
        elif nm.startswith(".data.rel.ro"):
            sec_kind[s[0]] = "dr"
        elif nm.startswith(".rodata"):
            sec_kind[s[0]] = "rodata"
        elif nm.startswith(".data"):
            sec_kind[s[0]] = "data"
    return secs, syms, sec_global_names, relas_for, sec_kind, sec_subfuncs


def _iter_obj_bytes(kind: str, p_str: str):
    try:
        raw = Path(p_str).read_bytes()
    except Exception:
        return
    if kind == "o":
        yield raw
    elif kind in ("rlib", "ar"):
        yield from ar_objects(raw)


def _find_cgu_text_cluster(vas: list[int], max_span: int = 262144):
    """Find majority tight .text cluster [lo, hi] within a single .o CGU."""
    if len(vas) < 3:
        return None
    sv = sorted(vas)
    if sv[-1] - sv[0] <= max_span:
        return (sv[0], sv[-1])
    bl = bh = j = 0
    for i in range(len(sv)):
        while j < len(sv) and sv[j] - sv[i] <= max_span:
            j += 1
        if j - i > bh - bl:
            bl, bh = i, j
    if (bh - bl) >= 3 and (bh - bl) * 2 >= len(sv):
        return (sv[bl], sv[bh - 1])
    return None


def _worker_pass1(items: list[tuple[str, str, str]]):
    """Pass 1: Match .text sections in .o/.rlib files with o-cgu-coloc disambiguation & outlier filtering."""
    sym_uniq = defaultdict(set)
    sym_multi = defaultdict(set)
    for bid, kind, p_str in items:
        for b in _iter_obj_bytes(kind, p_str):
            parsed = _parse_obj_common(b)
            if not parsed:
                continue
            secs, syms, sec_global_names, relas_for, sec_kind, sec_subfuncs = parsed
            obj_uniq = []   # (gnames, nva, unmasked, has_ro)
            obj_multi = []  # (gnames, hits, unmasked)
            obj_tiny = []   # (gnames, s, frels, ro_checks, spans, unmasked)
            for s in secs:
                if sec_kind.get(s[0]) != "text":
                    continue
                # Multi-function .text section support (C/C++ static libs like librocksdb.a, libjemalloc.a, libzstd.a, libsecp256k1.a)
                subfs = sec_subfuncs.get(s[0])
                if subfs and (len(subfs) > 1 or not sec_global_names.get(s[0])):
                    rsec = relas_for.get(s[0])
                    all_frels = []
                    if rsec:
                        for p in range(rsec[5], rsec[5] + rsec[6], 24):
                            ro, ri, ra = struct.unpack_from("<QQq", b, p)
                            all_frels.append((ro, ri >> 32, ri & 0xFFFFFFFF, ra))
                        all_frels.sort()
                    all_offs = [x[0] for x in all_frels]
                    for sval, ssz, sbind, sname in subfs:
                        if sbind not in (1, 2) or ssz < 48 or ssz not in _G["by_sz"] or sval + ssz > s[6]:
                            continue
                        lo_r = bisect.bisect_left(all_offs, sval)
                        hi_r = bisect.bisect_left(all_offs, sval + ssz)
                        frels = [(ro - sval, rs, rt, ra) for ro, rs, rt, ra in all_frels[lo_r:hi_r]]
                        spans = _reloc_mask_spans(ssz, frels)
                        if not spans:
                            continue
                        unmasked = sum(e - st for st, e in spans)
                        if unmasked < 48:
                            continue
                        fbody = b[s[5] + sval : s[5] + sval + ssz]
                        hits = _match_text_body(fbody, spans, [], max_hits=5, min_unmasked=48)
                        if len(hits) == 1:
                            obj_uniq.append(([sname], hits[0], unmasked, False))
                    continue
                gnames = sec_global_names.get(s[0])
                if not gnames:
                    continue
                sz = s[6]
                if sz < 6 or sz not in _G["by_sz"]:
                    continue
                rsec = relas_for.get(s[0])
                frels = []
                ro_checks = []
                if rsec:
                    for p in range(rsec[5], rsec[5] + rsec[6], 24):
                        ro, ri, ra = struct.unpack_from("<QQq", b, p)
                        rs, rt = ri >> 32, ri & 0xFFFFFFFF
                        frels.append((ro, rs, rt, ra))
                        if rt == 2 and rs < len(syms):
                            tsh, tval, _, _, _ = syms[rs]
                            if sec_kind.get(tsh) == "rodata" and tsh not in relas_for:
                                ro_sec = secs[tsh]
                                ro_off = tval + ra + 4
                                if 0 <= ro_off < ro_sec[6]:
                                    take = min(24, ro_sec[6] - ro_off)
                                    if take >= 6:
                                        ro_checks.append((ro, b[ro_sec[5] + ro_off : ro_sec[5] + ro_off + take], not is_merged_ro(ro_sec)))
                spans = _reloc_mask_spans(sz, frels)
                if not spans:
                    continue
                unmasked = sum(e - st for st, e in spans)
                if unmasked < 8:
                    if unmasked >= 6 and sz <= 16:
                        obj_tiny.append((gnames, s, ro_checks, spans, unmasked))
                    continue
                fbody = b[s[5] : s[5] + sz]
                hits = _match_text_body(fbody, spans, ro_checks, max_hits=30, min_unmasked=8)
                if len(hits) == 1:
                    obj_uniq.append((gnames, hits[0], unmasked, bool(ro_checks)))
                elif 2 <= len(hits) <= 30:
                    obj_multi.append((gnames, hits, unmasked))

            cluster = _find_cgu_text_cluster([x[1] for x in obj_uniq])
            if cluster is not None and obj_tiny:
                lo_c, hi_c = cluster
                for gnames, s, ro_checks, spans, unmasked in obj_tiny:
                    fbody = b[s[5] : s[5] + s[6]]
                    # Fast scan only FDEs near cluster!
                    in_c = []
                    near_c = []
                    s0, e0 = spans[0]
                    p0 = fbody[s0:e0]
                    nt_va, n_text = _G["nt_va"], _G["n_text"]
                    for nva in _G["by_sz"].get(s[6], ()):
                        if nva < lo_c - 2097152 or nva > hi_c + 2097152:
                            continue
                        no = nva - nt_va
                        if n_text[no + s0 : no + e0] == p0 and all(n_text[no + st : no + en] == fbody[st:en] for st, en in spans[1:]):
                            near_c.append(nva)
                            if lo_c - 65536 <= nva <= hi_c + 65536:
                                in_c.append(nva)
                    if len(in_c) == 1 and len(near_c) == 1:
                        for gn in gnames:
                            sym_uniq[(bid, gn)].add(in_c[0])
            for gnames, nva, unmasked, has_ro in obj_uniq:
                # Require strong evidence for cross-object target symbols: >=48 unmasked B
                if unmasked < 48:
                    continue
                if cluster is not None:
                    lo_c, hi_c = cluster
                    if not has_ro and (nva < lo_c - 4194304 or nva > hi_c + 4194304):
                        continue
                for gn in gnames:
                    sym_uniq[(bid, gn)].add(nva)

            for gnames, hits, unmasked in obj_multi:
                promoted = None
                if cluster is not None:
                    lo_c, hi_c = cluster
                    in_c = [h for h in hits if lo_c - 65536 <= h <= hi_c + 65536]
                    near_c = [h for h in hits if lo_c - 2097152 <= h <= hi_c + 2097152]
                    if len(in_c) == 1 and len(near_c) == 1:
                        promoted = in_c[0]
                if promoted is not None:
                    for gn in gnames:
                        sym_uniq[(bid, gn)].add(promoted)
                elif 2 <= len(hits) <= 20 and unmasked >= 8:
                    for gn in gnames:
                        sym_multi[(bid, gn)].add(tuple(hits))
    return dict(sym_uniq), dict(sym_multi)


def _worker_pass2(args_tuple):
    """Pass 2: Emit .got->.text (8b/ff15/ff25), .data.rel.ro->.text (local+xobj+cgu), and .data.rel.ro->.rodata."""
    items, uniq_syms, multi_syms, ambig_caller_vas = args_tuple
    nt_va = _G["nt_va"]
    n_text = _G["n_text"]
    nro_va = _G["nro_va"]
    nro_sz = _G["nro_sz"]
    n_ro = _G["n_ro"]
    ngot_va = _G["ngot_va"]
    ngot_sz = _G["ngot_sz"]

    out_preds = []
    pending = []
    cst_obs = defaultdict(list)

    for bid, kind, p_str in items:
        for b in _iter_obj_bytes(kind, p_str):
            parsed = _parse_obj_common(b)
            if not parsed:
                continue
            secs, syms, _sec_global_names, relas_for, sec_kind, sec_subfuncs = parsed

            dr_relas = {}
            for sh_i, rsec in relas_for.items():
                if sec_kind.get(sh_i) == "dr":
                    rels = []
                    for p in range(rsec[5], rsec[5] + rsec[6], 24):
                        ro, ri, ra = struct.unpack_from("<QQq", b, p)
                        if (ri & 0xFFFFFFFF) == 1:
                            rels.append((ro, ri >> 32, ra))
                    if rels:
                        dr_relas[sh_i] = rels

            local_text_cache = {}

            def match_local_text(tsh_i: int):
                if tsh_i in local_text_cache:
                    return local_text_cache[tsh_i]
                ts = secs[tsh_i]
                tsz = ts[6]
                if tsz < 8 or tsz not in _G["by_sz"]:
                    local_text_cache[tsh_i] = []
                    return []
                trsec = relas_for.get(tsh_i)
                tfrels = []
                tro_chks = []
                if trsec:
                    for p in range(trsec[5], trsec[5] + trsec[6], 24):
                        ro, ri, ra = struct.unpack_from("<QQq", b, p)
                        rs, rt = ri >> 32, ri & 0xFFFFFFFF
                        tfrels.append((ro, rs, rt, ra))
                        if rt == 2 and rs < len(syms):
                            rsh, rval, _, _, _ = syms[rs]
                            if sec_kind.get(rsh) == "rodata" and rsh not in relas_for:
                                ro_sec = secs[rsh]
                                ro_off = rval + ra + 4
                                if 0 <= ro_off < ro_sec[6]:
                                    take = min(24, ro_sec[6] - ro_off)
                                    if take >= 6:
                                        tro_chks.append((ro, b[ro_sec[5] + ro_off : ro_sec[5] + ro_off + take], not is_merged_ro(ro_sec)))
                tspans = _reloc_mask_spans(tsz, tfrels)
                if not tspans:
                    local_text_cache[tsh_i] = []
                    return []
                tbody = b[ts[5] : ts[5] + tsz]
                thits = _match_text_body(tbody, tspans, tro_chks, max_hits=30)
                res = []
                for fnva in thits:
                    fno = fnva - nt_va
                    nvas = []
                    for rp, exp, is_nm in tro_chks:
                        if not is_nm:
                            continue
                        ntva = fnva + rp + 4 + struct.unpack_from("<i", n_text, fno + rp)[0]
                        if nro_va <= ntva <= nro_va + nro_sz - len(exp) and n_ro[ntva - nro_va : ntva - nro_va + len(exp)] == exp:
                            nvas.append(ntva)
                    res.append((fnva, nvas))
                local_text_cache[tsh_i] = res
                return res

            for s in secs:
                if sec_kind.get(s[0]) != "text":
                    continue
                rsec = relas_for.get(s[0])
                if not rsec:
                    continue
                subfs = sec_subfuncs.get(s[0])
                if subfs and len(subfs) > 1:
                    all_frels = []
                    for p in range(rsec[5], rsec[5] + rsec[6], 24):
                        ro, ri, ra = struct.unpack_from("<QQq", b, p)
                        all_frels.append((ro, ri >> 32, ri & 0xFFFFFFFF, ra))
                    all_frels.sort()
                    all_offs = [x[0] for x in all_frels]
                    for sval, ssz, _sbind, _sname in subfs:
                        if ssz < 32 or ssz not in _G["by_sz"] or sval + ssz > s[6]:
                            continue
                        lo_r = bisect.bisect_left(all_offs, sval)
                        hi_r = bisect.bisect_left(all_offs, sval + ssz)
                        frels = [(ro - sval, rs, rt, ra) for ro, rs, rt, ra in all_frels[lo_r:hi_r]]
                        has_g = any(rt in (9, 41, 42) for _, _, rt, _ in frels)
                        has_d = any(rt == 2 and rs < len(syms) and syms[rs][0] in dr_relas for _, rs, rt, _ in frels)
                        if not has_g and not has_d:
                            continue
                        spans = _reloc_mask_spans(ssz, frels)
                        if not spans or sum(e - st for st, e in spans) < 32:
                            continue
                        fbody = b[s[5] + sval : s[5] + sval + ssz]
                        hits = _match_text_body(fbody, spans, [], max_hits=5, min_unmasked=32)
                        if len(hits) != 1:
                            continue
                        nva = hits[0]
                        if nva in ambig_caller_vas:
                            continue
                        no = nva - nt_va
                        for ro, rs, rt, ra in frels:
                            if rs >= len(syms):
                                continue
                            if rt in (9, 41, 42) and ro >= 2 and ro + 4 <= ssz:
                                op = n_text[no + ro - 2]
                                modrm = n_text[no + ro - 1]
                                if not ((op == 0x8B and (modrm & 0xC7) == 0x05) or (op == 0xFF and modrm in (0x15, 0x25))):
                                    continue
                                g_nva = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                                if not (ngot_va <= g_nva < ngot_va + ngot_sz and (g_nva - ngot_va) % 8 == 0):
                                    continue
                                _tsh, _tval, _, _, sname = syms[rs]
                                if not sname:
                                    continue
                                t_nva = uniq_syms.get(("sysroot", sname)) or uniq_syms.get((bid, sname)) or uniq_syms.get(("global", sname))
                                if t_nva is not None:
                                    out_preds.append((g_nva, t_nva, "o-native-got->text", False, 0, ""))
                            elif rt == 2 and syms[rs][0] in dr_relas and ro + 4 <= ssz:
                                tsh, tval, _, _, _ = syms[rs]
                                dsec = secs[tsh]
                                ref_off = tval + ra + 4
                                if not (0 <= ref_off < dsec[6]):
                                    continue
                                nd_ref = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                                base_va = nd_ref - ref_off
                                drels = dr_relas[tsh]
                                rslots = [x[0] for x in drels]
                                comp_b = b[dsec[5] : dsec[5] + dsec[6]]
                                if not _verify_disk_section(base_va, comp_b, rslots, "dr"):
                                    continue
                                for droff, drsym, dradd in drels:
                                    if drsym >= len(syms) or dradd != 0:
                                        continue
                                    dsh, dval, _dsz, _dbind, dsname = syms[drsym]
                                    if not dsname:
                                        continue
                                    t_nva = uniq_syms.get(("sysroot", dsname)) or uniq_syms.get((bid, dsname)) or uniq_syms.get(("global", dsname))
                                    if t_nva is not None:
                                        out_preds.append((base_va + droff, t_nva, "o-native-vt->text", False, 0, ""))
                    continue
                sz = s[6]
                if sz < 8 or sz not in _G["by_sz"]:
                    continue
                frels = []
                ro_checks = []
                cst_checks = []
                has_dr = False
                has_got = False
                for p in range(rsec[5], rsec[5] + rsec[6], 24):
                    ro, ri, ra = struct.unpack_from("<QQq", b, p)
                    rs, rt = ri >> 32, ri & 0xFFFFFFFF
                    frels.append((ro, rs, rt, ra))
                    if rt in (9, 41, 42):
                        has_got = True
                    if rt == 2 and rs < len(syms):
                        tsh, tval, _, _, _ = syms[rs]
                        if tsh in dr_relas:
                            has_dr = True
                        elif sec_kind.get(tsh) == "rodata" and tsh not in relas_for:
                            ro_sec = secs[tsh]
                            ro_off = tval + ra + 4
                            if 0 <= ro_off < ro_sec[6]:
                                is_m = is_merged_ro(ro_sec)
                                take = min(24, ro_sec[6] - ro_off)
                                if take >= 6:
                                    ro_checks.append((ro, b[ro_sec[5] + ro_off : ro_sec[5] + ro_off + take], not is_m))
                                if is_m and ro_sec[1] in (".rodata.cst4", ".rodata.cst8", ".rodata.cst16", ".rodata.cst32"):
                                    al = int(ro_sec[1].split("cst")[1])
                                    if ro_off + al <= ro_sec[6]:
                                        cst_checks.append((ro, b[ro_sec[5] + ro_off : ro_sec[5] + ro_off + al], ro_sec[1]))
                if not has_dr and not has_got and not cst_checks:
                    continue
                spans = _reloc_mask_spans(sz, frels)
                if not spans:
                    continue
                fbody = b[s[5] : s[5] + sz]
                hits = _match_text_body(fbody, spans, ro_checks, max_hits=200)
                if not hits:
                    continue

                if len(hits) == 1:
                    nva = hits[0]
                    no = nva - nt_va
                    unmasked_bytes = sum(e - st for st, e in spans)
                    has_strong_anchor = (unmasked_bytes >= 24) or bool(ro_checks)
                    for rp, exp, rnm in cst_checks:
                        ntva = nva + rp + 4 + struct.unpack_from("<i", n_text, no + rp)[0]
                        if nro_va <= ntva <= nro_va + nro_sz - len(exp) and n_ro[ntva - nro_va : ntva - nro_va + len(exp)] == exp:
                            cst_obs[rnm].append(ntva)

                    if has_got and has_strong_anchor and nva not in ambig_caller_vas:
                        for ro, rs, rt, ra in frels:
                            if rt not in (9, 41, 42) or ro < 2 or ro + 4 > sz or rs >= len(syms):
                                continue
                            op = n_text[no + ro - 2]
                            modrm = n_text[no + ro - 1]
                            if not ((op == 0x8B and (modrm & 0xC7) == 0x05) or (op == 0xFF and modrm in (0x15, 0x25))):
                                continue
                            g_nva = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                            if not (ngot_va <= g_nva < ngot_va + ngot_sz and (g_nva - ngot_va) % 8 == 0):
                                continue
                            tsh, tval, _, _, sname = syms[rs]
                            t_nva = None
                            tag = None
                            if tsh != 0 and sec_kind.get(tsh) == "text" and tval == 0:
                                mres = match_local_text(tsh)
                                if len(mres) == 1 and mres[0][0] not in ambig_caller_vas:
                                    t_nva = mres[0][0]
                                    tag = "o-local-got->text"
                            if t_nva is None and sname:
                                t_nva = uniq_syms.get(("sysroot", sname))
                                if t_nva is None:
                                    t_nva = uniq_syms.get((bid, sname))
                                if t_nva is None:
                                    t_nva = uniq_syms.get(("global", sname))
                                if t_nva is not None:
                                    tag = "o-xobj-got->text"
                            if t_nva is not None:
                                out_preds.append((g_nva, t_nva, tag, False, 0, ""))

                elif False and 2 <= len(hits) <= 30 and has_got:
                    unmasked_bytes = sum(e - st for st, e in spans)
                    if unmasked_bytes >= 48:
                        for ro, rs, rt, ra in frels:
                            if rt not in (9, 41, 42) or ro < 2 or ro + 4 > sz or rs >= len(syms):
                                continue
                            tsh, tval, _, _, sname = syms[rs]
                            if not sname:
                                continue
                            t_nva = uniq_syms.get(("sysroot", sname)) or uniq_syms.get((bid, sname)) or uniq_syms.get(("global", sname))
                            if t_nva is None:
                                continue
                            g_set = set()
                            ok_g = True
                            for h_nva in hits:
                                h_no = h_nva - nt_va
                                op = n_text[h_no + ro - 2]
                                modrm = n_text[h_no + ro - 1]
                                if not ((op == 0x8B and (modrm & 0xC7) == 0x05) or (op == 0xFF and modrm in (0x15, 0x25))):
                                    ok_g = False
                                    break
                                g_nva = h_nva + ro + 4 + struct.unpack_from("<i", n_text, h_no + ro)[0]
                                if not (ngot_va <= g_nva < ngot_va + ngot_sz and (g_nva - ngot_va) % 8 == 0):
                                    ok_g = False
                                    break
                                g_set.add(g_nva)
                                if len(g_set) > 1:
                                    ok_g = False
                                    break
                            if ok_g and len(g_set) == 1:
                                out_preds.append((next(iter(g_set)), t_nva, "o-mcaller-got->text", False, 0, ""))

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
                        tsh, tval, _, _, _ = syms[rs]
                        if tsh not in dr_relas:
                            continue
                        base_va = (nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]) - (tval + ra + 4)
                        ds = secs[tsh]
                        comp_b = b[ds[5] : ds[5] + ds[6]]
                        if not _verify_disk_section(base_va, comp_b, [x[0] for x in dr_relas[tsh]], "dr"):
                            continue

                        tsh_ro_items = []
                        uniq_caller_ok = (len(hits) == 1 and nva not in ambig_caller_vas)
                        for droff, drsym, dradd in dr_relas[tsh]:
                            if drsym >= len(syms):
                                continue
                            dsh, dval, _, _, dsname = syms[drsym]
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
                            elif dk == "text" and dval == 0 and dradd == 0:
                                mres = match_local_text(dsh)
                                if len(mres) == 1 and (uniq_caller_ok or anchor_mid is not None):
                                    if mres[0][0] not in ambig_caller_vas:
                                        out_preds.append((base_va + droff, mres[0][0], "o-vt-text-uniq", False, 0, ""))
                                elif len(mres) >= 2:
                                    if anchor_mid is not None:
                                        near8 = [fnva for fnva, nvas in mres if nvas and all(abs(v - anchor_mid) <= 8192 for v in nvas)]
                                        near32 = [fnva for fnva, nvas in mres if nvas and all(abs(v - anchor_mid) <= 32768 for v in nvas)]
                                        if len(near8) == 1 and len(near32) == 1:
                                            out_preds.append((base_va + droff, near8[0], "o-vt-cgu-ro-8k", False, 0, ""))
                                            continue
                                    if uniq_caller_ok:
                                        dists = sorted((abs(fnva - nva), fnva) for fnva, _ in mres)
                                        if dists[0][0] <= 262144 and dists[1][0] >= 4194304:
                                            out_preds.append((base_va + droff, dists[0][1], "o-vt-cgu-tx-256k", False, 0, ""))
                            elif dsh == 0 and dradd == 0 and dsname and uniq_caller_ok:
                                t_nva = uniq_syms.get((bid, dsname)) or uniq_syms.get(("sysroot", dsname)) or uniq_syms.get(("global", dsname))
                                if False and t_nva is not None:
                                    out_preds.append((base_va + droff, t_nva, "o-vt-xobj-uniq", False, 0, ""))
                                else:
                                    mc = multi_syms.get((bid, dsname)) or multi_syms.get(("sysroot", dsname))
                                    if mc and len(mc) >= 2:
                                        dists = sorted((abs(fnva - nva), fnva) for fnva in mc)
                                        if dists[0][0] <= 262144 and dists[1][0] >= 4194304:
                                            out_preds.append((base_va + droff, dists[0][1], "o-vt-xobj-tx-256k", False, 0, ""))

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
                                    if False and len(n8) == 1 and len(n32) == 1 and len(hits) == 1:
                                        out_preds.append((base_va + droff, n8[0], f"cgu-loc8k-L{3 if len(ch) < 6 else 6}", len(ch) >= 6, len(ch), rnm))
                                        continue
                                    elif len(ch) >= 6 and len(n32) == 1 and len(_find_ro_local(ch, anchor_mid, 98304)) == 1:
                                        out_preds.append((base_va + droff, n32[0], "cgu-loc32k-L6", True, len(ch), rnm))
                                        continue
                                pending.append((base_va + droff, ch, False, rnm))
                            else:
                                pending.append((base_va + droff, ch, True, rnm))
    return out_preds, pending, dict(cst_obs)


def scan_linked_elf(ep: Path, add_pred, uniq_syms: dict, ambig_caller_vas: set, bid: str, pend_nm=None):
    """Engine 2: Linked --emit-relocs ELF scanner (bijective 1A+1B_ro+1B_plt -> .got->.text (8b/ff15/ff25) + .dr->.text/.rodata)."""
    b = ep.read_bytes()
    es_list = parse_elf64_secs(b)
    if not es_list:
        return
    es = {s[1]: s for s in es_list}
    if not all(k in es for k in (".text", ".rodata", ".rela.text", ".symtab", ".eh_frame_hdr", ".eh_frame")):
        return
    nt_va, n_text = _G["nt_va"], _G["n_text"]
    ngot_va, ngot_sz = _G["ngot_va"], _G["ngot_sz"]

    et_va, et_off, et_sz = es[".text"][4], es[".text"][5], es[".text"][6]
    ero_va, ero_off, ero_sz = es[".rodata"][4], es[".rodata"][5], es[".rodata"][6]
    edr_sec = es.get(".data.rel.ro")
    edr_va, edr_off, edr_sz = (edr_sec[4], edr_sec[5], edr_sec[6]) if edr_sec else (0, 0, 0)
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
    strsec = es_list[symsec[7]]
    str_off = strsec[5]
    nsyms = symsec[6] // 24
    sym_val = []
    sym_sz = []
    sym_name = []
    for i in range(nsyms):
        st_name, _st_info, _st_other, _st_shndx, sv, ssz = struct.unpack_from("<IBBHQQ", b, symsec[5] + i * 24)
        sym_val.append(sv)
        sym_sz.append(ssz)
        if st_name:
            end = b.find(b"\x00", str_off + st_name)
            sym_name.append(b[str_off + st_name : end].decode("utf-8", "replace"))
        else:
            sym_name.append("")

    erela_t = es[".rela.text"]
    t_rels = []
    for rp in range(erela_t[5], erela_t[5] + erela_t[6], 24):
        ro, ri, ra = struct.unpack_from("<QQq", b, rp)
        rt = ri & 0xFFFFFFFF
        rs = ri >> 32
        t_rels.append((ro, rs, rt, ra))
    t_rels.sort()
    t_offs = [x[0] for x in t_rels]
    e_text = b[et_off : et_off + et_sz]

    # Step 2A: Bijective 1A+1B_ro matching
    raw_uniq = {}
    nva_claimers = defaultdict(list)
    fn_multi = {}
    fn_rels_slice = {}
    fn_unmasked = {}
    fn_has_ro = {}
    for eva, sz in e_fdes.items():
        if sz < 8 or sz not in _G["by_sz"]:
            continue
        lo = bisect.bisect_left(t_offs, eva)
        hi = bisect.bisect_left(t_offs, eva + sz)
        frels = []
        ro_chks = []
        for rva, rs, rt, ra in t_rels[lo:hi]:
            ro = rva - eva
            frels.append((ro, rs, rt, ra))
            if rt == 2 and rs < nsyms:
                tva = sym_val[rs] + ra + 4
                if ero_va <= tva < ero_va + ero_sz:
                    max_take = min(24, ero_va + ero_sz - tva)
                    if sym_sz[rs] > 0 and ra == -4:
                        max_take = min(max_take, sym_sz[rs])
                    # Also check immediate mov edx/ecx/esi/edi, imm32 (ba/b9/be/bf) right after lea [rip+disp32]
                    if ro + 9 <= sz and e_text[eva - et_va + ro + 4] in (0xBA, 0xB9, 0xBE, 0xBF):
                        imm_len = struct.unpack_from("<I", e_text, eva - et_va + ro + 5)[0]
                        if 1 <= imm_len <= 256:
                            max_take = min(max_take, imm_len)
                    if max_take >= 6:
                        ch = b[ero_off + (tva - ero_va) : ero_off + (tva - ero_va) + max_take]
                        ro_chks.append((ro, ch, True))
        spans = _reloc_mask_spans(sz, frels)
        if not spans:
            continue
        eb = e_text[eva - et_va : eva - et_va + sz]
        hits = _match_text_body(eb, spans, ro_chks, max_hits=30)
        if len(hits) == 1:
            raw_uniq[eva] = hits[0]
            nva_claimers[hits[0]].append(eva)
            fn_rels_slice[eva] = frels
            fn_unmasked[eva] = sum(e - st for st, e in spans)
            fn_has_ro[eva] = bool(ro_chks)
        elif 2 <= len(hits) <= 30:
            fn_multi[eva] = set(hits)
            fn_rels_slice[eva] = frels
            fn_unmasked[eva] = sum(e - st for st, e in spans)
            fn_has_ro[eva] = bool(ro_chks)

    # Drop any Node VA claimed by >= 2 distinct ELF functions!
    elf_ambig_nvas = {nva for nva, evas in nva_claimers.items() if len(evas) > 1} | ambig_caller_vas
    fn_uniq = {eva: nva for eva, nva in raw_uniq.items() if nva not in elf_ambig_nvas}

    # Step 2B: Transitive PLT32 direct-call anchoring (up to 4 rounds)
    for _rd in range(4):
        claims = defaultdict(set)
        for eva, nva in fn_uniq.items():
            no = nva - nt_va
            for ro, rs, rt, ra in fn_rels_slice[eva]:
                if rt != 4 or rs >= nsyms:
                    continue
                t_eva = sym_val[rs] + ra + 4
                if t_eva in fn_multi:
                    t_nva = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                    if t_nva in fn_multi[t_eva] and t_nva not in elf_ambig_nvas:
                        claims[t_eva].add(t_nva)
        promoted = 0
        rev_claims = defaultdict(set)
        for t_eva, nvas in claims.items():
            if len(nvas) == 1:
                rev_claims[next(iter(nvas))].add(t_eva)
        for t_eva, nvas in claims.items():
            if len(nvas) == 1:
                nv = next(iter(nvas))
                if len(rev_claims[nv]) == 1 and nv not in nva_claimers:
                    fn_uniq[t_eva] = nv
                    nva_claimers[nv].append(t_eva)
                    del fn_multi[t_eva]
                    promoted += 1
        if promoted == 0:
            break

    print(f"  [ELF {ep.name}] fdes={len(e_fdes)} uniq_matched={len(fn_uniq)} multi={len(fn_multi)} ambig_nvas={len(elf_ambig_nvas)}")

    # Build ELF symbol map for feeding back into Pass 2 (strict unmasked >= 48)
    elf_exported_syms = {}
    va_to_enames = defaultdict(list)
    for i in range(nsyms):
        if et_va <= sym_val[i] < et_va + et_sz and sym_name[i] and not sym_name[i].startswith(".L"):
            va_to_enames[sym_val[i]].append(sym_name[i])
    for eva, nva in fn_uniq.items():
        if fn_unmasked[eva] >= 48:
            for nm in va_to_enames.get(eva, ()):
                elf_exported_syms[nm] = nva

    # Step 2C: Linked Unrelaxed .got -> .text (0x8b, 0xff 0x15, 0xff 0x25) with strict zero-FP guards
    got_claims = defaultdict(lambda: defaultdict(list))
    got_multi_claims = defaultdict(list)
    for eva, nva in fn_uniq.items():
        if fn_unmasked[eva] < 32:
            continue
        no = nva - nt_va
        sz = e_fdes[eva]
        for ro, rs, rt, ra in fn_rels_slice[eva]:
            if rt not in (9, 41, 42) or ro < 2 or ro + 4 > sz or rs >= nsyms:
                continue
            sv = sym_val[rs]
            if not (et_va <= sv < et_va + et_sz):
                continue
            op = n_text[no + ro - 2]
            modrm = n_text[no + ro - 1]
            if not ((op == 0x8B and (modrm & 0xC7) == 0x05) or (op == 0xFF and modrm in (0x15, 0x25))):
                continue
            g_nva = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
            if not (ngot_va <= g_nva < ngot_va + ngot_sz and (g_nva - ngot_va) % 8 == 0):
                continue
            t_nva = None
            if sv in fn_uniq and fn_unmasked[sv] >= 32:
                t_nva = fn_uniq[sv]
            elif sym_name[rs]:
                t_nva = uniq_syms.get(("sysroot", sym_name[rs])) or uniq_syms.get((bid, sym_name[rs])) or uniq_syms.get(("global", sym_name[rs]))
            if t_nva is not None:
                got_claims[g_nva][t_nva].append(nva)
            elif sv in fn_multi and fn_unmasked.get(sv, 0) >= 32:
                got_multi_claims[g_nva].append((nva, fn_multi[sv]))

    for g_nva, tmap in got_claims.items():
        if len(tmap) == 1:
            t_nva, callers = next(iter(tmap.items()))
            min_dist = min(abs(t_nva - c) for c in callers)
            if min_dist <= 4194304:
                add_pred(g_nva, t_nva, "elf-got->text-near")
            elif len(set(callers)) >= 3:
                add_pred(g_nva, t_nva, "elf-got->text-multi3")
            elif len(set(callers)) == 1:
                add_pred(g_nva, t_nva, "elf-got->text-far1")

    # Step 2C-bis: Unanimous ambig-caller & multi-hit-caller .got -> .text
    ambig_got = defaultdict(lambda: defaultdict(set))  # g_nva -> t_nva -> set of caller nvas
    for nva, evas in nva_claimers.items():
        if len(evas) < 2:
            continue
        no = nva - nt_va
        # Collect per-eva (ro -> t_nva) claims; keep only offsets where ALL claiming evas agree!
        per_ro = defaultdict(list)
        for eva in evas:
            if fn_unmasked.get(eva, 0) < 32:
                continue
            sz = e_fdes[eva]
            for ro, rs, rt, ra in fn_rels_slice[eva]:
                if rt not in (9, 41, 42) or ro < 2 or ro + 4 > sz or rs >= nsyms:
                    continue
                sv = sym_val[rs]
                if not (et_va <= sv < et_va + et_sz):
                    continue
                t_nva = fn_uniq[sv] if (sv in fn_uniq and fn_unmasked[sv] >= 32) else None
                if t_nva is None and sym_name[rs]:
                    t_nva = uniq_syms.get(("sysroot", sym_name[rs])) or uniq_syms.get((bid, sym_name[rs])) or uniq_syms.get(("global", sym_name[rs]))
                per_ro[ro].append(t_nva)
        for ro, tlist in per_ro.items():
            if len(tlist) == len(evas) and all(x is not None for x in tlist) and len(set(tlist)) == 1:
                op = n_text[no + ro - 2]
                modrm = n_text[no + ro - 1]
                if not ((op == 0x8B and (modrm & 0xC7) == 0x05) or (op == 0xFF and modrm in (0x15, 0x25))):
                    continue
                g_nva = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                if ngot_va <= g_nva < ngot_va + ngot_sz and (g_nva - ngot_va) % 8 == 0:
                    ambig_got[g_nva][tlist[0]].add(nva)
    for g_nva, tmap in ambig_got.items():
        if len(tmap) == 1 and g_nva not in got_claims:
            t_nva = next(iter(tmap))
            add_pred(g_nva, t_nva, "elf-got->text-ambig")

    mcaller_got = defaultdict(set)
    for eva, hset in ():  # elf-got->text-mcaller disabled (zero-FP policy)
        if fn_unmasked.get(eva, 0) < 48 or not fn_has_ro.get(eva, False):
            continue
        sz = e_fdes[eva]
        for ro, rs, rt, ra in fn_rels_slice[eva]:
            if rt not in (9, 41, 42) or ro < 2 or ro + 4 > sz or rs >= nsyms:
                continue
            sv = sym_val[rs]
            if not (et_va <= sv < et_va + et_sz):
                continue
            t_nva = fn_uniq[sv] if (sv in fn_uniq and fn_unmasked[sv] >= 48) else None
            if t_nva is None and sym_name[rs]:
                t_nva = uniq_syms.get(("sysroot", sym_name[rs])) or uniq_syms.get((bid, sym_name[rs])) or uniq_syms.get(("global", sym_name[rs]))
            if t_nva is None:
                continue
            g_set = set()
            ok = True
            for nva in hset:
                no = nva - nt_va
                op = n_text[no + ro - 2]
                modrm = n_text[no + ro - 1]
                if not ((op == 0x8B and (modrm & 0xC7) == 0x05) or (op == 0xFF and modrm in (0x15, 0x25))):
                    ok = False
                    break
                g_nva = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                if not (ngot_va <= g_nva < ngot_va + ngot_sz and (g_nva - ngot_va) % 8 == 0):
                    ok = False
                    break
                g_set.add(g_nva)
                if len(g_set) > 1:
                    ok = False
                    break
            if ok and len(g_set) == 1:
                mcaller_got[next(iter(g_set))].add(t_nva)
    for g_nva, tset in mcaller_got.items():
        if len(tset) == 1 and g_nva not in got_claims:
            add_pred(g_nva, next(iter(tset)), "elf-got->text-mcaller")

    # Step 2D: Linked .data.rel.ro -> .text, .rodata, .data.rel.ro + .got -> .data.rel.ro/.rodata
    erela_dr = es.get(".rela.data.rel.ro")
    e_ro = b[ero_off : ero_off + ero_sz]
    nro_va, nro_sz, n_ro = _G["nro_va"], _G["nro_sz"], _G["n_ro"]
    if edr_sec and erela_dr:
        dr_r_list = []
        for rp in range(erela_dr[5], erela_dr[5] + erela_dr[6], 24):
            ro, ri, ra = struct.unpack_from("<QQq", b, rp)
            if (ri & 0xFFFFFFFF) == 1:
                rs = ri >> 32
                dr_r_list.append((ro, sym_val[rs] + ra, sym_name[rs] if rs < nsyms and ra == 0 else ""))
        dr_r_list.sort()
        dr_r_offs = [x[0] for x in dr_r_list]
        dr_r_by_off = {x[0]: (x[1], x[2]) for x in dr_r_list}
        dr_sym_by_va = {}
        dr_sym_vas = set()
        for i in range(nsyms):
            sv, ssz = sym_val[i], sym_sz[i]
            if edr_va <= sv < edr_va + edr_sz:
                dr_sym_vas.add(sv)
                if ssz >= 16:
                    dr_sym_by_va[sv] = max(dr_sym_by_va.get(sv, 0), ssz)
        dr_sym_vas_sorted = sorted(dr_sym_vas)
        e_dr = b[edr_off : edr_off + edr_sz]

        def _infer_dr_size(d_eva: int) -> int:
            dsz = dr_sym_by_va.get(d_eva, 0)
            if dsz:
                return dsz
            nidx = bisect.bisect_right(dr_sym_vas_sorted, d_eva)
            limit_va = dr_sym_vas_sorted[nidx] if nidx < len(dr_sym_vas_sorted) else (edr_va + edr_sz)
            # Case A: Anonymous Rust vtable [drop_or_0, size, align, fn0, ...]
            if d_eva + 32 <= limit_va and (d_eva + 8) not in dr_r_by_off and (d_eva + 16) not in dr_r_by_off:
                vsize, valign = struct.unpack_from("<QQ", e_dr, (d_eva - edr_va) + 8)
                if valign in (1, 2, 4, 8, 16, 32, 64) and vsize <= (1 << 24) and (vsize % valign) == 0:
                    end_va = d_eva + 24
                    while end_va + 8 <= limit_va and end_va in dr_r_by_off and et_va <= dr_r_by_off[end_va][0] < et_va + et_sz:
                        end_va += 8
                    if end_va > d_eva + 24:
                        return end_va - d_eva
            # Case B: Anonymous &str or &[&str] contiguous (rodata_ptr, nonzero_len) pairs
            if d_eva + 16 <= limit_va and d_eva in dr_r_by_off and ero_va <= dr_r_by_off[d_eva][0] < ero_va + ero_sz:
                end_va = d_eva
                while end_va + 16 <= limit_va and end_va in dr_r_by_off and (end_va + 8) not in dr_r_by_off:
                    tva = dr_r_by_off[end_va][0]
                    slen = struct.unpack_from("<Q", e_dr, (end_va - edr_va) + 8)[0]
                    if ero_va <= tva and 1 <= slen <= 4096 and tva + slen <= ero_va + ero_sz:
                        end_va += 16
                    else:
                        break
                if end_va > d_eva:
                    return end_va - d_eva
            return 0

        anc_dr_sets = defaultdict(set)
        dr_callers = defaultdict(list)
        for eva, nva in fn_uniq.items():
            if fn_unmasked[eva] < 32:
                continue
            no = nva - nt_va
            anc_ro = []
            for ro, rs, rt, ra in fn_rels_slice[eva]:
                if rt == 2 and rs < nsyms:
                    t_eva = sym_val[rs] + ra + 4
                    if ero_va <= t_eva <= ero_va + ero_sz - 6:
                        exp = e_ro[t_eva - ero_va : t_eva - ero_va + min(24, ero_va + ero_sz - t_eva)]
                        ntva = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                        if nro_va <= ntva <= nro_va + nro_sz - len(exp) and n_ro[ntva - nro_va : ntva - nro_va + len(exp)] == exp:
                            anc_ro.append(ntva)
            ro_mid = sorted(anc_ro)[len(anc_ro) // 2] if (len(anc_ro) >= 2 and max(anc_ro) - min(anc_ro) <= 32768) else None

            for ro, rs, rt, ra in fn_rels_slice[eva]:
                if rt != 2 or rs >= nsyms:
                    continue
                d_eva_ref = sym_val[rs] + ra + 4
                if not (edr_va <= d_eva_ref < edr_va + edr_sz) or (d_eva_ref % 8) != 0:
                    continue
                d_eva = d_eva_ref
                delta = 0
                dsz = _infer_dr_size(d_eva)
                if not dsz:
                    # C++ Itanium ABI vtables: constructors reference _ZTV... + 16 (or +24/+32/+40/+48 for MI)
                    for d_try in (16, 24, 32, 40, 48, 56, 64):
                        cand_base = d_eva_ref - d_try
                        if cand_base in dr_sym_by_va and d_try < dr_sym_by_va[cand_base]:
                            d_eva = cand_base
                            delta = d_try
                            dsz = dr_sym_by_va[cand_base]
                            break
                if not dsz or d_eva + dsz > edr_va + edr_sz:
                    continue
                lo = bisect.bisect_left(dr_r_offs, d_eva)
                hi = bisect.bisect_left(dr_r_offs, d_eva + dsz)
                if lo == hi:
                    continue
                rel_slots = [dr_r_list[k][0] - d_eva for k in range(lo, hi)]
                comp_b = e_dr[d_eva - edr_va : d_eva - edr_va + dsz]
                nd_va = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0] - delta
                if not _verify_disk_section(nd_va, comp_b, rel_slots, "dr"):
                    continue
                anc_dr_sets[d_eva].add(nd_va)
                dr_callers[(d_eva, nd_va)].append((eva, nva, dsz, lo, hi, ro_mid))

        nd_to_de = defaultdict(set)
        for d_eva, nds in anc_dr_sets.items():
            if len(nds) == 1:
                nd_to_de[next(iter(nds))].add(d_eva)
        anc_dr = {d_eva: next(iter(nds)) for d_eva, nds in anc_dr_sets.items() if len(nds) == 1 and len(nd_to_de[next(iter(nds))]) == 1}

        for d_eva, nd_va in anc_dr.items():
            obs = dr_callers[(d_eva, nd_va)]
            _eva, _nva, dsz, lo, hi, _rm = obs[0]
            ro_mids = [x[5] for x in obs if x[5] is not None]
            ro_mid = sorted(ro_mids)[len(ro_mids) // 2] if ro_mids else None
            for k in range(lo, hi):
                r_eva, t_eva, t_sname = dr_r_list[k]
                droff = r_eva - d_eva
                if et_va <= t_eva < et_va + et_sz:
                    t_nva = fn_uniq[t_eva] if (t_eva in fn_uniq and fn_unmasked[t_eva] >= 32) else None
                    if t_nva is None and t_sname:
                        t_nva = uniq_syms.get(("sysroot", t_sname)) or uniq_syms.get((bid, t_sname)) or uniq_syms.get(("global", t_sname))
                    if t_nva is not None:
                        min_cd = min(abs(t_nva - x[1]) for x in obs)
                        if dsz == 32 and d_eva not in dr_sym_by_va and min_cd > 4194304:
                            continue
                        if t_eva in fn_unmasked and fn_unmasked[t_eva] < 48 and min_cd > 4194304:
                            continue
                        add_pred(nd_va + droff, t_nva, "elf-dr->text-uniq")
                elif edr_va <= t_eva < edr_va + edr_sz:
                    if t_eva in anc_dr:
                        add_pred(nd_va + droff, anc_dr[t_eva], "elf-dr->dr")
                elif ero_va <= t_eva < ero_va + ero_sz:
                    # Only emit when d_eva is a pure &str / &[&str] slice (all even slots rodata, odd slots valid lens)
                    if d_eva in dr_sym_by_va:
                        continue
                    slen = 0
                    if droff + 16 <= dsz and (r_eva + 8) not in dr_r_by_off:
                        cand_len = struct.unpack_from("<Q", e_dr, (r_eva - edr_va) + 8)[0]
                        if 12 <= cand_len <= 4096 and t_eva + cand_len <= ero_va + ero_sz:
                            slen = cand_len
                    if slen >= 12:
                        ch = e_ro[t_eva - ero_va : t_eva - ero_va + slen]
                        rh = _find_all_ro(ch, 3)
                        if len(rh) == 1:
                            add_pred(nd_va + droff, rh[0], "elf-dr->ro-uniq", True, slen)

        got_dr_claims = defaultdict(set)
        got_ro_claims = defaultdict(set)
        for eva, nva in fn_uniq.items():
            if fn_unmasked[eva] < 32:
                continue
            no = nva - nt_va
            sz = e_fdes[eva]
            for ro, rs, rt, ra in fn_rels_slice[eva]:
                if rt not in (9, 41, 42) or ro < 2 or ro + 4 > sz or rs >= nsyms:
                    continue
                op = n_text[no + ro - 2]
                modrm = n_text[no + ro - 1]
                if not (op == 0x8B and (modrm & 0xC7) == 0x05):
                    continue
                g_nva = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                if not (ngot_va <= g_nva < ngot_va + ngot_sz and (g_nva - ngot_va) % 8 == 0):
                    continue
                sv = sym_val[rs]
                if edr_va <= sv < edr_va + edr_sz and sv in anc_dr:
                    got_dr_claims[g_nva].add(anc_dr[sv])
                elif ero_va <= sv < ero_va + ero_sz and sym_sz[rs] >= 12 and sv + sym_sz[rs] <= ero_va + ero_sz:
                    ch = e_ro[sv - ero_va : sv - ero_va + sym_sz[rs]]
                    rh = _find_all_ro(ch, 3)
                    if len(rh) == 1:
                        got_ro_claims[g_nva].add(rh[0])
        for g_nva, tset in got_dr_claims.items():
            if len(tset) == 1:
                add_pred(g_nva, next(iter(tset)), "elf-got->dr")
        for g_nva, tset in got_ro_claims.items():
            if len(tset) == 1:
                add_pred(g_nva, next(iter(tset)), "elf-got->ro")

        # Step 2D-bis: multi-method vtables (dsz >= 48) anchored from fn_multi callers (unmasked >= 48)
        mvt_preds = defaultdict(set)
        for eva, hset in fn_multi.items():
            if fn_unmasked.get(eva, 0) < 48:
                continue
            for ro, rs, rt, ra in fn_rels_slice[eva]:
                if rt != 2 or rs >= nsyms:
                    continue
                d_eva = sym_val[rs] + ra + 4
                if not (edr_va <= d_eva < edr_va + edr_sz) or (d_eva % 8) != 0:
                    continue
                dsz = _infer_dr_size(d_eva)
                if dsz < 48 or d_eva + dsz > edr_va + edr_sz:
                    continue
                lo = bisect.bisect_left(dr_r_offs, d_eva)
                hi = bisect.bisect_left(dr_r_offs, d_eva + dsz)
                if hi - lo < 3:
                    continue
                # Require every target slot to be .text (pure vtable)
                if not all(et_va <= dr_r_list[k][1] < et_va + et_sz for k in range(lo, hi)):
                    continue
                rel_slots = [dr_r_list[k][0] - d_eva for k in range(lo, hi)]
                comp_b = e_dr[d_eva - edr_va : d_eva - edr_va + dsz]
                # Check if ALL hits verify disk section at the SAME or distinct nd_va
                for nva in hset:
                    no = nva - nt_va
                    nd_va = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                    if not _verify_disk_section(nd_va, comp_b, rel_slots, "dr"):
                        continue
                    for k in range(lo, hi):
                        r_eva, t_eva, t_sname = dr_r_list[k]
                        droff = r_eva - d_eva
                        t_nva = fn_uniq[t_eva] if (t_eva in fn_uniq and fn_unmasked[t_eva] >= 48) else None
                        if t_nva is None and t_sname:
                            t_nva = uniq_syms.get(("sysroot", t_sname)) or uniq_syms.get((bid, t_sname)) or uniq_syms.get(("global", t_sname))
                        if t_nva is not None:
                            mvt_preds[nd_va + droff].add(t_nva)
        for slot, tset in mvt_preds.items():
            if len(tset) == 1:
                add_pred(slot, next(iter(tset)), "elf-dr->text-mcaller")

    return elf_exported_syms


# ==============================================================================
# Engine 5: core::panic::Location + tracing::Metadata + DefaultCallsite<->Metadata
# ==============================================================================

_VER_RE = re.compile(r"^([A-Za-z0-9_.-]+?)-\d+\.\d+\.\d+(?:[-+][A-Za-z0-9_.-]+)?$")
_BASE_PREFIX = "/home/ubuntu/hl/code_Mainnet/"


def _strip_crate_ver(crate_dir: str) -> str:
    m = _VER_RE.match(crate_dir)
    return m.group(1) if m else crate_dir


def _emit_crate_variants(crate_dir: str, rest: str, out: list[str]) -> None:
    stripped = _strip_crate_ver(crate_dir)
    names = [crate_dir]
    if stripped != crate_dir:
        names.append(stripped)
    if stripped == "hyper":
        names.append("hyper-fork")
    if stripped == "hyper-tls":
        names.append("hyper-tls-fork")
    if stripped == "hyper_fork":
        names.append("hyper-fork")
    if stripped == "revm_precompile":
        names.append("revm-precompile")
    for nm in dict.fromkeys(names):
        out.append(f"{_BASE_PREFIX}z_vendor/{nm}/{rest}")
        out.append(f"z_vendor/{nm}/{rest}")
        out.append(f"z_forks/{nm}/{rest}")
        out.append(f"{_BASE_PREFIX}z_forks/{nm}/{rest}")


def _normalize_loc_paths(raw_path: str) -> list[str]:
    """Generate clean-room normalized path candidates (e.g. z_vendor/, z_forks/, /home/ubuntu/hl/code_Mainnet/...)."""
    cands = [raw_path]
    if "/vendor/" in raw_path:
        after = raw_path.split("/vendor/", 1)[1]
        if "/" in after:
            cdir, rest = after.split("/", 1)
            _emit_crate_variants(cdir, rest, cands)
    if "/registry/src/" in raw_path:
        parts = raw_path.split("/registry/src/", 1)[1].split("/", 2)
        if len(parts) == 3:
            _emit_crate_variants(parts[1], parts[2], cands)
    if "/hyperliquid-source/src/" in raw_path:
        after = raw_path.split("/hyperliquid-source/src/", 1)[1]
        if "/" in after:
            cdir, rest = after.split("/", 1)
            _emit_crate_variants(cdir, rest, cands)
            cands.append(f"{cdir}/{rest}")
            if cdir == "node115-base":
                cands.append(f"base/{rest}")
            elif cdir == "net-utils":
                cands.append(f"net_utils/{rest}")
            elif cdir == "evm-rpc":
                cands.append(f"evm_rpc/{rest}")
            elif cdir == "info-api":
                cands.append(f"info_server/{rest}")
    return list(dict.fromkeys(cands))


def _normalize_meta_name(raw_name: str) -> list[str]:
    if raw_name.startswith("event "):
        tail = raw_name[6:]
        # split trailing :line
        if ":" in tail:
            p, ln = tail.rsplit(":", 1)
            return [f"event {c}:{ln}" for c in _normalize_loc_paths(p)]
        return [f"event {c}" for c in _normalize_loc_paths(tail)]
    return [raw_name]


def _crate_key(fs: str):
    for marker in ("z_vendor/", "z_forks/", "/library/", "crates/", "src/"):
        if marker in fs:
            rest = fs.split(marker, 1)[1]
            return marker + rest.split("/", 1)[0]
    return None


def scan_loc_and_tracing(G: dict, elf_paths: list[Path], rlib_paths: list[Path], add_pred):
    """Strictly forward core::panic::Location + tracing::Metadata + DefaultCallsite<->Metadata."""
    nro_va, nro_sz, n_ro = G["nro_va"], G["nro_sz"], G["n_ro"]
    ndr_va, ndr_sz, n_dr = G["ndr_va"], G["ndr_sz"], G["n_dr"]
    nda_va, nda_sz, n_da = G["nda_va"], G["nda_sz"], G["n_da"]
    nt_va, n_text = G["nt_va"], G["n_text"]

    def find_strict_ro(lit: bytes):
        if not lit:
            return None
        p1 = n_ro.find(lit)
        return nro_va + p1 if (p1 != -1 and n_ro.find(lit, p1 + 1) == -1) else None

    def find_cstr_ro(lit: bytes):
        if not lit or b"\x00" in lit:
            return None
        c2 = b"\x00" + lit + b"\x00"
        q1 = n_ro.find(c2)
        return nro_va + q1 + 1 if (q1 != -1 and n_ro.find(c2, q1 + 1) == -1) else None

    def find_non_nul_ro(lit: bytes, near_va: int | None = None):
        if not lit:
            return None
        hits = []
        pos = 0
        while True:
            p = n_ro.find(lit, pos)
            if p == -1:
                break
            is_cstr = p > 0 and n_ro[p - 1] == 0 and p + len(lit) < nro_sz and n_ro[p + len(lit)] == 0
            is_event = p >= 6 and n_ro[p - 6 : p] == b"event "
            if not is_cstr and not is_event:
                hits.append(nro_va + p)
            pos = p + 1
        if len(hits) == 1:
            return hits[0]
        if near_va is not None and len(hits) >= 2:
            clean = []
            for h in hits:
                p = h - nro_va
                if (
                    n_ro[max(0, p - 2) : p] == b"::"
                    or n_ro[p + len(lit) : p + len(lit) + 2] == b"::"
                    or (p > 0 and n_ro[p - 1 : p] == b"_")
                    or n_ro[p + len(lit) : p + len(lit) + 1] == b"_"
                ):
                    continue
                clean.append(h)
            if len(clean) == 1:
                return clean[0]
            if len(clean) >= 2:
                dists = sorted((abs(h - near_va), h) for h in clean)
                if dists[0][0] <= 4096 and dists[1][0] >= 8192:
                    return dists[0][1]
        return None

    # Index Node #115 .data.rel.ro Location (24B) and Metadata (120B)
    loc16_idx = defaultdict(list)
    for off in range(0, ndr_sz - 24 + 1, 8):
        w0, w1, w2 = struct.unpack_from("<QQQ", n_dr, off)
        if w0 == 0 and 8 <= w1 <= 256:
            line = w2 & 0xFFFFFFFF
            col = (w2 >> 32) & 0xFFFFFFFF
            if 1 <= line <= 500000 and 1 <= col <= 5000:
                loc16_idx[(w1, line, col)].append(ndr_va + off)

    meta_idx = defaultdict(list)
    for off in range(0, ndr_sz - 120 + 1, 8):
        w = struct.unpack_from("<15Q", n_dr, off)
        if w[0] <= 4 and w[2] == 0 and w[4] == 0 and w[6] == 0 and w[8] == 0 and w[9] == 0 and w[10] == 0 and w[12] == 0:
            if 4 <= w[3] <= 512 and 1 <= w[5] <= 256 and 1 <= w[11] <= 256 and 4 <= w[13] <= 256 and w[14] in (1, 2, 3):
                sig = (w[0], w[1], w[3], w[5], w[7], w[11], w[13], w[14])
                meta_idx[sig].append(ndr_va + off)

    loc_cands = defaultdict(set)  # (len, line, col) -> set of (fs_str, n_ro_va)
    meta_cands = {}  # (sig, s_name, s_file) -> (sig, file_str, n_name, n_tgt, n_mod, n_file, field_strs)

    def _try_register_meta(w, raw_name: str, s_tgt: bytes, s_mod: bytes, raw_file: str, field_strs: list[bytes]):
        for cn in _normalize_meta_name(raw_name):
            s_name = cn.encode("utf-8")
            for cf in _normalize_loc_paths(raw_file):
                s_file = cf.encode("utf-8")
                sig = (w[0], w[1], len(s_name), w[5], w[7], w[11], len(s_file), w[14])
                hits = meta_idx.get(sig)
                if not hits:
                    continue
                n_name = find_strict_ro(s_name)
                if not n_name:
                    continue
                n_tgt = find_strict_ro(s_tgt) or find_non_nul_ro(s_tgt, near_va=n_name)
                n_mod = find_strict_ro(s_mod) or find_non_nul_ro(s_mod, near_va=n_name)
                n_file = find_non_nul_ro(s_file, near_va=n_name) or find_strict_ro(s_file)
                meta_cands[(sig, s_name, s_file)] = (sig, cf, n_name, n_tgt, n_mod, n_file, field_strs)
                return sig, hits, cf, n_name
        return None

    # 1. Scan linked --emit-relocs ELFs for Location, Metadata, and DefaultCallsite <-> Metadata
    for ep in elf_paths:
        if not ep.is_file():
            continue
        raw = ep.read_bytes()
        secs = parse_elf64_secs(raw)
        if not secs:
            continue
        by_name = {s[1]: s for s in secs}
        if not all(k in by_name for k in (".data.rel.ro", ".rodata", ".rela.dyn")):
            continue
        p_dr_va, p_dr_off, p_dr_sz = by_name[".data.rel.ro"][4], by_name[".data.rel.ro"][5], by_name[".data.rel.ro"][6]
        p_ro_va, p_ro_off, p_ro_sz = by_name[".rodata"][4], by_name[".rodata"][5], by_name[".rodata"][6]
        p_rd_off, p_rd_sz = by_name[".rela.dyn"][5], by_name[".rela.dyn"][6]
        p_dr = raw[p_dr_off : p_dr_off + p_dr_sz]
        p_ro = raw[p_ro_off : p_ro_off + p_ro_sz]
        has_da = ".data" in by_name
        p_da_va, p_da_off, p_da_sz = (by_name[".data"][4], by_name[".data"][5], by_name[".data"][6]) if has_da else (0, 0, 0)
        p_da = raw[p_da_off : p_da_off + p_da_sz] if has_da else b""

        p_rel = {}
        for r_off, r_info, r_add in struct.iter_unpack("<QQq", raw[p_rd_off : p_rd_off + p_rd_sz]):
            if (r_info & 0xFFFFFFFF) == 8:
                p_rel[r_off] = r_add

        anc_meta_unique = {}  # p_meta -> n_meta
        da_dc_objs = {}

        # Harvest Location from compiled ELF .data.rel.ro
        for off in range(0, p_dr_sz - 24 + 1, 8):
            pva = p_dr_va + off
            tgt = p_rel.get(pva)
            if tgt is None or not (p_ro_va <= tgt < p_ro_va + p_ro_sz):
                continue
            w1, w2 = struct.unpack_from("<QQ", p_dr, off + 8)
            if 8 <= w1 <= 256:
                line = w2 & 0xFFFFFFFF
                col = (w2 >> 32) & 0xFFFFFFFF
                if 1 <= line <= 500000 and 1 <= col <= 5000 and tgt + w1 <= p_ro_va + p_ro_sz:
                    raw_s = p_ro[tgt - p_ro_va : tgt - p_ro_va + w1].decode("utf-8", "replace")
                    for cand_s in _normalize_loc_paths(raw_s):
                        cb = cand_s.encode("utf-8")
                        key = (len(cb), line, col)
                        if key in loc16_idx:
                            rva = find_cstr_ro(cb) or find_strict_ro(cb)
                            if rva is not None:
                                loc_cands[key].add((cand_s, rva))

        # Harvest Metadata from compiled ELF .data.rel.ro
        for off in range(0, p_dr_sz - 120 + 1, 8):
            pva = p_dr_va + off
            w = struct.unpack_from("<15Q", p_dr, off)
            if w[0] > 4 or w[14] not in (1, 2, 3):
                continue
            if not all((pva + d) in p_rel for d in (16, 32, 64, 72, 80, 96)):
                continue
            if not (4 <= w[3] <= 512 and 1 <= w[5] <= 256 and 1 <= w[11] <= 256 and 4 <= w[13] <= 256):
                continue
            t_name, t_tgt, t_mod, t_file = p_rel[pva + 16], p_rel[pva + 32], p_rel[pva + 80], p_rel[pva + 96]
            if not all(p_ro_va <= t < p_ro_va + p_ro_sz for t in (t_name, t_tgt, t_mod, t_file)):
                continue
            raw_name = p_ro[t_name - p_ro_va : t_name - p_ro_va + w[3]].decode("utf-8", "replace")
            s_tgt = p_ro[t_tgt - p_ro_va : t_tgt - p_ro_va + w[5]]
            s_mod = p_ro[t_mod - p_ro_va : t_mod - p_ro_va + w[11]]
            raw_file = p_ro[t_file - p_ro_va : t_file - p_ro_va + w[13]].decode("utf-8", "replace")
            # Extract field names slice if w[7] > 0
            field_strs = []
            if w[7] > 0 and w[7] <= 32 and (pva + 48) in p_rel:
                f_va = p_rel[pva + 48]
                if p_dr_va <= f_va and f_va + w[7] * 16 <= p_dr_va + p_dr_sz:
                    ok_f = True
                    for fi in range(w[7]):
                        f_ptr = p_rel.get(f_va + fi * 16)
                        f_len = struct.unpack_from("<Q", p_dr, (f_va - p_dr_va) + fi * 16 + 8)[0]
                        if f_ptr is not None and p_ro_va <= f_ptr and f_ptr + f_len <= p_ro_va + p_ro_sz and 1 <= f_len <= 128:
                            field_strs.append(p_ro[f_ptr - p_ro_va : f_ptr - p_ro_va + f_len])
                        else:
                            ok_f = False
                            break
                    if not ok_f:
                        field_strs = []
            res = _try_register_meta(w, raw_name, s_tgt, s_mod, raw_file, field_strs)
            if res and len(res[1]) == 1:
                anc_meta_unique[pva] = res[1][0]

        # Harvest DefaultCallsite (24B in .data: [ptr->meta, 0, 0xff])
        if has_da and anc_meta_unique:
            for off in range(0, p_da_sz - 24 + 1, 8):
                pva = p_da_va + off
                tgt = p_rel.get(pva)
                if tgt in anc_meta_unique:
                    w0, w1, w2 = struct.unpack_from("<QQQ", p_da, off)
                    if w0 == 0 and w1 == 0 and (w2 & 0xFF) == 0xFF:
                        da_dc_objs[pva] = tgt

        # Anchor DefaultCallsite in Node #115 .data via matched .text callers
        if da_dc_objs and all(k in by_name for k in (".text", ".rela.text", ".symtab", ".eh_frame_hdr", ".eh_frame")):
            et_va, et_off, et_sz = by_name[".text"][4], by_name[".text"][5], by_name[".text"][6]
            e_text = raw[et_off : et_off + et_sz]
            eh_va_e, eh_off_e = by_name[".eh_frame"][4], by_name[".eh_frame"][5]
            hdr_va_e, hdr_off_e = by_name[".eh_frame_hdr"][4], by_name[".eh_frame_hdr"][5]
            cnt_e = struct.unpack_from("<I", raw, hdr_off_e + 8)[0]
            e_fdes = {}
            for i in range(cnt_e):
                ir, fr = struct.unpack_from("<ii", raw, hdr_off_e + 12 + i * 8)
                fva = hdr_va_e + ir
                foff = eh_off_e + (hdr_va_e + fr - eh_va_e)
                e_fdes[fva] = struct.unpack_from("<I", raw, foff + 12)[0]
            symsec = by_name[".symtab"]
            nsyms = symsec[6] // 24
            erela_t = by_name[".rela.text"]
            t_rels = []
            for rp in range(erela_t[5], erela_t[5] + erela_t[6], 24):
                ro, ri, ra = struct.unpack_from("<QQq", raw, rp)
                t_rels.append((ro, ri >> 32, ri & 0xFFFFFFFF, ra))
            t_rels.sort()
            t_offs = [x[0] for x in t_rels]

            anc_da = {}
            anc_da_bad = set()
            for eva, sz in e_fdes.items():
                if sz < 24 or sz not in _G["by_sz"]:
                    continue
                lo = bisect.bisect_left(t_offs, eva)
                hi = bisect.bisect_left(t_offs, eva + sz)
                frels = [(rva - eva, rs, rt, ra) for rva, rs, rt, ra in t_rels[lo:hi]]
                dc_refs = []
                ro_chks = []
                for ro, rs, rt, ra in frels:
                    if rt in (2, 41, 42) and rs < nsyms:
                        p_disp = struct.unpack_from("<i", e_text, eva - et_va + ro)[0]
                        p_eff = eva + ro + 4 + p_disp
                        for delta in (0, 8, 16):
                            if (p_eff - delta) in da_dc_objs:
                                dc_refs.append((ro, p_eff - delta, delta))
                        if rt == 2 and p_ro_va <= p_eff <= p_ro_va + p_ro_sz - 6:
                            ch = p_ro[p_eff - p_ro_va : p_eff - p_ro_va + min(24, p_ro_va + p_ro_sz - p_eff)]
                            ro_chks.append((ro, ch, True))
                if not dc_refs:
                    continue
                spans = _reloc_mask_spans(sz, frels)
                if not spans:
                    continue
                eb = e_text[eva - et_va : eva - et_va + sz]
                hits = _match_text_body(eb, spans, ro_chks, max_hits=5)
                if len(hits) != 1:
                    continue
                nva = hits[0]
                no = nva - nt_va
                for ro, p_b, delta in dc_refs:
                    n_eff = nva + ro + 4 + struct.unpack_from("<i", n_text, no + ro)[0]
                    n_b = n_eff - delta
                    if nda_va <= n_b and n_b + 24 <= nda_va + nda_sz:
                        nd = n_da[n_b - nda_va : n_b - nda_va + 24]
                        pd = p_da[p_b - p_da_va : p_b - p_da_va + 24]
                        if nd == pd and pd[16] == 0xFF and pd[:16] == b"\x00" * 16:
                            prev = anc_da.get(p_b)
                            if prev is not None and prev != n_b:
                                del anc_da[p_b]
                                anc_da_bad.add(p_b)
                            elif p_b not in anc_da_bad:
                                anc_da[p_b] = n_b

            for p_dc, n_dc in anc_da.items():
                p_meta = p_rel.get(p_dc)
                if p_meta in anc_meta_unique:
                    n_meta = anc_meta_unique[p_meta]
                    add_pred(n_dc, n_meta, "w7-dc->meta")
                    if p_rel.get(p_meta + 64) == p_dc:
                        add_pred(n_meta + 64, n_dc, "w7-meta->dc")

    # 2. Scan .rlib archives for Location & Metadata structs
    for rp in rlib_paths:
        if not rp.is_file():
            continue
        for ob in ar_objects(rp.read_bytes()):
            parsed = _parse_obj_common(ob)
            if not parsed:
                continue
            secs, syms, _gn, relas_for, sec_kind, _sf = parsed
            for sh_i, rsec in relas_for.items():
                if sec_kind.get(sh_i) != "dr":
                    continue
                ds = secs[sh_i]
                if ds[6] < 24:
                    continue
                db = ob[ds[5] : ds[5] + ds[6]]
                dr_rels = {}
                for p in range(rsec[5], rsec[5] + rsec[6], 24):
                    ro, ri, ra = struct.unpack_from("<QQq", ob, p)
                    if (ri & 0xFFFFFFFF) != 1:
                        continue
                    rs = ri >> 32
                    if rs < len(syms):
                        dr_rels[ro] = (syms[rs], ra)
                    if ro + 24 > ds[6] or (ro % 8) != 0 or rs >= len(syms):
                        continue
                    tsh, tval, _, _, _ = syms[rs]
                    if sec_kind.get(tsh) != "rodata":
                        continue
                    ro_sec = secs[tsh]
                    ro_off = tval + ra
                    w1, w2 = struct.unpack_from("<QQ", db, ro + 8)
                    if 8 <= w1 <= 256 and 0 <= ro_off and ro_off + w1 <= ro_sec[6]:
                        line = w2 & 0xFFFFFFFF
                        col = (w2 >> 32) & 0xFFFFFFFF
                        if 1 <= line <= 500000 and 1 <= col <= 5000:
                            raw_s = ob[ro_sec[5] + ro_off : ro_sec[5] + ro_off + w1].decode("utf-8", "replace")
                            for cand_s in _normalize_loc_paths(raw_s):
                                cb = cand_s.encode("utf-8")
                                key = (len(cb), line, col)
                                if key in loc16_idx:
                                    rva = find_cstr_ro(cb) or find_strict_ro(cb)
                                    if rva is not None:
                                        loc_cands[key].add((cand_s, rva))
                # Also check 120B Metadata in .rlib .data.rel.ro!
                if ds[6] >= 120:
                    for off in range(0, ds[6] - 120 + 1, 8):
                        w = struct.unpack_from("<15Q", db, off)
                        if w[0] > 4 or w[14] not in (1, 2, 3):
                            continue
                        if not all((off + d) in dr_rels for d in (16, 32, 64, 72, 80, 96)):
                            continue
                        if not (4 <= w[3] <= 512 and 1 <= w[5] <= 256 and 1 <= w[11] <= 256 and 4 <= w[13] <= 256):
                            continue
                        def _read_ro_str(rel_off, slen):
                            (tsh, tval, _, _, _), ra = dr_rels[rel_off]
                            if sec_kind.get(tsh) != "rodata":
                                return None
                            rsec2 = secs[tsh]
                            ro_o = tval + ra
                            if 0 <= ro_o and ro_o + slen <= rsec2[6]:
                                return ob[rsec2[5] + ro_o : rsec2[5] + ro_o + slen]
                            return None
                        bn = _read_ro_str(off + 16, w[3])
                        bt = _read_ro_str(off + 32, w[5])
                        bm = _read_ro_str(off + 80, w[11])
                        bf = _read_ro_str(off + 96, w[13])
                        if bn and bt and bm and bf:
                            _try_register_meta(w, bn.decode("utf-8", "replace"), bt, bm, bf.decode("utf-8", "replace"), [])

    # 3. Emit Metadata matches first (high-confidence 8-tuple + unique name!) & build tight crate clusters
    def _tight_cluster(vas: list[int], max_span: int = 32768):
        if len(vas) < 3:
            return None
        sv = sorted(set(vas))
        if len(sv) < 3:
            return None
        bl = bh = j = 0
        for i in range(len(sv)):
            while j < len(sv) and sv[j] - sv[i] <= max_span:
                j += 1
            if j - i > bh - bl:
                bl, bh = i, j
        if (bh - bl) >= 3 and (bh - bl) * 2 >= len(sv):
            return (sv[bl], sv[bh - 1])
        return None

    def _emit_meta_fields(h: int, n_name: int, fstrs: list[bytes], prefix: str):
        if not fstrs:
            return
        nf = len(fstrs)
        flens = [len(x) for x in fstrs]
        # Search Node #115 .data.rel.ro within +-16KB (and check uniqueness in +-64KB) for contiguous (0, flens[i]) pairs
        def _scan_farr(rad: int):
            lo_o = max(0, (h - rad) - ndr_va) & ~7
            hi_o = min(ndr_sz - nf * 16, (h + rad) - ndr_va)
            found = []
            for o in range(lo_o, hi_o + 1, 8):
                ok = True
                for fi in range(nf):
                    w0, w1 = struct.unpack_from("<QQ", n_dr, o + fi * 16)
                    if w0 != 0 or w1 != flens[fi]:
                        ok = False
                        break
                if ok:
                    found.append(ndr_va + o)
                    if len(found) >= 3:
                        break
            return found
        c16 = _scan_farr(16384)
        if len(c16) == 1 and len(_scan_farr(65536)) == 1:
            f_arr = c16[0]
            add_pred(h + 48, f_arr, f"{prefix}-fields")
            for fi, fb in enumerate(fstrs):
                f_ro = find_strict_ro(fb) or find_non_nul_ro(fb, near_va=n_name)
                if f_ro:
                    add_pred(f_arr + fi * 16, f_ro, f"{prefix}-fstr", nm_ro=True, clen=len(fb))

    meta_by_crate = defaultdict(list)
    raw_loc_by_crate = defaultdict(list)
    for (_sig, _sn, _sf), (sig, fstr, n_name, n_tgt, n_mod, n_file, fstrs) in meta_cands.items():
        hits = meta_idx.get(sig, [])
        if len(hits) == 1:
            h = hits[0]
            add_pred(h + 16, n_name, "w7-meta-name", nm_ro=True)
            if n_tgt:
                add_pred(h + 32, n_tgt, "w7-meta-target", nm_ro=True)
            if n_mod:
                add_pred(h + 80, n_mod, "w7-meta-module", nm_ro=True)
            if n_file:
                add_pred(h + 96, n_file, "w7-meta-file", nm_ro=True)
            _emit_meta_fields(h, n_name, fstrs, "w7-meta")
            ck = _crate_key(fstr)
            if ck:
                meta_by_crate[ck].append(h)
                raw_loc_by_crate[ck].append(h)

    # Multi-hit Metadata disambiguated by crate band
    for (_sig, _sn, _sf), (sig, fstr, n_name, n_tgt, n_mod, n_file, fstrs) in meta_cands.items():
        hits = meta_idx.get(sig, [])
        if len(hits) >= 2:
            ck = _crate_key(fstr)
            band = meta_by_crate.get(ck) if ck else None
            if band and len(band) >= 2:
                blo, bhi = min(band) - 65536, max(band) + 65536
                in_b = [h for h in hits if blo <= h <= bhi]
                if len(in_b) == 1:
                    h = in_b[0]
                    add_pred(h + 16, n_name, "w7-meta-band-name", nm_ro=True)
                    if n_tgt:
                        add_pred(h + 32, n_tgt, "w7-meta-band-target", nm_ro=True)
                    if n_mod:
                        add_pred(h + 80, n_mod, "w7-meta-band-module", nm_ro=True)
                    if n_file:
                        add_pred(h + 96, n_file, "w7-meta-band-file", nm_ro=True)
                    _emit_meta_fields(h, n_name, fstrs, "w7-meta-band")

    # Pre-collect h1 hits per crate to build tight majority crate clusters (eliminating cross-crate (len,line,col) collisions!)
    for key, cset in loc_cands.items():
        if len(cset) != 1:
            continue
        fs, _rva = next(iter(cset))
        hits = loc16_idx[key]
        if len(hits) == 1:
            ck = _crate_key(fs)
            if ck:
                raw_loc_by_crate[ck].append(hits[0])

    crate_clusters = {}
    for ck, vas in raw_loc_by_crate.items():
        cl = _tight_cluster(vas, max_span=32768)
        if cl is not None:
            crate_clusters[ck] = cl

    def _in_other_cluster(h: int, my_ck: str | None) -> bool:
        for ock, (olo, ohi) in crate_clusters.items():
            if ock != my_ck and olo <= h <= ohi:
                return True
        return False

    # Emit Location matches with tight crate-cluster outlier rejection!
    for key, cset in loc_cands.items():
        if len(cset) != 1:
            continue
        fs, rva = next(iter(cset))
        hits = loc16_idx[key]
        ck = _crate_key(fs)
        cl = crate_clusters.get(ck) if ck else None
        if len(hits) == 1:
            h = hits[0]
            if cl is not None and not (cl[0] - 16384 <= h <= cl[1] + 16384):
                continue
            if _in_other_cluster(h, ck):
                continue
            add_pred(h, rva, "w7-loc16-h1", nm_ro=True, clen=len(fs))
        elif len(hits) == 2:
            for h in hits:
                if cl is not None and not (cl[0] - 16384 <= h <= cl[1] + 16384):
                    continue
                if _in_other_cluster(h, ck):
                    continue
                add_pred(h, rva, "w7-loc16-h2", nm_ro=True, clen=len(fs))
        elif len(hits) >= 3 and cl is not None:
            blo, bhi = cl[0] - 8192, cl[1] + 8192
            for h in hits:
                if blo <= h <= bhi and not _in_other_cluster(h, ck):
                    add_pred(h, rva, "w7-loc16-h3p", nm_ro=True, clen=len(fs))


# ==============================================================================
# Forward pipeline orchestration, artifact emission, verification & self-tests
# ==============================================================================
def run_forward_predict(
    n_data: bytes,
    n_secs: dict,
    obj_dirs: list[str],
    rlib_dirs: list[str],
    ar_files: list[str],
    elf_specs: list[str],
    workers: int = 2,
):
    """Run all strictly-forward Wave 7 engines (ZERO Node #115 .rela.dyn input)."""
    t0 = time.time()
    init_node_globals(n_data, n_secs)

    obj_items = []
    seen_sha = set()

    def _add_obj(bid: str, kind: str, p: Path):
        if not p.is_file() or p.stat().st_size <= 256:
            return
        h = hashlib.sha256(p.read_bytes()).digest()
        if h in seen_sha:
            return
        seen_sha.add(h)
        obj_items.append((bid, kind, str(p)))

    for spec in obj_dirs:
        bid, dstr = spec.split("=", 1)
        dp = Path(dstr)
        if dp.exists():
            for p in sorted(dp.rglob("*.o")):
                if "build-script-" not in p.name and "/build/" not in p.as_posix():
                    _add_obj(bid, "o", p)
    for spec in rlib_dirs:
        bid, dstr = spec.split("=", 1)
        dp = Path(dstr)
        if dp.exists():
            for p in sorted(dp.rglob("*.rlib")):
                if "build-script-" not in p.name and "/build/" not in p.as_posix():
                    _add_obj(bid, "rlib", p)
    for spec in ar_files:
        bid, fstr = spec.split("=", 1)
        _add_obj(bid, "ar", Path(fstr))

    sym_uniq_sets = defaultdict(set)
    va_to_syms = defaultdict(set)
    sym_multi_sets = defaultdict(set)
    if obj_items:
        chunks = [obj_items[i::workers] for i in range(workers)]
        with ProcessPoolExecutor(max_workers=workers) as ex:
            for su, sm in ex.map(_worker_pass1, chunks):
                for k, vs in su.items():
                    sym_uniq_sets[k].update(vs)
                    if len(vs) == 1:
                        va_to_syms[(k[0], next(iter(vs)))].add(k[1])
                for k, vs in sm.items():
                    sym_multi_sets[k].update(vs)

    uniq_syms = {}
    global_sym_vas = defaultdict(set)
    global_va_syms = defaultdict(set)
    for k, vs in sym_uniq_sets.items():
        if len(vs) == 1:
            v = next(iter(vs))
            if len(va_to_syms[(k[0], v)]) == 1:
                uniq_syms[k] = v
                global_sym_vas[k[1]].add(v)
                global_va_syms[v].add(k[1])
    ambig_caller_vas = {v for (_bid, v), snames in va_to_syms.items() if len(snames) > 1}
    multi_syms = {k: next(iter(tups)) for k, tups in sym_multi_sets.items() if k not in uniq_syms and len(tups) == 1}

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

    pend_nm = defaultdict(set)
    pend_m = defaultdict(set)
    merged_ranges = defaultdict(list)

    n_elfs = 0
    elf_paths = []
    for spec in elf_specs:
        bid, estr = spec.split("=", 1)
        ep = Path(estr)
        if ep.is_file():
            n_elfs += 1
            elf_paths.append(ep)
            exported = scan_linked_elf(ep, add_pred, uniq_syms, ambig_caller_vas, bid, pend_nm=pend_nm)
            if exported:
                for nm, nva in exported.items():
                    global_sym_vas[nm].add(nva)
                    global_va_syms[nva].add(nm)
    for nm, vs in global_sym_vas.items():
        if len(vs) == 1:
            v = next(iter(vs))
            if len(global_va_syms[v]) == 1:
                uniq_syms[("global", nm)] = v

    if obj_items:
        chunks = [(obj_items[i::workers], uniq_syms, multi_syms, ambig_caller_vas) for i in range(workers)]
        with ProcessPoolExecutor(max_workers=workers) as ex:
            for res, pend, cobs in ex.map(_worker_pass2, chunks):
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

    rlib_list = [Path(p_str) for _b, k, p_str in obj_items if k == "rlib"]
    if elf_paths or rlib_list:
        scan_loc_and_tracing(_G, elf_paths, rlib_list, add_pred)

    # Engine 3: Iterative .data.rel.ro -> .rodata neighbor propagation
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

    nro_va, nro_sz, n_ro = _G["nro_va"], _G["nro_sz"], _G["n_ro"]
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
                    if len(n8) == 1 and len(n32) == 1:
                        add_pred(sv, n8[0], "dr-loc8k-L6+" if len(ch) >= 6 else "dr-loc8k-L3-5", len(ch) >= 6, len(ch))
                        added += 1
        for run in runs:
            if all(sv in preds or sv in conflicts for sv in run):
                continue
            lo = bisect.bisect_left(anc_keys, run[0] - 2048)
            hi = bisect.bisect_right(anc_keys, run[-1] + 2048)
            nbr = [nm_anchors[anc_keys[i]] for i in range(lo, hi)]
            if len(nbr) >= 2 and max(nbr) - min(nbr) <= 24576:
                mid = sorted(nbr)[len(nbr) // 2]
                cat = b"".join(slot_ch[sv] for sv in run)
                if len(cat) >= 6:
                    n8 = _find_ro_local(cat, mid, 8192)
                    n32 = _find_ro_local(cat, mid, 32768)
                    if len(n8) == 1 and len(n32) == 1:
                        cur_va = n8[0]
                        for sv in run:
                            cch = slot_ch[sv]
                            if sv not in preds and sv not in conflicts:
                                add_pred(sv, cur_va, "dr-concat-loc", False, len(cch))
                                added += 1
                            cur_va += len(cch)
        for sv, ch in slot_ch.items():
            if sv in preds or sv in conflicts:
                continue
            ps, ns = sv - 16, sv + 16
            if ps in preds and ns in preds and ps in pred_len:
                p_end = preds[ps][0] + pred_len[ps]
                if p_end + len(ch) == preds[ns][0]:
                    if nro_va <= p_end <= nro_va + nro_sz - len(ch) and n_ro[p_end - nro_va : p_end - nro_va + len(ch)] == ch:
                        add_pred(sv, p_end, "dr-sandwich", False, len(ch))
                        added += 1
                        continue
            if ps in preds and ps in pred_len:
                cur_pos = preds[ps][0] + pred_len[ps]
                chain = []
                cur_sv = sv
                while cur_sv in slot_ch and cur_sv not in preds and cur_sv not in conflicts:
                    cch = slot_ch[cur_sv]
                    if nro_va <= cur_pos <= nro_va + nro_sz - len(cch) and n_ro[cur_pos - nro_va : cur_pos - nro_va + len(cch)] == cch:
                        chain.append((cur_sv, cur_pos, cch))
                        cur_pos += len(cch)
                        cur_sv += 16
                    else:
                        break
                closed = cur_sv in preds and preds[cur_sv][0] == cur_pos
                if closed or len(chain) >= 2:
                    tag = "dr-chain-closed" if closed else "dr-chain-fwd2p"
                    for csv, cpos, cch in chain:
                        add_pred(csv, cpos, tag, False, len(cch))
                        added += 1
                    continue
            if ns in preds:
                cur_end = preds[ns][0]
                chain = []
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
                if chain and sum(len(x[2]) for x in chain) >= 6:
                    for csv, cpos, cch in chain:
                        add_pred(csv, cpos, "dr-chain-bwd6", False, len(cch))
                        added += 1
                    continue
        if added == 0:
            break

    # Engine 4: Merged .rodata.cst{4,8,16,32}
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

    return preds, conflicts, len(obj_items), n_elfs, time.time() - t0


def _verify_manifest(packet_dir: Path, manifest_path: Path):
    if not manifest_path.is_file():
        raise ValueError(f"missing manifest: {manifest_path}")
    lines = [l.strip() for l in manifest_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not lines:
        raise ValueError("empty MANIFEST.sha256")
    listed = set()
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"malformed manifest line: {line!r}")
        want, rel = parts
        target = packet_dir / rel
        if not target.is_file():
            raise ValueError(f"manifest lists missing file: {rel}")
        got = hashlib.sha256(target.read_bytes()).hexdigest()
        if got != want:
            raise ValueError(f"manifest sha256 mismatch for {rel}: got {got} != want {want}")
        listed.add(rel)
    actual = {p.relative_to(packet_dir).as_posix() for p in packet_dir.rglob("*") if p.is_file() and p.name != "MANIFEST.sha256"}
    unlisted = sorted(actual - listed)
    if unlisted:
        raise ValueError(f"unlisted packet files not in MANIFEST.sha256: {unlisted}")
    return len(listed)


def _verify_core(
    n_data: bytes,
    n_secs: dict,
    rela_bin: bytes,
    tsv_text: str,
    shard_doc: dict,
    summary_doc: dict,
    other_cov: set[int],
):
    r_base, r_off0, r_sz = n_secs[".rela.dyn"][4], n_secs[".rela.dyn"][5], n_secs[".rela.dyn"][6]
    lines = [l for l in tsv_text.splitlines() if l.strip()]
    if not lines or lines[0] != "rela_va\tr_offset\tr_addend\tsource":
        raise ValueError("bad relocations.tsv header")
    rows = lines[1:]
    if len(rela_bin) != len(rows) * 24:
        raise ValueError(f"rela.bin length mismatch: {len(rela_bin)} != {len(rows) * 24}")

    prev_va = -1
    for i, row in enumerate(rows):
        va_s, ro_s, ra_s, _src = row.split("\t")
        va = int(va_s, 16)
        ro = int(ro_s, 16)
        ra = int(ra_s, 16)
        if not (va > prev_va and (va - r_base) % 24 == 0):
            raise ValueError(f"unsorted or unaligned va {va:#x}")
        prev_va = va
        rec = struct.pack("<QQq", ro, R_X86_64_RELATIVE, ra)
        if rela_bin[i * 24 : (i + 1) * 24] != rec:
            raise ValueError(f"rela.bin mismatch at row {i}")
        off = va - r_base
        if not (0 <= off and off + 24 <= r_sz):
            raise ValueError(f"va out of .rela.dyn bounds {va:#x}")
        if n_data[r_off0 + off : r_off0 + off + 24] != rec:
            raise ValueError(f"Node #115 .rela.dyn mismatch at {va:#x}")

    ws = shard_doc["data_windows"]
    covered_va = set()
    total_bytes = 0
    for w in ws:
        if w["section"] != ".rela.dyn":
            raise ValueError(f"unexpected section: {w['section']}")
        addr = w["address"]
        sz = w["size"]
        src = w["source"]
        blob = rela_bin[src["offset"] : src["offset"] + src["length"]]
        if len(blob) != sz:
            raise ValueError(f"window size mismatch at {addr:#x}")
        sha = hashlib.sha256(blob).hexdigest()
        if not (sha == src["body_sha256"] == w["target_body_sha256"]):
            raise ValueError(f"window sha256 mismatch at {addr:#x}")
        off = addr - r_base
        if not (0 <= off and off + sz <= r_sz):
            raise ValueError(f"window out of bounds at {addr:#x}")
        if n_data[r_off0 + off : r_off0 + off + sz] != blob:
            raise ValueError(f"window Node #115 byte mismatch at {addr:#x}")
        for x in range(addr, addr + sz, 24):
            if x in covered_va:
                raise ValueError(f"internal overlap at {x:#x}")
            covered_va.add(x)
        total_bytes += sz
    if total_bytes != len(rela_bin) or len(covered_va) != len(rows):
        raise ValueError("total bytes / record count mismatch between shard and rela.bin")

    for x in covered_va:
        if (x - r_base) in other_cov:
            raise ValueError(f"overlap with existing .rela.dyn shard at {x:#x}")

    if summary_doc["target_sha256"] != TARGET_SHA256:
        raise ValueError("summary target_sha256 mismatch")
    if summary_doc["net_new_records"] != len(rows) or summary_doc["net_new_bytes"] != len(rela_bin):
        raise ValueError("summary counts mismatch")
    if summary_doc["windows"] != len(ws):
        raise ValueError("summary window count mismatch")
    if summary_doc["wrong"] != 0 or summary_doc["missing"] != 0:
        raise ValueError("summary reports nonzero wrong/missing")
    if summary_doc["rela_bin_sha256"] != hashlib.sha256(rela_bin).hexdigest():
        raise ValueError("summary rela_bin_sha256 mismatch")
    return len(rows), len(rela_bin), len(ws)


def verify_committed(n_data: bytes, n_secs: dict):
    r_base = n_secs[".rela.dyn"][4]
    n_manifest = _verify_manifest(PACKET, MANIFEST_PATH)
    rela_bin = BIN_PATH.read_bytes()
    tsv_text = TSV_PATH.read_text(encoding="utf-8")
    shard_doc = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
    summary_doc = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
    other_cov = existing_rela_slots(r_base)
    nrows, nbytes, nwins = _verify_core(n_data, n_secs, rela_bin, tsv_text, shard_doc, summary_doc, other_cov)
    reg = json.loads(REG_PATH.read_text(encoding="utf-8"))
    if SHARD_REL not in reg["shards"]:
        raise ValueError(f"{SHARD_REL} missing from research/data-windows.json")
    for rel, path in (
        ("research/work-items/RE-002-i11363-rela-dyn-rust-forward-w7/relocations.tsv", TSV_PATH),
        ("research/work-items/RE-002-i11363-rela-dyn-rust-forward-w7/rela.bin", BIN_PATH),
    ):
        want = hashlib.sha256(path.read_bytes()).hexdigest()
        if reg["evidence_sha256"].get(rel) != want:
            raise ValueError(f"data-windows.json pin mismatch for {rel}")
    print(f"CHECK_OK records={nrows} bytes={nbytes} windows={nwins} manifest_entries={n_manifest}")


def run_self_test(n_data: bytes, n_secs: dict):
    """8 fail-closed negative corruption controls exercising the real verifier."""
    import copy

    r_base = n_secs[".rela.dyn"][4]
    rela_bin = BIN_PATH.read_bytes()
    tsv_text = TSV_PATH.read_text(encoding="utf-8")
    shard_doc = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
    summary_doc = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
    other_cov = existing_rela_slots(r_base)

    # Baseline must pass
    _verify_core(n_data, n_secs, rela_bin, tsv_text, shard_doc, summary_doc, other_cov)

    def _expect_fail(name: str, fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(f"Negative control {name} unexpectedly PASSED")

    # C1: flip 1 bit in r_offset
    b1 = bytearray(rela_bin); b1[0] ^= 1
    _expect_fail("C1_r_offset_flip", lambda: _verify_core(n_data, n_secs, bytes(b1), tsv_text, shard_doc, summary_doc, other_cov))

    # C2: flip 1 bit in r_info
    b2 = bytearray(rela_bin); b2[8] ^= 1
    _expect_fail("C2_r_info_flip", lambda: _verify_core(n_data, n_secs, bytes(b2), tsv_text, shard_doc, summary_doc, other_cov))

    # C3: flip 1 bit in r_addend
    b3 = bytearray(rela_bin); b3[16] ^= 1
    _expect_fail("C3_r_addend_flip", lambda: _verify_core(n_data, n_secs, bytes(b3), tsv_text, shard_doc, summary_doc, other_cov))

    # C4: shift window 0 address by +24
    s4 = copy.deepcopy(shard_doc); s4["data_windows"][0]["address"] += 24
    _expect_fail("C4_address_shift", lambda: _verify_core(n_data, n_secs, rela_bin, tsv_text, s4, summary_doc, other_cov))

    # C5: tamper target_body_sha256
    s5 = copy.deepcopy(shard_doc); s5["data_windows"][0]["target_body_sha256"] = "0" * 64
    _expect_fail("C5_sha256_tamper", lambda: _verify_core(n_data, n_secs, rela_bin, tsv_text, s5, summary_doc, other_cov))

    # C6: tamper relocations.tsv r_addend
    tlines = tsv_text.splitlines()
    p0 = tlines[1].split("\t")
    p0[2] = hex(int(p0[2], 16) + 8)
    tlines[1] = "\t".join(p0)
    _expect_fail("C6_tsv_addend_tamper", lambda: _verify_core(n_data, n_secs, rela_bin, "\n".join(tlines) + "\n", shard_doc, summary_doc, other_cov))

    # C7: inject overlap with existing shard
    cov7 = set(other_cov)
    cov7.add(shard_doc["data_windows"][0]["address"] - r_base)
    _expect_fail("C7_existing_shard_overlap", lambda: _verify_core(n_data, n_secs, rela_bin, tsv_text, shard_doc, summary_doc, cov7))

    # C8: MANIFEST.sha256 hash tamper AND unlisted file rejection
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td) / "pkt"
        shutil.copytree(PACKET, tp)
        m_txt = (tp / "MANIFEST.sha256").read_text(encoding="utf-8")
        bad_m = "0" * 64 + m_txt[64:]
        (tp / "MANIFEST.sha256").write_text(bad_m, encoding="utf-8")
        _expect_fail("C8a_manifest_hash_tamper", lambda: _verify_manifest(tp, tp / "MANIFEST.sha256"))
        (tp / "MANIFEST.sha256").write_text(m_txt, encoding="utf-8")
        (tp / "rogue_unlisted.txt").write_text("unlisted\n", encoding="utf-8")
        _expect_fail("C8b_manifest_unlisted_file", lambda: _verify_manifest(tp, tp / "MANIFEST.sha256"))

    print("SELF_TEST_OK 8/8 corruption controls rejected (incl. manifest tamper + unlisted file)")


def main():
    ap = argparse.ArgumentParser(description="RE-002 #11363 Rust forward-predicted .rela.dyn Wave 7")
    ap.add_argument("--generate", action="store_true", help="Run strictly-forward prediction from compiled artifacts")
    ap.add_argument("--check", action="store_true", help="Verify committed Wave 7 packet, shard, pins, and manifest")
    ap.add_argument("--self-test", action="store_true", help="Run 8 fail-closed negative corruption controls")
    ap.add_argument("--obj-dir", action="append", default=[], help="bid=DIR of compiled .o files (for --generate)")
    ap.add_argument("--rlib-dir", action="append", default=[], help="bid=DIR of compiled .rlib files (for --generate)")
    ap.add_argument("--ar-file", action="append", default=[], help="bid=FILE.a native archive (for --generate)")
    ap.add_argument("--elf", action="append", default=[], help="bid=ELF linked with --emit-relocs --no-relax (for --generate)")
    ap.add_argument("--workers", type=int, default=2)
    args = ap.parse_args()

    n_data, n_secs = load_node()
    if args.generate:
        preds, conflicts, n_objs, n_elfs, elapsed = run_forward_predict(
            n_data, n_secs, args.obj_dir, args.rlib_dir, args.ar_file, args.elf, workers=args.workers
        )
        r_base, r_off0, r_sz = n_secs[".rela.dyn"][4], n_secs[".rela.dyn"][5], n_secs[".rela.dyn"][6]
        covered = existing_rela_slots(r_base)
        gt = {}
        gt_off = {}
        for off in range(0, r_sz, 24):
            ro, ri, ra = struct.unpack_from("<QQq", n_data, r_off0 + off)
            if (ri & 0xFFFFFFFF) == R_X86_64_RELATIVE:
                gt[ro] = ra
                gt_off[ro] = off
        exact = sum(1 for ro, (ra, _t) in preds.items() if gt.get(ro) == ra)
        wrong = sum(1 for ro, (ra, _t) in preds.items() if ro in gt and gt[ro] != ra)
        miss = sum(1 for ro in preds if ro not in gt)
        net = sum(1 for ro, (ra, _t) in preds.items() if gt.get(ro) == ra and gt_off[ro] not in covered)
        print(f"GENERATE_OK objs={n_objs} elfs={n_elfs} exact={exact} net_new={net} ({net*24} B) wrong={wrong} missing={miss} conflicts={len(conflicts)} elapsed_s={elapsed:.1f}")
        if wrong or miss:
            sys.exit(1)
    elif args.check:
        verify_committed(n_data, n_secs)
    elif args.self_test:
        run_self_test(n_data, n_secs)
    else:
        ap.error("Specify --generate, --check, or --self-test")


if __name__ == "__main__":
    main()
