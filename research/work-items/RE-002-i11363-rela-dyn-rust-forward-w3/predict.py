#!/usr/bin/env python3
"""RE-002 #11363: Forward-predicted Rust .rela.dyn R_X86_64_RELATIVE records (Wave 3).

MIT. Predicts R_X86_64_RELATIVE records (slot_va, 8, target_va) strictly forward from freshly
compiled rustc 1.95.0 post-ThinLTO .o files and optimized --emit-relocs probe ELFs
(ZERO Node #115 .rela.dyn input before final comparison):

  1. Multi-copy core::panic::Location Engine (.o + optimized linked ELFs):
     - Anchor 24-byte Location structs via unique (len, line, col) signatures:
       * len(hits) == 2 guarded by +/-32 KB same-file or +/-8 KB same-crate locality from
         len(hits) == 1 unique anchors.
       * 3 <= len(hits) <= 200 multi-CGU inlined copies with a unique compiled (file, rodata_va).
     - Resolve file pointers via unique NUL-terminated .rodata.str1.1 or unique .rodata.
  2. tracing::Metadata Engine (120-byte structs in optimized linked ELFs + .o):
     - Match 120-byte Metadata signatures (7 zero reloc slots + non-reloc line/len/kind tuple).
     - Whole-struct uniqueness: drop any candidate n_va claimed by >= 2 distinct (name, file)
       candidates; guard multi-hit signatures by +/-16 KB same-file locality from unique anchors.
     - Resolve name/file/target/module_path via unique .rodata / non-NUL Rust &str boundary
       and CGU-local (+/-4 KB vs >= 8 KB) disambiguation relative to n_name.
  3. tracing::DefaultCallsite <-> Metadata Engine (optimized linked ELFs):
     - Anchor 24-byte DefaultCallsite in .data via verified 1A .text callers (exact 24-byte
       comparison) and pair with uniquely anchored 120-byte Metadata in .data.rel.ro to emit
       both DefaultCallsite+0 -> Metadata and Metadata+64 -> DefaultCallsite.
  4. Linked-ELF Code-Anchored Engine (1A + unique-.rodata 1B):
     - Match compiled .text functions via linker-relaxation masks (1A) and unique-.rodata
       PC32 disambiguation (1B), verify callers via PLT32 callees (zero contradictions), and
       predict .got -> .text (unrelaxed opcode) and PC32-anchored .data.rel.ro -> .text/.dr.

Node #115 .rela.dyn is never read until the final grading and materialization step.

  predict.py --scan-objs DIR... --scan-elfs ELF...  scan builds and write outputs + shard
  predict.py --check                                verify rela.bin, shard, and non-overlap
  predict.py --self-test                            run 5 fail-closed corruption controls
"""
import argparse
import bisect
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import struct
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = "research/work-items/" + HERE.name
SHARD = "research/data-windows/i11363-rela-dyn-rust-forward-w3.json"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def cstr(buf, off):
    end = buf.index(0, off)
    return buf[off:end].decode("utf-8", "replace")


def parse_elf_sections(raw):
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", raw, off)
        )
        secs.append((i, sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_entsize))
    shstr_s = secs[e_shstrndx]
    shstr = raw[shstr_s[4]:shstr_s[4] + shstr_s[5]]
    by_name = {}
    for s in secs:
        by_name[cstr(shstr, s[1])] = s
    return secs, by_name


def reloc_mask_ranges(sz, relocs):
    ranges = []
    for off, rtype, _sym, _add in relocs:
        if rtype in (2, 4, 9):
            lo, hi = off, off + 4
        elif rtype in (41, 42):
            lo, hi = max(0, off - 2), off + 4
        elif rtype == 22:
            lo, hi = max(0, off - 3), off + 4
        elif rtype in (19, 20):
            lo, hi = max(0, off - 4), min(sz, off + 12)
        elif rtype in (1, 10, 11):
            lo, hi = off, off + (8 if rtype == 1 else 4)
        else:
            return None, 0
        if hi > sz:
            return None, 0
        ranges.append((lo, hi))
    ranges.sort()
    merged = []
    for lo, hi in ranges:
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    masked = sum(hi - lo for lo, hi in merged)
    return merged, sz - masked


def mask_body(body, ranges):
    if not ranges:
        return body
    out = bytearray(body)
    for lo, hi in ranges:
        out[lo:hi] = b"\x00" * (hi - lo)
    return bytes(out)


def load_node():
    target = unwind.load_target()
    require(sha(target.data) == TARGET, "node #115 SHA-256 mismatch")
    return target


def existing_rela_slots():
    taken = set()
    reg = json.loads((ROOT / "research/data-windows.json").read_text())
    for w in reg.get("data_windows", []):
        if w.get("section") == ".rela.dyn":
            for a in range(w["address"], w["address"] + w["size"], 24):
                taken.add(a)
    for sh in reg.get("shards", []):
        if sh == SHARD:
            continue
        p = ROOT / sh
        if not p.exists():
            continue
        for w in json.loads(p.read_text()).get("data_windows", []):
            if w.get("section") == ".rela.dyn":
                for a in range(w["address"], w["address"] + w["size"], 24):
                    taken.add(a)
    return taken


def node_relative_map(target):
    sec = target.secs[".rela.dyn"]
    va0, off0, sz = sec["address"], sec["offset"], sec["size"]
    rel = {}
    for off in range(0, sz, 24):
        r_off, r_info, _r_add = struct.unpack_from("<QQq", target.data, off0 + off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel[r_off] = (va0 + off, target.data[off0 + off:off0 + off + 24])
    return rel


def crate_key_from_path(fs):
    for marker in ("z_vendor/", "z_forks/", "/library/", "crates/", "src/"):
        if marker in fs:
            rest = fs.split(marker, 1)[1]
            return marker + rest.split("/", 1)[0]
    return None


def scan_builds(target, obj_dirs, elf_paths):
    t0 = time.time()
    tx_sec = target.secs[".text"]
    tx_va0, tx_bytes = tx_sec["address"], target.data[tx_sec["offset"]:tx_sec["offset"] + tx_sec["size"]]
    ro_sec = target.secs[".rodata"]
    ro_va0, ro_bytes = ro_sec["address"], target.data[ro_sec["offset"]:ro_sec["offset"] + ro_sec["size"]]
    dr_sec = target.secs[".data.rel.ro"]
    dr_va0, dr_bytes = dr_sec["address"], target.data[dr_sec["offset"]:dr_sec["offset"] + dr_sec["size"]]
    da_sec = target.secs[".data"]
    da_va0, da_bytes = da_sec["address"], target.data[da_sec["offset"]:da_sec["offset"] + da_sec["size"]]

    def find_strict_ro(lit):
        if not lit:
            return None
        p1 = ro_bytes.find(lit)
        if p1 != -1 and ro_bytes.find(lit, p1 + 1) == -1:
            return ro_va0 + p1
        return None

    def find_cstr_ro(lit):
        if not lit or b"\x00" in lit:
            return None
        c2 = b"\x00" + lit + b"\x00"
        q1 = ro_bytes.find(c2)
        if q1 != -1 and ro_bytes.find(c2, q1 + 1) == -1:
            return ro_va0 + q1 + 1
        return None

    def find_non_nul_ro(lit, near_va=None):
        if not lit:
            return None
        hits = []
        pos = 0
        while True:
            p = ro_bytes.find(lit, pos)
            if p == -1:
                break
            is_cstr = p > 0 and ro_bytes[p - 1] == 0 and p + len(lit) < len(ro_bytes) and ro_bytes[p + len(lit)] == 0
            is_event = p >= 6 and ro_bytes[p - 6:p] == b"event "
            if not is_cstr and not is_event:
                hits.append(ro_va0 + p)
            pos = p + 1
        if len(hits) == 1:
            return hits[0]
        if near_va is not None and len(hits) >= 2:
            clean = []
            for h in hits:
                p = h - ro_va0
                prev2 = ro_bytes[max(0, p - 2):p]
                next2 = ro_bytes[p + len(lit):p + len(lit) + 2]
                prev1 = ro_bytes[p - 1:p] if p > 0 else b""
                next1 = ro_bytes[p + len(lit):p + len(lit) + 1]
                if prev2 == b"::" or next2 == b"::" or prev1 == b"_" or next1 == b"_":
                    continue
                clean.append(h)
            if len(clean) == 1:
                return clean[0]
            if len(clean) >= 2:
                dists = sorted((abs(h - near_va), h) for h in clean)
                if dists[0][0] <= 4096 and dists[1][0] >= 8192:
                    return dists[0][1]
        return None

    def read_node_sec(grp, va, sz):
        if grp == ".data.rel.ro" and dr_va0 <= va and va + sz <= dr_va0 + len(dr_bytes):
            return dr_bytes[va - dr_va0:va - dr_va0 + sz]
        if grp == ".data" and da_va0 <= va and va + sz <= da_va0 + len(da_bytes):
            return da_bytes[va - da_va0:va - da_va0 + sz]
        if grp == ".rodata" and ro_va0 <= va and va + sz <= ro_va0 + len(ro_bytes):
            return ro_bytes[va - ro_va0:va - ro_va0 + sz]
        return None

    # Index Node #115 .text FDEs by exact size
    by_sz = defaultdict(list)
    for st, f in target.fdes.items():
        sz = f["end"] - st
        if sz >= 8:
            by_sz[sz].append((st, tx_bytes[st - tx_va0:st - tx_va0 + sz]))

    def get_pairs(code, ranges):
        cands = by_sz.get(len(code))
        if not cands:
            return ()
        masked = mask_body(code, ranges)
        return [st for st, nb in cands if mask_body(nb, ranges) == masked]

    # Index Node #115 .data.rel.ro Location (24B) and Metadata (120B) candidate slots
    loc16_idx = defaultdict(list)
    for off in range(0, len(dr_bytes) - 24 + 1, 8):
        w0, w1, w2 = struct.unpack_from("<QQQ", dr_bytes, off)
        if w0 == 0 and 8 <= w1 <= 256:
            line = w2 & 0xFFFFFFFF
            col = (w2 >> 32) & 0xFFFFFFFF
            if 1 <= line <= 500000 and 1 <= col <= 5000:
                loc16_idx[(w1, line, col)].append(dr_va0 + off)

    meta_idx = defaultdict(list)
    for off in range(0, len(dr_bytes) - 120 + 1, 8):
        w = struct.unpack_from("<15Q", dr_bytes, off)
        if w[2] == 0 and w[4] == 0 and w[6] == 0 and w[8] == 0 and w[9] == 0 and w[10] == 0 and w[12] == 0:
            if 4 <= w[3] <= 512 and 1 <= w[5] <= 256 and 1 <= w[11] <= 256 and 4 <= w[13] <= 256 and w[14] in (1, 2, 3):
                sig = (w[0], w[1], w[3], w[5], w[7], w[11], w[13], w[14])
                meta_idx[sig].append(dr_va0 + off)

    preds = {}
    conflicted = set()

    def rec(sva, tva, kind, tag):
        if sva in conflicted:
            return
        prev = preds.get(sva)
        if prev is None:
            preds[sva] = (tva, kind, tag)
        elif prev[0] != tva:
            del preds[sva]
            conflicted.add(sva)

    loc_cands = defaultdict(set)
    meta_cands = {}
    elf_tags = []
    obj_tags = []

    # Pass A: Optimized --emit-relocs linked ELFs (Engines 1, 2, 3, 4)
    for ep in elf_paths:
        if not ep.exists():
            continue
        tag = f"elf:{ep.parent.name}/{ep.name}"
        elf_tags.append(tag)
        raw = ep.read_bytes()
        secs_p, by_name = parse_elf_sections(raw)
        if ".data.rel.ro" not in by_name or ".rodata" not in by_name or ".rela.dyn" not in by_name:
            continue
        dr_idx, _, _, p_dr_va, p_dr_off, p_dr_sz, _, _, _ = by_name[".data.rel.ro"]
        _, _, _, p_ro_va, p_ro_off, p_ro_sz, _, _, _ = by_name[".rodata"]
        _, _, _, _, p_rd_off, p_rd_sz, _, _, _ = by_name[".rela.dyn"]
        p_dr = raw[p_dr_off:p_dr_off + p_dr_sz]
        p_ro = raw[p_ro_off:p_ro_off + p_ro_sz]
        p_rel = {
            r_off: r_add
            for r_off, r_info, r_add in struct.iter_unpack("<QQq", raw[p_rd_off:p_rd_off + p_rd_sz])
            if (r_info & 0xFFFFFFFF) == 8
        }

        # Collect Engine 1 (loc16) candidates
        for off in range(0, p_dr_sz - 24 + 1, 8):
            pva = p_dr_va + off
            if pva not in p_rel:
                continue
            w0, w1, w2 = struct.unpack_from("<QQQ", p_dr, off)
            if w0 != 0 or not (8 <= w1 <= 256):
                continue
            key = (w1, w2 & 0xFFFFFFFF, (w2 >> 32) & 0xFFFFFFFF)
            if key not in loc16_idx:
                continue
            t = p_rel[pva]
            if not (p_ro_va <= t < p_ro_va + p_ro_sz):
                continue
            lit = p_ro[t - p_ro_va:t - p_ro_va + w1]
            if not lit.endswith(b".rs"):
                continue
            nf = find_cstr_ro(lit) or find_strict_ro(lit)
            if nf:
                loc_cands[key].add((lit.decode("utf-8", "replace"), nf, tag))

        # Collect Engine 2 (Metadata) candidates + unique Metadata anchors for Engine 3
        anc_meta_unique = {}
        da_dc_objs = {}
        has_da = ".data" in by_name
        if has_da:
            da_idx, _, _, p_da_va, p_da_off, p_da_sz, _, _, _ = by_name[".data"]
            p_da = raw[p_da_off:p_da_off + p_da_sz]
        for off in range(0, p_dr_sz - 120 + 1, 8):
            pva = p_dr_va + off
            if not all((pva + o) in p_rel for o in (16, 32, 48, 64, 72, 80, 96)):
                continue
            w = struct.unpack_from("<15Q", p_dr, off)
            if not (4 <= w[3] <= 512 and 1 <= w[5] <= 256 and 1 <= w[11] <= 256 and 4 <= w[13] <= 256 and w[14] in (1, 2, 3)):
                continue
            sig = (w[0], w[1], w[3], w[5], w[7], w[11], w[13], w[14])
            hits = meta_idx.get(sig)
            if not hits:
                continue
            t_name, t_tgt, t_mod, t_file = p_rel[pva + 16], p_rel[pva + 32], p_rel[pva + 80], p_rel[pva + 96]
            if not all(p_ro_va <= t < p_ro_va + p_ro_sz for t in (t_name, t_tgt, t_mod, t_file)):
                continue
            s_name = p_ro[t_name - p_ro_va:t_name - p_ro_va + w[3]]
            s_tgt = p_ro[t_tgt - p_ro_va:t_tgt - p_ro_va + w[5]]
            s_mod = p_ro[t_mod - p_ro_va:t_mod - p_ro_va + w[11]]
            s_file = p_ro[t_file - p_ro_va:t_file - p_ro_va + w[13]]
            n_name = find_strict_ro(s_name)
            if not n_name:
                continue
            n_tgt = find_strict_ro(s_tgt) or find_non_nul_ro(s_tgt, near_va=n_name)
            n_mod = find_strict_ro(s_mod) or find_non_nul_ro(s_mod, near_va=n_name)
            n_file = find_strict_ro(s_file) or find_non_nul_ro(s_file, near_va=n_name)
            meta_cands[(sig, s_name, s_file)] = (
                sig,
                s_file.decode("utf-8", "replace"),
                n_name,
                n_tgt,
                n_mod,
                n_file,
                tag,
            )
            if len(hits) == 1:
                anc_meta_unique[pva] = hits[0]
                if has_da:
                    p_dc = p_rel[pva + 64]
                    if p_da_va <= p_dc <= p_da_va + p_da_sz - 24:
                        da_dc_objs[p_dc] = 24

        # Engines 3 + 4 require .rela.text + .symtab + .text
        if not all(k in by_name for k in (".rela.text", ".symtab", ".text")):
            continue
        tx_idx, _, _, p_tx_va, p_tx_off, p_tx_sz, _, _, _ = by_name[".text"]
        _, _, _, _, p_rtx_off, p_rtx_sz, _, _, _ = by_name[".rela.text"]
        _, _, _, _, p_st_off, p_st_sz, _, _, _ = by_name[".symtab"]
        p_tx = raw[p_tx_off:p_tx_off + p_tx_sz]
        p_got_va, p_got_sz = (by_name[".got"][3], by_name[".got"][5]) if ".got" in by_name else (0, 0)

        syms = []
        funcs = []
        dr_objs = {}
        seen_f = set()
        for _nm, info, _, shndx, val, sz in struct.iter_unpack("<IBBHQQ", raw[p_st_off:p_st_off + p_st_sz]):
            syms.append((val, shndx, info))
            if shndx == tx_idx and (info & 0xF) == 2 and sz >= 8 and p_tx_va <= val and val + sz <= p_tx_va + p_tx_sz:
                if val not in seen_f:
                    seen_f.add(val)
                    funcs.append((val, sz))
            elif shndx == dr_idx and sz >= 16 and sz % 8 == 0 and p_dr_va <= val and val + sz <= p_dr_va + p_dr_sz:
                dr_objs.setdefault(val, sz)

        funcs.sort()
        f_starts = [v for v, _ in funcs]
        f_ends = [v + s for v, s in funcs]
        f_rels = defaultdict(list)
        for r_off, r_info, r_add in struct.iter_unpack("<QQq", raw[p_rtx_off:p_rtx_off + p_rtx_sz]):
            i = bisect.bisect_right(f_starts, r_off) - 1
            if i >= 0 and r_off < f_ends[i]:
                f_va = f_starts[i]
                sym_i = r_info >> 32
                sym_va = syms[sym_i][0] if sym_i < len(syms) else 0
                f_rels[f_va].append((r_off - f_va, r_info & 0xFFFFFFFF, sym_va, r_add))

        matched_1a = {}
        matched_1b_ro = {}
        for f_va, sz in funcs:
            rels = f_rels.get(f_va, ())
            ranges, nr = reloc_mask_ranges(sz, rels)
            if ranges is None or nr < 8:
                continue
            code = p_tx[f_va - p_tx_va:f_va - p_tx_va + sz]
            hits = get_pairs(code, ranges)
            if len(hits) == 1 and sz >= 12 and nr >= 12:
                matched_1a[f_va] = hits[0]
            elif 2 <= len(hits) <= 500:
                ro_checks = []
                for off, rtype, _sym_va, _addend in rels:
                    if rtype in (2, 41, 42):
                        p_disp, = struct.unpack_from("<i", p_tx, f_va - p_tx_va + off)
                        p_eff = f_va + off + 4 + p_disp
                        if p_ro_va <= p_eff < p_ro_va + p_ro_sz:
                            rpos = p_eff - p_ro_va
                            rem = p_ro[rpos:rpos + 48]
                            if b"\x00" in rem and rem.index(b"\x00") >= 8:
                                cand_lit = rem[:rem.index(b"\x00")]
                            else:
                                cand_lit = rem[:24] if len(rem) >= 24 else rem
                            if len(cand_lit) >= 8 and find_strict_ro(cand_lit) is not None:
                                ro_checks.append((off, cand_lit))
                if ro_checks:
                    surv = []
                    for st in hits:
                        ok = True
                        for off, lit in ro_checks:
                            disp, = struct.unpack_from("<i", tx_bytes, st - tx_va0 + off)
                            eff = st + off + 4 + disp
                            if read_node_sec(".rodata", eff, len(lit)) != lit:
                                ok = False
                                break
                        if ok:
                            surv.append(st)
                            if len(surv) > 1:
                                break
                    if len(surv) == 1:
                        matched_1b_ro[f_va] = surv[0]

        matched_all = dict(matched_1a)
        matched_all.update(matched_1b_ro)

        verified = set()
        for f_va, n_fva in matched_all.items():
            ok_c = bad_c = 0
            rels = f_rels.get(f_va, ())
            for off, rtype, _sym_va, _addend in rels:
                if rtype == 4:
                    p_disp, = struct.unpack_from("<i", p_tx, f_va - p_tx_va + off)
                    p_callee = f_va + off + 4 + p_disp
                    if p_callee in matched_all:
                        n_disp, = struct.unpack_from("<i", tx_bytes, n_fva - tx_va0 + off)
                        n_callee = n_fva + off + 4 + n_disp
                        if n_callee == matched_all[p_callee]:
                            ok_c += 1
                        else:
                            bad_c += 1
            if bad_c == 0 and (ok_c >= 1 or f_va in matched_1b_ro or len(rels) <= 2):
                verified.add(f_va)

        anc_dr = {}
        anc_dr_bad = set()
        anc_da = {}
        anc_da_bad = set()
        for f_va in verified:
            n_fva = matched_all[f_va]
            for off, rtype, _sym_va, addend in f_rels.get(f_va, ()):
                p_disp, = struct.unpack_from("<i", p_tx, f_va - p_tx_va + off)
                p_eff = f_va + off + 4 + p_disp
                n_disp, = struct.unpack_from("<i", tx_bytes, n_fva - tx_va0 + off)
                n_eff = n_fva + off + 4 + n_disp
                if rtype in (9, 41, 42) and addend == -4:
                    op = tx_bytes[n_fva - tx_va0 + off - 2] if off >= 2 else 0
                    if op != 0x8D and p_got_va <= p_eff < p_got_va + p_got_sz:
                        p_tgt = p_rel.get(p_eff)
                        if p_tgt in verified:
                            kind = "elf-got->.text(1B)" if p_tgt in matched_1b_ro else "elf-got->.text(1A)"
                            rec(n_eff, matched_all[p_tgt], kind, tag)
                if rtype in (2, 41, 42):
                    if p_eff in dr_objs and p_eff not in anc_dr_bad:
                        dsz = dr_objs[p_eff]
                        nd = read_node_sec(".data.rel.ro", n_eff, dsz)
                        if nd is not None:
                            pd = p_dr[p_eff - p_dr_va:p_eff - p_dr_va + dsz]
                            rel_offs = {o for o in range(0, dsz, 8) if (p_eff + o) in p_rel}
                            if dsz - 8 * len(rel_offs) >= 8:
                                ok_d = all(nd[o:o + 8] == b"\x00" * 8 for o in rel_offs) and all(
                                    nd[o:o + 8] == pd[o:o + 8] for o in range(0, dsz, 8) if o not in rel_offs
                                )
                                if ok_d:
                                    prev = anc_dr.get(p_eff)
                                    if prev is not None and prev != n_eff:
                                        del anc_dr[p_eff]
                                        anc_dr_bad.add(p_eff)
                                    else:
                                        anc_dr[p_eff] = n_eff
                    # Engine 3: DefaultCallsite in .data via verified 1A callers
                    if has_da and f_va in matched_1a:
                        for delta in (0, 8, 16):
                            p_b = p_eff - delta
                            if p_b in da_dc_objs and p_b not in anc_da_bad:
                                n_b = n_eff - delta
                                nd = read_node_sec(".data", n_b, 24)
                                pd = p_da[p_b - p_da_va:p_b - p_da_va + 24]
                                if nd is not None and nd == pd:
                                    prev = anc_da.get(p_b)
                                    if prev is not None and prev != n_b:
                                        del anc_da[p_b]
                                        anc_da_bad.add(p_b)
                                    else:
                                        anc_da[p_b] = n_b

        for p_dva, n_dva in anc_dr.items():
            dsz = dr_objs[p_dva]
            for o in range(0, dsz, 8):
                p_tgt = p_rel.get(p_dva + o)
                if p_tgt is None:
                    continue
                if p_tgt in verified:
                    kind = "elf-dr->.text(1B)" if p_tgt in matched_1b_ro else "elf-dr->.text(1A)"
                    rec(n_dva + o, matched_all[p_tgt], kind, tag)
                elif p_tgt in anc_dr:
                    rec(n_dva + o, anc_dr[p_tgt], "elf-dr->dr", tag)

        for p_dc, n_dc in anc_da.items():
            p_meta = p_rel.get(p_dc)
            if p_meta in anc_meta_unique:
                n_meta = anc_meta_unique[p_meta]
                rec(n_dc, n_meta, "dc->meta", tag)
                if p_rel.get(p_meta + 64) == p_dc:
                    rec(n_meta + 64, n_dc, "meta->dc", tag)

    # Pass B: Post-ThinLTO .o directories (Engine 1 loc16 candidates)
    for od in obj_dirs:
        if not od.exists():
            continue
        tag = f"obj:{od.name}"
        obj_tags.append(tag)
        for op in sorted(od.rglob("*.o")):
            raw = op.read_bytes()
            if len(raw) < 64 or raw[:6] != b"\x7fELF\x02\x01":
                continue
            secs, _ = parse_elf_sections(raw)
            sym_sec = next((s for s in secs if s[2] == 2), None)
            if not sym_sec:
                continue
            sym_d = raw[sym_sec[4]:sym_sec[4] + sym_sec[5]]
            syms = [struct.unpack_from("<IBBHQQ", sym_d, o) for o in range(0, len(sym_d), 24)]
            rela_by_tgt = {s[7]: raw[s[4]:s[4] + s[5]] for s in secs if s[2] == 4}
            for s in secs:
                idx = s[0]
                if s[5] == 24 and idx in rela_by_tgt:
                    w0, w1, w2 = struct.unpack_from("<QQQ", raw, s[4])
                    if w0 != 0 or not (8 <= w1 <= 256):
                        continue
                    key = (w1, w2 & 0xFFFFFFFF, (w2 >> 32) & 0xFFFFFFFF)
                    if key not in loc16_idx:
                        continue
                    for r_off, r_info, r_add in struct.iter_unpack("<QQq", rela_by_tgt[idx]):
                        if r_off == 0 and (r_info & 0xFFFFFFFF) == 1:
                            sym_i = r_info >> 32
                            if sym_i < len(syms):
                                sh_i = syms[sym_i][3]
                                off_in = syms[sym_i][4] + r_add
                                if 0 < sh_i < len(secs):
                                    ts = secs[sh_i]
                                    if 0 <= off_in and off_in + w1 <= ts[5]:
                                        lit = raw[ts[4] + off_in:ts[4] + off_in + w1]
                                        if lit.endswith(b".rs"):
                                            nf = find_cstr_ro(lit) or find_strict_ro(lit)
                                            if nf:
                                                loc_cands[key].add((lit.decode("utf-8", "replace"), nf, tag))

    # Resolve Engine 1 (loc16 multi-copy)
    loc_norm = {}
    for key, cset in loc_cands.items():
        uniq = {(fs, nf) for fs, nf, _t in cset}
        if len(uniq) == 1:
            fs, nf = next(iter(uniq))
            tag = sorted(t for _f, _n, t in cset)[0]
            loc_norm[key] = (fs, nf, tag)

    loc_file_anc = defaultdict(list)
    loc_crate_anc = defaultdict(list)
    for key, (fs, _nf, _tag) in loc_norm.items():
        hits = loc16_idx[key]
        if len(hits) == 1:
            loc_file_anc[fs].append(hits[0])
            ck = crate_key_from_path(fs)
            if ck:
                loc_crate_anc[ck].append(hits[0])

    for key, (fs, nf, tag) in loc_norm.items():
        hits = loc16_idx[key]
        ck = crate_key_from_path(fs)
        if len(hits) == 2:
            for va in hits:
                if any(abs(va - a) <= 32768 for a in loc_file_anc[fs]) or (
                    ck and any(abs(va - a) <= 8192 for a in loc_crate_anc[ck])
                ):
                    rec(va, nf, "loc16-h2", tag)
        elif 3 <= len(hits) <= 200:
            for va in hits:
                rec(va, nf, "loc16-h3+", tag)

    # Resolve Engine 2 (tracing::Metadata with whole-struct conflict exclusion)
    sig_to_cands = defaultdict(list)
    for v in meta_cands.values():
        sig_to_cands[v[0]].append(v)

    meta_file_anc = defaultdict(list)
    for sig, clist in sig_to_cands.items():
        hits = meta_idx[sig]
        if len(hits) == 1 and len(clist) == 1:
            meta_file_anc[clist[0][1]].append(hits[0])

    nva_claims = defaultdict(list)
    for sig, clist in sig_to_cands.items():
        hits = meta_idx[sig]
        for cand in clist:
            fs = cand[1]
            if len(hits) == 1 and len(clist) == 1:
                chosen = hits
            else:
                chosen = [va for va in hits if any(abs(va - a) <= 16384 for a in meta_file_anc[fs])]
            for va in chosen:
                nva_claims[va].append(cand)

    for va, clist in nva_claims.items():
        if len(clist) != 1:
            continue
        _sig, _fs, n_name, n_tgt, n_mod, n_file, tag = clist[0]
        rec(va + 16, n_name, "meta-name", tag)
        if n_tgt:
            rec(va + 32, n_tgt, "meta-target", tag)
        if n_mod:
            rec(va + 80, n_mod, "meta-mod", tag)
        if n_file:
            rec(va + 96, n_file, "meta-file", tag)

    # Final comparison against Node #115 .rela.dyn (FIRST and ONLY read of .rela.dyn!)
    rel = node_relative_map(target)
    taken = existing_rela_slots()
    rows_out = []
    ok_total = wrong = missing = dup_existing = 0
    by_kind = Counter()
    for slot_va, (target_va, kind, tag) in sorted(preds.items()):
        if slot_va not in rel:
            missing += 1
            continue
        rec_va, node_rec = rel[slot_va]
        want = struct.pack("<QQq", slot_va, 8, target_va)
        if want != node_rec:
            wrong += 1
            continue
        ok_total += 1
        if rec_va in taken:
            dup_existing += 1
            continue
        rows_out.append((rec_va, slot_va, target_va, kind, tag))
        by_kind[kind] += 1

    require(wrong == 0, f"non-zero wrong predictions: {wrong}")
    require(missing == 0, f"non-zero missing slots: {missing}")
    rows_out.sort(key=lambda r: r[0])

    summary = {
        "target_sha256": TARGET,
        "elapsed_s": round(time.time() - t0, 2),
        "total_predictions": len(preds),
        "verified_exact": ok_total,
        "wrong": wrong,
        "missing": missing,
        "conflicted_dropped": len(conflicted),
        "already_covered_by_existing_shards": dup_existing,
        "net_new_records": len(rows_out),
        "net_new_bytes": len(rows_out) * 24,
        "by_kind": dict(by_kind.most_common()),
        "elf_count": len(elf_tags),
        "obj_build_count": len(obj_tags),
    }
    return rows_out, summary


def materialize(target, rows_out):
    rel = node_relative_map(target)
    tsv_lines = ["record_va\tslot_va\ttarget_va\tkind\tbuild"]
    rela_buf = bytearray()
    windows = []
    cur_start = cur_end = cur_off = None
    cur_count = 0

    def flush():
        nonlocal cur_start, cur_end, cur_off, cur_count
        if cur_start is None:
            return
        size = cur_end - cur_start
        chunk = bytes(rela_buf[cur_off:cur_off + size])
        windows.append({
            "id": f"node115-rela-dyn-rust-fwd-w3-{cur_start:x}",
            "target": "node115",
            "component": "foundation",
            "dependency": "vendored-crates",
            "section": ".rela.dyn",
            "address": cur_start,
            "size": size,
            "target_body_sha256": sha(chunk),
            "source_kind": "RELATIVE records forward-predicted from rustc 1.95.0 compiled ThinLTO .o and --emit-relocs ELFs (zero .rela.dyn input)",
            "label": f"{cur_count} RELATIVE records forward-predicted from rustc 1.95.0 builds (Wave 3)",
            "boundary_basis": "Consecutive complete Elf64_Rela records forward-predicted from compiled Rust objects",
            "evidence": f"{PACKET}/relocations.tsv",
            "relocations": None,
            "source": {
                "path": f"{PACKET}/rela.bin",
                "encoding": "binary",
                "offset": cur_off,
                "length": size,
                "body_sha256": sha(chunk),
            },
        })
        cur_start = cur_end = cur_off = None
        cur_count = 0

    for rec_va, slot_va, target_va, kind, tag in rows_out:
        require(slot_va in rel, f"slot {slot_va:#x} missing")
        node_rec_va, node_rec = rel[slot_va]
        require(node_rec_va == rec_va, f"record_va mismatch for slot {slot_va:#x}")
        want = struct.pack("<QQq", slot_va, 8, target_va)
        require(want == node_rec, f"record bytes differ at {rec_va:#x}")
        if cur_start is None or rec_va != cur_end:
            flush()
            cur_start = rec_va
            cur_off = len(rela_buf)
        rela_buf.extend(want)
        cur_end = rec_va + 24
        cur_count += 1
        tsv_lines.append(f"{rec_va:#x}\t{slot_va:#x}\t{target_va:#x}\t{kind}\t{tag}")
    flush()
    return "\n".join(tsv_lines) + "\n", bytes(rela_buf), windows


def check(target):
    lines = (HERE / "relocations.tsv").read_text().splitlines()[1:]
    rows = []
    for line in lines:
        rec_s, slot_s, tgt_s, kind, tag = line.split("\t", 4)
        rows.append((int(rec_s, 16), int(slot_s, 16), int(tgt_s, 16), kind, tag))
    taken = existing_rela_slots()
    for r in rows:
        require(r[0] not in taken, f"overlaps existing shard at {r[0]:#x}")
    _tsv, blob, windows = materialize(target, rows)
    require(blob == (HERE / "rela.bin").read_bytes(), "rela.bin differs")
    shard_doc = json.loads((ROOT / SHARD).read_text())
    require(shard_doc["data_windows"] == windows, "shard differs")
    print(f"CHECK PASS: {len(rows):,d} Rust forward .rela.dyn Wave 3 records ({len(blob):,d} B) across {len(windows):,d} windows verified against node #115")


def self_test(target):
    lines = (HERE / "relocations.tsv").read_text().splitlines()[1:]
    rows = []
    for line in lines:
        rec_s, slot_s, tgt_s, kind, tag = line.split("\t", 4)
        rows.append((int(rec_s, 16), int(slot_s, 16), int(tgt_s, 16), kind, tag))
    materialize(target, rows)
    controls = [
        ("target shifted +1", [(rows[0][0], rows[0][1], rows[0][2] + 1, *rows[0][3:])]),
        ("slot shifted +8", [(rows[0][0], rows[0][1] + 8, rows[0][2], *rows[0][3:])]),
        ("record_va shifted +24", [(rows[0][0] + 24, rows[0][1], rows[0][2], *rows[0][3:])]),
        ("non-existent slot 0xdeadbeef", [(rows[0][0], 0xdeadbeef, rows[0][2], *rows[0][3:])]),
        ("swapped targets", [(rows[0][0], rows[0][1], next(r[2] for r in rows if r[2] != rows[0][2]), *rows[0][3:])]),
    ]
    for name, bad in controls:
        try:
            materialize(target, bad)
        except ValueError as e:
            print(f"rejected: {name}: {e}")
        else:
            raise AssertionError(f"control NOT rejected: {name}")
    print(f"self-test passed: {len(controls)} corruptions rejected, uncorrupted control accepted")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan-objs", nargs="*", default=[], type=Path)
    ap.add_argument("--scan-elfs", nargs="*", default=[], type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    target = load_node()
    if args.scan_objs or args.scan_elfs:
        rows, summary = scan_builds(target, args.scan_objs, args.scan_elfs)
        tsv, blob, windows = materialize(target, rows)
        summary["windows"] = len(windows)
        summary["rela_bin_sha256"] = sha(blob)
        (HERE / "relocations.tsv").write_text(tsv)
        (HERE / "rela.bin").write_bytes(blob)
        (HERE / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        shard_doc = {"schema_version": 1, "windows": [], "data_windows": windows}
        (ROOT / SHARD).write_text(json.dumps(shard_doc, indent=2) + "\n")
        print(json.dumps(summary, indent=2))
    elif args.check:
        check(target)
    elif args.self_test:
        self_test(target)
    else:
        ap.print_help()
        sys.exit(2)


if __name__ == "__main__":
    main()
