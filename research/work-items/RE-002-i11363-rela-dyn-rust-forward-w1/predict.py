#!/usr/bin/env python3
"""RE-002 #11363: Forward-predicted Rust .rela.dyn R_X86_64_RELATIVE records (Wave 1).

MIT. Predicts R_X86_64_RELATIVE records (slot_va, 8, target_va) strictly forward from freshly
compiled rustc 1.95.0 .o and .rlib objects (ZERO .rela.dyn input before final comparison):

  1. Match compiled .text* functions uniquely (non_reloc >= 12 B, single exact FDE match)
     against Node #115 .text FDEs; propagate local PLT32/PC32 callees verified at their
     call-site disp32 target (never adding multi-copy symbols to the global table).
  2. Predict .got -> .text/.data.rel.ro/.data records from unrelaxed GOTPCREL/GOTPCRELX/
     REX_GOTPCRELX operands in matched .text functions.
  3. Anchor compiled .data.rel.ro* and .data* sections D via matched .text PC32 operands,
     requiring >= 8 non-relocated bytes that match Node #115 byte-for-byte.
  4. Predict every R_X86_64_64 slot inside anchored D whose target is:
     (a) a matched .text function,
     (b) another code-anchored .data.rel.ro/.data section, or
     (c) a compiled .rodata literal (fat-pointer slice >= 6 B or section slice >= 8 B)
         occurring EXACTLY ONCE in Node #115 .rodata.

.rela.dyn is never read until the final comparison step.

  predict.py --scan DIR [DIR ...]   scan compiled target dirs and write outputs + shard
  predict.py --check                recompute rela.bin from relocations.tsv and verify against #115
  predict.py --self-test            corruption controls (5 mutations rejected)
"""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = "research/work-items/" + HERE.name
SHARD = "research/data-windows/i11363-rela-dyn-rust-forward-w1.json"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def cstr(buf, off):
    end = buf.index(0, off)
    return buf[off:end].decode("utf-8", "replace")


def ar_objects(raw):
    if raw[:8] != b"!<arch>\n":
        return
    pos = 8
    while pos + 60 <= len(raw):
        hdr = raw[pos:pos + 60]
        pos += 60
        sz = int(hdr[48:58])
        key = hdr[:16].strip()
        body = raw[pos:pos + sz]
        if key != b"//" and len(body) >= 64 and body[:6] == b"\x7fELF\x02\x01":
            yield body
        pos += sz + (sz & 1)


class Obj:
    __slots__ = ("raw", "sec", "names", "rels", "syms")

    def __init__(self, raw):
        self.raw = raw
        shoff, = struct.unpack_from("<Q", raw, 40)
        shent, shnum, shstr = struct.unpack_from("<HHH", raw, 58)
        if shnum == 0 or shstr == 0xffff:
            s0 = struct.unpack_from("<IIQQQQIIQQ", raw, shoff)
            if shnum == 0:
                shnum = s0[5]
            if shstr == 0xffff:
                shstr = s0[6]
        self.sec = list(struct.iter_unpack("<IIQQQQIIQQ", raw[shoff:shoff + shnum * shent]))
        shs = self.data(shstr) if shstr < len(self.sec) else b""
        self.names = [cstr(shs, s[0]) if shs else "" for s in self.sec]
        self.rels = {s[7]: i for i, s in enumerate(self.sec) if s[1] == 4}
        sym_i = next((i for i, s in enumerate(self.sec) if s[1] == 2), None)
        xsh_i = next((i for i, s in enumerate(self.sec) if s[1] == 18), None)
        xsh = list(struct.iter_unpack("<I", self.data(xsh_i))) if xsh_i is not None else None
        self.syms = []
        if sym_i is not None:
            st = self.data(self.sec[sym_i][6])
            for idx, (nm, info, _, shndx, val, sz) in enumerate(struct.iter_unpack("<IBBHQQ", self.data(sym_i))):
                if shndx == 0xffff and xsh is not None:
                    shndx = xsh[idx][0]
                self.syms.append((cstr(st, nm), info, shndx, val, sz))

    def data(self, i):
        s = self.sec[i]
        return self.raw[s[4]:s[4] + s[5]]

    def relocs(self, i):
        ri = self.rels.get(i)
        if ri is None:
            return []
        return [(off, info & 0xffffffff, info >> 32, add)
                for off, info, add in struct.iter_unpack("<QQq", self.data(ri))]


def masked_spans(sz, relocs):
    mask = []
    for off, rtype, _si, _add in relocs:
        if rtype in (2, 4, 9, 41, 42):
            mask.append((off, off + 4))
        elif rtype in (1, 10, 11):
            mask.append((off, off + (8 if rtype == 1 else 4)))
        else:
            return None, 0
    mask.sort()
    spans, cur, non_reloc = [], 0, 0
    for a, b in mask:
        if a > cur:
            spans.append((cur, a))
            non_reloc += a - cur
        if b > cur:
            cur = b
    if cur < sz:
        spans.append((cur, sz))
        non_reloc += sz - cur
    return spans, non_reloc


def load_node():
    target = unwind.load_target()
    require(sha(target.data) == TARGET, "target digest")
    return target


def existing_rela_slots():
    reg = json.loads((ROOT / "research/data-windows.json").read_text())
    taken = set()
    for shard in reg.get("shards", []):
        sp = shard if isinstance(shard, str) else shard["path"]
        if sp == SHARD:
            continue
        for w in json.loads((ROOT / sp).read_text()).get("data_windows", []):
            if w.get("target") == "node115" and w.get("section") == ".rela.dyn":
                for a in range(w["address"], w["address"] + w["size"], 24):
                    taken.add(a)
    return taken


def node_relative_map(target):
    rela_sec = target.secs[".rela.dyn"]
    blob = target.data[rela_sec["offset"]:rela_sec["offset"] + rela_sec["size"]]
    out = {}
    for i, (slot, info, _add) in enumerate(struct.iter_unpack("<QQq", blob)):
        if info == 8:
            out[slot] = (rela_sec["address"] + 24 * i, blob[24 * i:24 * i + 24])
    return out


def scan_builds(target, dirs):
    t0 = time.time()
    node = target.data
    secs = target.secs
    tx_sec, ro_sec, dr_sec, da_sec, got_sec = (
        secs[".text"], secs[".rodata"], secs[".data.rel.ro"], secs[".data"], secs[".got"]
    )
    tx_va0, tx_bytes = tx_sec["address"], node[tx_sec["offset"]:tx_sec["offset"] + tx_sec["size"]]
    ro_va0, ro_bytes = ro_sec["address"], node[ro_sec["offset"]:ro_sec["offset"] + ro_sec["size"]]
    dr_va0, dr_bytes = dr_sec["address"], node[dr_sec["offset"]:dr_sec["offset"] + dr_sec["size"]]
    da_va0, da_bytes = da_sec["address"], node[da_sec["offset"]:da_sec["offset"] + da_sec["size"]]
    got_lo, got_hi = got_sec["address"], got_sec["address"] + got_sec["size"]

    fdes_by_size = defaultdict(list)
    fde_end = {}
    for st, info in target.fdes.items():
        en = info["end"] if isinstance(info, dict) else info.end
        fde_end[st] = en
        fdes_by_size[en - st].append((st, tx_bytes[st - tx_va0:en - tx_va0]))

    # Pre-cache sysroot core/alloc/std objects once
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    sys_objs = []
    for pat in ("libcore-*.rlib", "liballoc-*.rlib", "libstd-*.rlib"):
        for p in sorted((Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/lib").glob(pat)):
            for raw in ar_objects(p.read_bytes()):
                sys_objs.append(Obj(raw))
    print(f"Indexed {len(fde_end):,d} FDEs + {len(sys_objs)} sysroot objs in {time.time()-t0:.1f}s", flush=True)

    def body_matches_at(code, relocs, st):
        en = fde_end.get(st)
        if en is None or en - st != len(code):
            return False
        spans, non_reloc = masked_spans(len(code), relocs)
        if spans is None or non_reloc < 8:
            return False
        nbytes = tx_bytes[st - tx_va0:en - tx_va0]
        return all(code[a:b] == nbytes[a:b] for a, b in spans)

    def match_unique_text(code, relocs):
        sz = len(code)
        cands = fdes_by_size.get(sz)
        if not cands:
            return None
        spans, non_reloc = masked_spans(sz, relocs)
        if spans is None or non_reloc < 12:
            return None
        hits = []
        for st, nbytes in cands:
            if all(code[a:b] == nbytes[a:b] for a, b in spans):
                hits.append(st)
                if len(hits) > 1:
                    return None
        return hits[0] if len(hits) == 1 else None

    def read_node_sec(grp, va, sz):
        if grp == ".data.rel.ro":
            if dr_va0 <= va and va + sz <= dr_va0 + len(dr_bytes):
                return dr_bytes[va - dr_va0:va - dr_va0 + sz]
        elif grp == ".data":
            if da_va0 <= va and va + sz <= da_va0 + len(da_bytes):
                return da_bytes[va - da_va0:va - da_va0 + sz]
        return None

    # Cache unique .rodata literal lookup across all builds
    ro_unique_cache = {}
    def find_unique_rodata(lit):
        res = ro_unique_cache.get(lit)
        if res is not None:
            return res if res != -1 else None
        i1 = ro_bytes.find(lit)
        if i1 >= 0 and ro_bytes.find(lit, i1 + 1) < 0:
            va = ro_va0 + i1
            ro_unique_cache[lit] = va
            return va
        ro_unique_cache[lit] = -1
        return None

    # Match sysroot objects ONCE!
    sys_matched_text = {}
    sys_sym_to_text = {}
    sys_ambig = set()
    for oi, obj in enumerate(sys_objs):
        for si, nm in enumerate(obj.names):
            if (nm == ".text" or nm.startswith(".text.")) and obj.sec[si][1] == 1 and obj.sec[si][5] >= 12:
                va = match_unique_text(obj.data(si), obj.relocs(si))
                if va is not None:
                    sys_matched_text[oi, si] = va
        for snm, sinfo, shndx, sval, _ssz in obj.syms:
            if (oi, shndx) in sys_matched_text and (sinfo >> 4) in (1, 2) and snm:
                v = sys_matched_text[oi, shndx] + sval
                if snm in sys_sym_to_text and sys_sym_to_text[snm] != v:
                    sys_ambig.add(snm)
                else:
                    sys_sym_to_text[snm] = v
    for snm in sys_ambig:
        sys_sym_to_text.pop(snm, None)
    print(f"Sysroot unique .text matches: {len(sys_matched_text):,d} ({len(sys_sym_to_text):,d} global syms) in {time.time()-t0:.1f}s", flush=True)

    all_preds = {}  # slot_va -> (target_va, kind, build_tag)
    conflicted_slots = set()
    per_build_stats = {}

    def record_pred(slot_va, tva, kind, tag):
        if slot_va in conflicted_slots:
            return
        prev = all_preds.get(slot_va)
        if prev is None:
            all_preds[slot_va] = (tva, kind, tag)
        elif prev[0] != tva:
            del all_preds[slot_va]
            conflicted_slots.add(slot_va)

    for bdir in dirs:
        bt0 = time.time()
        tag = bdir.name
        objs = list(sys_objs)
        seen_digests = set()
        for p in sorted(bdir.rglob("*.o")):
            if "build-script-" in p.name or "/build/" in p.as_posix():
                continue
            raw = p.read_bytes()
            if len(raw) >= 64 and raw[:6] == b"\x7fELF\x02\x01":
                h = hashlib.blake2b(raw, digest_size=16).digest()
                if h not in seen_digests:
                    seen_digests.add(h)
                    objs.append(Obj(raw))
        for p in sorted(bdir.rglob("*.rlib")):
            if "/build/" in p.as_posix():
                continue
            for raw in ar_objects(p.read_bytes()):
                h = hashlib.blake2b(raw, digest_size=16).digest()
                if h not in seen_digests:
                    seen_digests.add(h)
                    objs.append(Obj(raw))

        matched_text = dict(sys_matched_text)
        sym_to_text = dict(sys_sym_to_text)
        ambig_syms = set(sys_ambig)
        sym_data_defs = {}

        for oi in range(len(sys_objs), len(objs)):
            obj = objs[oi]
            for si, nm in enumerate(obj.names):
                if (nm == ".text" or nm.startswith(".text.")) and obj.sec[si][1] == 1 and obj.sec[si][5] >= 12:
                    va = match_unique_text(obj.data(si), obj.relocs(si))
                    if va is not None:
                        matched_text[oi, si] = va
            for snm, sinfo, shndx, sval, _ssz in obj.syms:
                if not snm or shndx == 0 or shndx >= len(obj.names):
                    continue
                if (sinfo >> 4) not in (1, 2):
                    continue
                if (oi, shndx) in matched_text:
                    v = matched_text[oi, shndx] + sval
                    if snm in sym_to_text and sym_to_text[snm] != v:
                        ambig_syms.add(snm)
                    else:
                        sym_to_text[snm] = v
                else:
                    tnm = obj.names[shndx]
                    if tnm == ".data.rel.ro" or tnm.startswith(".data.rel.ro.") or tnm == ".data" or tnm.startswith(".data."):
                        sym_data_defs[snm] = (oi, shndx, sval)
        for snm in ambig_syms:
            sym_to_text.pop(snm, None)

        # Local-only 2-round PLT32/PC32 callee propagation (strictly within same .o, NEVER polluting global sym_to_text!)
        for _rnd in range(2):
            added = 0
            for (oi, si), func_va in list(matched_text.items()):
                obj = objs[oi]
                for off, rtype, sym_i, addend in obj.relocs(si):
                    if rtype not in (2, 4):
                        continue
                    _snm, _sinfo, shndx, sval, _ssz = obj.syms[sym_i]
                    if shndx == 0 or shndx >= len(obj.names) or sval != 0 or (oi, shndx) in matched_text:
                        continue
                    tnm = obj.names[shndx]
                    if not (tnm == ".text" or tnm.startswith(".text.")):
                        continue
                    disp, = struct.unpack_from("<i", tx_bytes, func_va - tx_va0 + off)
                    callee_va = func_va + off + disp - addend
                    if callee_va in fde_end and body_matches_at(obj.data(shndx), obj.relocs(shndx), callee_va):
                        matched_text[oi, shndx] = callee_va
                        added += 1
            if added == 0:
                break

        # Step 2 + 3: .got->.text and code-operand anchoring of .data.rel.ro / .data
        anchored_data = {}
        anchored_conflicts = set()
        before_preds = len(all_preds)

        # Count how many compiled PLT32 callees of each matched function F verify at their exact disp32 target
        verified_caller = set()
        for (oi, si), func_va in matched_text.items():
            obj = objs[oi]
            ok_callees = 0
            bad_callees = 0
            for off, rtype, sym_i, addend in obj.relocs(si):
                if rtype != 4:
                    continue
                snm, _sinfo, shndx, sval, _ssz = obj.syms[sym_i]
                disp, = struct.unpack_from("<i", tx_bytes, func_va - tx_va0 + off)
                cva = func_va + off + disp - addend
                want_cva = None
                if shndx != 0 and (oi, shndx) in matched_text:
                    want_cva = matched_text[oi, shndx] + sval
                elif snm in sym_to_text:
                    want_cva = sym_to_text[snm]
                if want_cva is not None:
                    if want_cva == cva:
                        ok_callees += 1
                    else:
                        bad_callees += 1
            if bad_callees == 0 and (ok_callees >= 1 or len(obj.relocs(si)) <= 2):
                verified_caller.add((oi, si))

        for (oi, si), func_va in matched_text.items():
            obj = objs[oi]
            for off, rtype, sym_i, addend in obj.relocs(si):
                snm, _sinfo, shndx, sval, _ssz = obj.syms[sym_i]
                disp, = struct.unpack_from("<i", tx_bytes, func_va - tx_va0 + off)
                target_addr = func_va + off + disp - addend
                if rtype in (9, 41, 42) and addend == -4 and (oi, si) in verified_caller:
                    op = tx_bytes[func_va - tx_va0 + off - 2 : func_va - tx_va0 + off]
                    if got_lo <= target_addr < got_hi and target_addr % 8 == 0 and (op[0] in (0x8b, 0xff) or op[1] in (0x15, 0x25)):
                        tva = None
                        if shndx != 0 and (oi, shndx) in matched_text:
                            tva = matched_text[oi, shndx] + sval
                        elif snm in sym_to_text:
                            tva = sym_to_text[snm]
                        if tva is not None:
                            record_pred(target_addr, tva, ".got->.text", tag)
                elif rtype == 2:
                    d_key = None
                    d_sval = sval
                    if shndx != 0 and shndx < len(obj.names):
                        tnm = obj.names[shndx]
                        if tnm == ".data.rel.ro" or tnm.startswith(".data.rel.ro."):
                            d_key = (oi, shndx, ".data.rel.ro")
                        elif tnm == ".data" or tnm.startswith(".data."):
                            d_key = (oi, shndx, ".data")
                    elif snm in sym_data_defs:
                        doi, dsh, dsval = sym_data_defs[snm]
                        tnm = objs[doi].names[dsh]
                        grp = ".data.rel.ro" if tnm.startswith(".data.rel.ro") else ".data"
                        d_key = (doi, dsh, grp)
                        d_sval = dsval
                    if d_key is not None:
                        doi, dsh, grp = d_key
                        if (doi, dsh) in anchored_conflicts:
                            continue
                        d_obj = objs[doi]
                        d_va = target_addr - d_sval
                        d_data = d_obj.data(dsh)
                        n_data = read_node_sec(grp, d_va, len(d_data))
                        if n_data is not None:
                            d_rels = d_obj.relocs(dsh)
                            rel_mask = bytearray(len(d_data))
                            ok_rels = True
                            for roff, rty, _rsi, _ra in d_rels:
                                if rty != 1 or roff + 8 > len(d_data):
                                    ok_rels = False
                                    break
                                rel_mask[roff:roff + 8] = b"\1" * 8
                            if ok_rels:
                                non_rel = len(d_data) - sum(rel_mask)
                                if non_rel >= 8 and all(d_data[k] == n_data[k] for k in range(len(d_data)) if not rel_mask[k]):
                                    prev_a = anchored_data.get((doi, dsh))
                                    if prev_a is not None and prev_a[0] != d_va:
                                        del anchored_data[doi, dsh]
                                        anchored_conflicts.add((doi, dsh))
                                    else:
                                        anchored_data[doi, dsh] = (d_va, grp)

        # Build unambiguous global symbol -> anchored data VA
        sym_to_data_va = {}
        data_ambig = set()
        for snm, (doi, dsh, dsval) in sym_data_defs.items():
            if (doi, dsh) in anchored_data:
                v = (anchored_data[doi, dsh][0] + dsval, anchored_data[doi, dsh][1])
                if snm in sym_to_data_va and sym_to_data_va[snm][0] != v[0]:
                    data_ambig.add(snm)
                else:
                    sym_to_data_va[snm] = v
        for snm in data_ambig:
            sym_to_data_va.pop(snm, None)

        # Also check .got -> anchored data!
        for (oi, si), func_va in matched_text.items():
            obj = objs[oi]
            for off, rtype, sym_i, addend in obj.relocs(si):
                if rtype not in (9, 41, 42):
                    continue
                snm, _sinfo, shndx, sval, _ssz = obj.syms[sym_i]
                disp, = struct.unpack_from("<i", tx_bytes, func_va - tx_va0 + off)
                slot_va = func_va + off + disp - addend
                if not (got_lo <= slot_va < got_hi and slot_va % 8 == 0):
                    continue
                if shndx != 0 and (oi, shndx) in anchored_data:
                    d_va, grp = anchored_data[oi, shndx]
                    record_pred(slot_va, d_va + sval, f".got->{grp}", tag)
                elif snm in sym_to_data_va:
                    d_va, grp = sym_to_data_va[snm]
                    record_pred(slot_va, d_va, f".got->{grp}", tag)

        # Step 4: R_X86_64_64 slots inside anchored .data.rel.ro / .data
        for (doi, dsh), (d_va, grp) in anchored_data.items():
            d_obj = objs[doi]
            d_data = d_obj.data(dsh)
            d_rels = d_obj.relocs(dsh)
            rel_offs = {roff for roff, _, _, _ in d_rels}
            if ".data.rel.ro._Z" in d_obj.names[dsh]:
                continue
            for roff, rty, rsym_i, radd in d_rels:
                if rty != 1:
                    continue
                slot_va = d_va + roff
                snm, _sinfo, shndx, sval, _ssz = d_obj.syms[rsym_i]
                tva = None
                kind = None
                if shndx != 0 and (doi, shndx) in matched_text:
                    tva = matched_text[doi, shndx] + sval + radd
                    kind = f"{grp}->.text"
                elif snm in sym_to_text:
                    tva = sym_to_text[snm] + radd
                    kind = f"{grp}->.text"
                elif shndx != 0 and (doi, shndx) in anchored_data:
                    tva = anchored_data[doi, shndx][0] + sval + radd
                    kind = f"{grp}->{anchored_data[doi, shndx][1]}"
                elif snm in sym_to_data_va:
                    tva = sym_to_data_va[snm][0] + radd
                    kind = f"{grp}->{sym_to_data_va[snm][1]}"
                elif shndx != 0 and shndx < len(d_obj.names) and (
                    d_obj.names[shndx] == ".rodata" or d_obj.names[shndx].startswith(".rodata.")
                ):
                    rdata = d_obj.data(shndx)
                    pos = sval + radd
                    if 0 <= pos < len(rdata):
                        lit = None
                        if roff + 16 <= len(d_data) and (roff + 8) not in rel_offs:
                            L, = struct.unpack_from("<Q", d_data, roff + 8)
                            if 6 <= L <= len(rdata) - pos:
                                lit = rdata[pos:pos + L]
                        if lit is None and len(rdata) - pos >= 8:
                            lit = rdata[pos:]
                        if lit is not None:
                            u_va = find_unique_rodata(lit)
                            if u_va is not None:
                                tva = u_va
                                kind = f"{grp}->.rodata"
                if tva is not None:
                    record_pred(slot_va, tva, kind, tag)

        added_here = len(all_preds) - before_preds
        per_build_stats[tag] = {
            "objs": len(objs) - len(sys_objs),
            "matched_text": len(matched_text),
            "anchored_data": len(anchored_data),
            "new_preds": added_here,
            "seconds": round(time.time() - bt0, 1),
        }
        print(f"  [{tag}] objs={len(objs)-len(sys_objs)} text={len(matched_text):,d} data={len(anchored_data):,d} +{added_here:,d} preds ({time.time()-bt0:.1f}s) | CUM={len(all_preds):,d}", flush=True)

    # NOW and ONLY now read .rela.dyn to grade and materialize!
    rel = node_relative_map(target)
    taken = existing_rela_slots()
    rows_out = []
    exact_by_kind = defaultdict(int)
    wrong = []
    already = 0
    for slot_va, (tva, kind, tag) in sorted(all_preds.items()):
        if slot_va not in rel:
            wrong.append((hex(slot_va), hex(tva), kind, tag, "missing"))
            continue
        rec_va, node_rec = rel[slot_va]
        if rec_va in taken:
            already += 1
            continue
        want = struct.pack("<QQq", slot_va, 8, tva)
        if want == node_rec:
            rows_out.append((rec_va, slot_va, tva, kind, tag))
            exact_by_kind[kind] += 1
        else:
            wrong.append((hex(slot_va), hex(tva), kind, tag, "mismatch"))

    rows_out.sort(key=lambda r: r[0])
    print(f"\n=== SCAN TOTAL ({time.time()-t0:.1f}s): EXACT NEW={len(rows_out):,d} ({len(rows_out)*24:,d} B), WRONG={len(wrong)}, ALREADY={already}, CONFLICTS={len(conflicted_slots)} ===", flush=True)
    print("  by_kind:", dict(exact_by_kind), flush=True)
    if wrong:
        print("  WRONG SAMPLES:", wrong[:15], flush=True)
    require(len(wrong) == 0, f"non-zero wrong predictions: {len(wrong)} (sample: {wrong[:5]})")
    return rows_out, {
        "target_sha256": TARGET,
        "total_records": len(rows_out),
        "total_bytes": len(rows_out) * 24,
        "by_kind": dict(sorted(exact_by_kind.items())),
        "skipped_already_covered": already,
        "skipped_conflicts": len(conflicted_slots),
        "builds": per_build_stats,
    }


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
            "id": f"node115-rela-dyn-rust-fwd-w1-{cur_start:x}",
            "target": "node115",
            "component": "foundation",
            "dependency": "vendored-crates",
            "section": ".rela.dyn",
            "address": cur_start,
            "size": size,
            "target_body_sha256": sha(chunk),
            "source_kind": "RELATIVE records forward-predicted from rustc 1.95.0 compiled .o/.rlib code operands and unique .text/.rodata matches (zero .rela.dyn input)",
            "label": f"{cur_count} RELATIVE records forward-predicted from rustc 1.95.0 builds (Wave 1)",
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
    print(f"CHECK PASS: {len(rows):,d} Rust forward .rela.dyn records ({len(blob):,d} B) across {len(windows):,d} windows verified against node #115")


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
    ap.add_argument("--scan", nargs="+", type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    target = load_node()
    if args.scan:
        rows, summary = scan_builds(target, args.scan)
        tsv, blob, windows = materialize(target, rows)
        summary["windows"] = len(windows)
        (HERE / "relocations.tsv").write_text(tsv)
        (HERE / "rela.bin").write_bytes(blob)
        (HERE / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        shard_doc = {"schema_version": 1, "windows": [], "data_windows": windows}
        (ROOT / SHARD).write_text(json.dumps(shard_doc, indent=2, sort_keys=True) + "\n")
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif args.check:
        check(target)
    elif args.self_test:
        self_test(target)
    else:
        ap.print_help()
        sys.exit(2)


if __name__ == "__main__":
    main()
