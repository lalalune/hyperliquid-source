#!/usr/bin/env python3
"""RE-002 #11363: Forward-predicted Rust .rela.dyn R_X86_64_RELATIVE records (Wave 2).

MIT. Predicts R_X86_64_RELATIVE records (slot_va, 8, target_va) strictly forward from freshly
compiled rustc 1.95.0 post-ThinLTO .o files and optimized --emit-relocs probe ELFs
(ZERO Node #115 .rela.dyn input before final comparison):

  1. Code-anchored Engine (post-ThinLTO .o + sysroot):
     - Match compiled .text* functions uniquely (non_reloc >= 12 B, linker-relaxation masks
       for GOTPCRELX/REX_GOTPCRELX/GOTTPOFF/TLSGD/TLSLD, single exact FDE match).
     - Verify callers via PLT32 callees and >= 8 B .rodata PC32 references (zero contradictions).
     - Predict .got -> .text (unrelaxed mov/call/jmp opcode, verified unique target).
     - Anchor compiled .data.rel.ro/.data/.rodata via verified caller PC32 and relaxed
       GOTPCRELX lea operands, then resolve R_X86_64_64 slots to verified .text, anchored
       data, or unique .rodata (including NUL-terminated .rodata.str1.1).
  2. Direct Content-Unique .data.rel.ro Engine (post-ThinLTO .o & optimized linked ELFs):
     - Anchor high-entropy .data.rel.ro structs (>= 4 non-reloc 8B words, >= 3 nonzero,
       >= 2 distinct nonzero words) uniquely in Node #115 .data.rel.ro (single aligned match
       with zeroed reloc slots) and resolve .rodata slices & anchored .data.rel.ro links.
     - Anchor 24-byte core::panic::Location structs via unique (len, line, col) match +
       same-file (+/-32 KB) / same-crate (+/-16 KB) .data.rel.ro spatial locality filter,
       and resolve file pointers via unique .rodata / NUL-terminated .rodata.str1.1.

Node #115 .rela.dyn is never read until the final grading and materialization step.

  predict.py --scan-objs DIR... --scan-elfs ELF...  scan builds and write outputs + shard
  predict.py --check                                verify rela.bin, shard, and non-overlap
  predict.py --self-test                            run 5 fail-closed corruption controls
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
SHARD = "research/data-windows/i11363-rela-dyn-rust-forward-w2.json"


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


def parse_elf_sections(raw):
    shoff, = struct.unpack_from("<Q", raw, 40)
    shent, shnum, shstr = struct.unpack_from("<HHH", raw, 58)
    secs = list(struct.iter_unpack("<IIQQQQIIQQ", raw[shoff:shoff + shnum * shent]))
    shstr_off = secs[shstr][4]
    by_name = {}
    for i, s in enumerate(secs):
        end = raw.index(0, shstr_off + s[0])
        nm = raw[shstr_off + s[0]:end].decode("utf-8", "replace")
        by_name[nm] = (i, s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[9])
    return secs, by_name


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


def reloc_mask_ranges(sz, relocs):
    mask = []
    for off, rtype, _si, _add in relocs:
        if rtype in (41, 42):
            mask.append((max(0, off - 2), min(sz, off + 4)))
        elif rtype == 22:
            mask.append((max(0, off - 3), min(sz, off + 4)))
        elif rtype in (19, 20):
            mask.append((max(0, off - 4), min(sz, off + 12)))
        elif rtype in (2, 4, 9, 10, 11, 21, 23):
            mask.append((off, min(sz, off + 4)))
        elif rtype in (1, 24, 25):
            mask.append((off, min(sz, off + 8)))
        else:
            return None, 0
    if not mask:
        return (), sz
    mask.sort()
    merged = []
    cs, ce = mask[0]
    for a, b in mask[1:]:
        if a <= ce:
            if b > ce:
                ce = b
        else:
            merged.append((cs, ce))
            cs, ce = a, b
    merged.append((cs, ce))
    return tuple(merged), sz - sum(b - a for a, b in merged)


def mask_body(body, ranges):
    if not ranges:
        return body
    buf = bytearray(body)
    for lo, hi in ranges:
        buf[lo:hi] = bytes(hi - lo)
    return bytes(buf)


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


def crate_key_from_path(fs):
    for marker in ("/z_vendor/", "/library/", "/rust/deps/", "/z_forks/"):
        if marker in fs:
            return marker + fs.split(marker, 1)[1].split("/", 1)[0]
    return fs


def scan_builds(target, obj_dirs, elf_paths):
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
    for st, info in target.fdes.items():
        en = info["end"] if isinstance(info, dict) else info.end
        fdes_by_size[en - st].append((st, tx_bytes[st - tx_va0:en - tx_va0]))

    word8 = defaultdict(list)
    for off in range(0, len(dr_bytes) - 7, 8):
        w = dr_bytes[off:off + 8]
        if w != b"\x00" * 8:
            word8[w].append(off)
    loc16 = defaultdict(list)
    for off in range(8, len(dr_bytes) - 15, 8):
        if dr_bytes[off - 8:off] == b"\x00" * 8:
            w = dr_bytes[off:off + 16]
            if w != b"\x00" * 16:
                loc16[w].append(off - 8)

    pair_cache = {}

    def get_pairs(code, ranges):
        key = (len(code), ranges)
        tbl = pair_cache.get(key)
        if tbl is None:
            tbl = defaultdict(list)
            for st, nb in fdes_by_size.get(len(code), ()):
                tbl[mask_body(nb, ranges)].append(st)
            pair_cache[key] = tbl
        return tbl.get(mask_body(code, ranges), ())

    def read_node_sec(grp, va, sz):
        if grp == ".data.rel.ro":
            if dr_va0 <= va and va + sz <= dr_va0 + len(dr_bytes):
                return dr_bytes[va - dr_va0:va - dr_va0 + sz]
        elif grp == ".data":
            if da_va0 <= va and va + sz <= da_va0 + len(da_bytes):
                return da_bytes[va - da_va0:va - da_va0 + sz]
        elif grp == ".rodata":
            if ro_va0 <= va and va + sz <= ro_va0 + len(ro_bytes):
                return ro_bytes[va - ro_va0:va - ro_va0 + sz]
        return None

    ro_cache = {}

    def find_unique_ro(lit):
        r = ro_cache.get(lit)
        if r is not None:
            return r if r != -1 else None
        i1 = ro_bytes.find(lit)
        if i1 >= 0 and ro_bytes.find(lit, i1 + 1) < 0:
            ro_cache[lit] = ro_va0 + i1
            return ro_va0 + i1
        ro_cache[lit] = -1
        return None

    def find_unique_ro_str(rdata, rpos, L, check_nul=True):
        lit = rdata[rpos:rpos + L]
        if lit.startswith(b"\x00"):
            return None
        va = find_unique_ro(lit)
        if va is not None:
            return va
        if check_nul and rpos + L < len(rdata) and rdata[rpos + L] == 0:
            u = find_unique_ro(b"\x00" + lit + b"\x00")
            if u is not None:
                return u + 1
            if lit.endswith(b".rs"):
                return find_unique_ro(lit + b"\x00")
        return None

    # Sysroot verified symbols
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    sys_objs = []
    for pat in ("libcore-*.rlib", "liballoc-*.rlib", "libstd-*.rlib"):
        for p in sorted((Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/lib").glob(pat)):
            for raw in ar_objects(p.read_bytes()):
                sys_objs.append(Obj(raw))
    sys_matched_text = {}
    sys_sym_raw = {}
    sys_ambig = set()
    for oi, obj in enumerate(sys_objs):
        for si, nm in enumerate(obj.names):
            if (nm == ".text" or nm.startswith(".text.")) and obj.sec[si][1] == 1 and obj.sec[si][5] >= 12:
                ranges, nr = reloc_mask_ranges(obj.sec[si][5], obj.relocs(si))
                if ranges is not None and nr >= 12:
                    hits = get_pairs(obj.data(si), ranges)
                    if len(hits) == 1:
                        sys_matched_text[oi, si] = hits[0]
        for snm, sinfo, shndx, sval, _ in obj.syms:
            if (oi, shndx) in sys_matched_text and (sinfo >> 4) in (1, 2) and snm:
                v = sys_matched_text[oi, shndx] + sval
                if snm in sys_sym_raw and sys_sym_raw[snm] != v:
                    sys_ambig.add(snm)
                else:
                    sys_sym_raw[snm] = v
    for snm in sys_ambig:
        sys_sym_raw.pop(snm, None)
    sys_sym_to_text = {}
    for (oi, si), fva in sys_matched_text.items():
        obj = sys_objs[oi]
        ok_c = bad_c = ok_r = bad_r = 0
        for off, rtype, sym_i, addend in obj.relocs(si):
            snm, _, shndx, sval, _ = obj.syms[sym_i]
            if rtype == 4:
                disp, = struct.unpack_from("<i", tx_bytes, fva - tx_va0 + off)
                cva = fva + off + disp - addend
                want = sys_matched_text[oi, shndx] + sval if (shndx != 0 and (oi, shndx) in sys_matched_text) else sys_sym_raw.get(snm)
                if want is not None:
                    if want == cva:
                        ok_c += 1
                    else:
                        bad_c += 1
            elif rtype == 2 and shndx != 0 and shndx < len(obj.names) and (obj.names[shndx] == ".rodata" or obj.names[shndx].startswith(".rodata.")):
                rdata = obj.data(shndx)
                pos = sval + addend + 4
                if 0 <= pos < len(rdata):
                    rem = rdata[pos:pos + 32]
                    if (obj.sec[shndx][2] & 0x30) == 0x30 and b"\x00" in rem:
                        rem = rem[:rem.index(b"\x00") + 1]
                    if len(rem) >= 8:
                        disp, = struct.unpack_from("<i", tx_bytes, fva - tx_va0 + off)
                        if read_node_sec(".rodata", fva + off + 4 + disp, len(rem)) == rem:
                            ok_r += 1
                        else:
                            bad_r += 1
        if bad_c == 0 and bad_r == 0 and (ok_c >= 1 or ok_r >= 1):
            for snm, sinfo, shndx, sval, _ in obj.syms:
                if shndx == si and (sinfo >> 4) in (1, 2) and snm and snm in sys_sym_raw:
                    sys_sym_to_text[snm] = sys_sym_raw[snm]

    all_preds = {}
    conflicted = set()
    loc_cands = []
    per_build = {}

    def record_pred(slot_va, tva, kind, tag):
        if slot_va in conflicted:
            return
        prev = all_preds.get(slot_va)
        if prev is None:
            all_preds[slot_va] = (tva, kind, tag)
        elif prev[0] != tva:
            del all_preds[slot_va]
            conflicted.add(slot_va)

    # 1. Linked --emit-relocs optimized ELFs
    for ep in elf_paths:
        if not ep.exists():
            continue
        raw = ep.read_bytes()
        if len(raw) < 64 or raw[:6] != b"\x7fELF\x02\x01":
            continue
        tag = "elf:" + ep.parent.name + "/" + ep.name
        _, by_name = parse_elf_sections(raw)
        if ".data.rel.ro" not in by_name or ".rodata" not in by_name or ".rela.dyn" not in by_name:
            continue
        _, _, _, p_dr_va, p_dr_off, p_dr_sz, _, _, _ = by_name[".data.rel.ro"]
        _, _, _, p_ro_va, p_ro_off, p_ro_sz, _, _, _ = by_name[".rodata"]
        _, _, _, _, p_rd_off, p_rd_sz, _, _, _ = by_name[".rela.dyn"]
        p_dr = raw[p_dr_off:p_dr_off + p_dr_sz]
        p_ro = raw[p_ro_off:p_ro_off + p_ro_sz]
        p_rel = {r_off: r_add for r_off, r_info, r_add in struct.iter_unpack("<QQq", raw[p_rd_off:p_rd_off + p_rd_sz]) if (r_info & 0xffffffff) == 8}
        before = len(all_preds)
        loc_n = 0
        for p_slot, p_tgt in p_rel.items():
            if not (p_dr_va <= p_slot and p_slot + 24 <= p_dr_va + p_dr_sz):
                continue
            if not (p_ro_va <= p_tgt < p_ro_va + p_ro_sz):
                continue
            if (p_slot + 8) in p_rel or (p_slot + 16) in p_rel:
                continue
            rel_off = p_slot - p_dr_va
            tail = p_dr[rel_off + 8:rel_off + 24]
            L, line, col = struct.unpack("<QII", tail)
            if not (12 <= L <= 256 and 1 <= line <= 100000 and 1 <= col <= 1000):
                continue
            ro_pos = p_tgt - p_ro_va
            if ro_pos + L > p_ro_sz or not p_ro[ro_pos:ro_pos + L].endswith(b".rs"):
                continue
            hits = loc16.get(tail, ())
            if len(hits) != 1:
                continue
            n_ro = find_unique_ro_str(p_ro, ro_pos, L, check_nul=True)
            if n_ro is not None:
                loc_cands.append((dr_va0 + hits[0], n_ro, "linked-loc", tag, p_ro[ro_pos:ro_pos + L]))
                loc_n += 1
        if ".symtab" in by_name:
            _, _, _, _, st_off, st_sz, _, _, _ = by_name[".symtab"]
            dr_idx = by_name[".data.rel.ro"][0]
            seen_va = set()
            anchored_probe = {}
            for _, _, _, shndx, val, sz in struct.iter_unpack("<IBBHQQ", raw[st_off:st_off + st_sz]):
                if shndx == dr_idx and sz >= 24 and sz % 8 == 0 and p_dr_va <= val and val + sz <= p_dr_va + p_dr_sz and val not in seen_va:
                    seen_va.add(val)
                    off0 = val - p_dr_va
                    d_data = p_dr[off0:off0 + sz]
                    rel_offs = {o for o in range(0, sz, 8) if (val + o) in p_rel}
                    if not rel_offs:
                        continue
                    nr_words = [(o, d_data[o:o + 8]) for o in range(0, sz, 8) if o not in rel_offs]
                    nz = [w for _, w in nr_words if w != b"\x00" * 8]
                    if len(nr_words) < 4 or len(nz) < 3 or len(set(nz)) < 2:
                        continue
                    seed_o, seed_w = min(((o, w) for o, w in nr_words if w != b"\x00" * 8), key=lambda x: len(word8.get(x[1], ())), default=(None, None))
                    if seed_o is None:
                        continue
                    cands = word8.get(seed_w, ())
                    if not cands or len(cands) > 5000:
                        continue
                    hits = []
                    for pos in cands:
                        base = pos - seed_o
                        if base < 0 or base + sz > len(dr_bytes):
                            continue
                        if any(dr_bytes[base + o:base + o + 8] != b"\x00" * 8 for o in rel_offs):
                            continue
                        if any(dr_bytes[base + o:base + o + 8] != w for o, w in nr_words):
                            continue
                        hits.append(dr_va0 + base)
                        if len(hits) > 1:
                            break
                    if len(hits) == 1:
                        anchored_probe[val] = (hits[0], sz)
            for val, (node_va, sz) in anchored_probe.items():
                off0 = val - p_dr_va
                d_data = p_dr[off0:off0 + sz]
                rel_offs = {o for o in range(0, sz, 8) if (val + o) in p_rel}
                for o in sorted(rel_offs):
                    p_tgt = p_rel[val + o]
                    if p_tgt in anchored_probe:
                        record_pred(node_va + o, anchored_probe[p_tgt][0], "linked-dr->dr", tag)
                    elif p_ro_va <= p_tgt < p_ro_va + p_ro_sz:
                        if o + 16 <= sz and (o + 8) not in rel_offs:
                            L, = struct.unpack_from("<Q", d_data, o + 8)
                            ro_pos = p_tgt - p_ro_va
                            if 6 <= L <= p_ro_sz - ro_pos:
                                n_ro = find_unique_ro_str(p_ro, ro_pos, L, check_nul=(ro_pos > 0 and p_ro[ro_pos - 1] == 0))
                                if n_ro is not None:
                                    record_pred(node_va + o, n_ro, "linked-sym-str", tag)
        per_build[tag] = {"direct_preds": len(all_preds) - before, "loc_cands": loc_n}

    # 2. Post-ThinLTO .o directories
    seen_direct_obj = set()
    for bdir in obj_dirs:
        if not bdir.exists():
            continue
        tag = "obj:" + bdir.name
        objs = list(sys_objs)
        seen_d = set()
        for p in sorted(bdir.rglob("*.o")):
            if "build-script-" in p.name or "/build/" in p.as_posix():
                continue
            raw = p.read_bytes()
            if len(raw) >= 64 and raw[:6] == b"\x7fELF\x02\x01":
                h = hashlib.blake2b(raw, digest_size=16).digest()
                if h not in seen_d:
                    seen_d.add(h)
                    objs.append(Obj(raw))
        before = len(all_preds)
        loc_n = 0

        for oi in range(len(sys_objs), len(objs)):
            obj = objs[oi]
            h = hashlib.blake2b(obj.raw, digest_size=16).digest()
            if h in seen_direct_obj:
                continue
            seen_direct_obj.add(h)
            for si, nm in enumerate(obj.names):
                if not (nm == ".data.rel.ro" or nm.startswith(".data.rel.ro.")) or ".data.rel.ro._Z" in nm:
                    continue
                d_data = obj.data(si)
                if len(d_data) < 24 or len(d_data) % 8 != 0:
                    continue
                d_rels = obj.relocs(si)
                if not d_rels:
                    continue
                rel_offs = set()
                ok = True
                for roff, rty, _rsi, _radd in d_rels:
                    if rty != 1 or roff % 8 != 0 or roff + 8 > len(d_data):
                        ok = False
                        break
                    rel_offs.add(roff)
                if not ok:
                    continue
                nr_words = [(o, d_data[o:o + 8]) for o in range(0, len(d_data), 8) if o not in rel_offs]
                is_loc = (len(d_data) == 24 and rel_offs == {0})
                if is_loc:
                    L, line, col = struct.unpack_from("<QII", d_data, 8)
                    if not (12 <= L <= 256 and 1 <= line <= 100000 and 1 <= col <= 1000):
                        continue
                    hits = loc16.get(d_data[8:24], ())
                    if len(hits) != 1:
                        continue
                    d_va = dr_va0 + hits[0]
                else:
                    nz = [w for _, w in nr_words if w != b"\x00" * 8]
                    if len(nr_words) < 4 or len(nz) < 3 or len(set(nz)) < 2:
                        continue
                    seed_o, seed_w = min(((o, w) for o, w in nr_words if w != b"\x00" * 8), key=lambda x: len(word8.get(x[1], ())), default=(None, None))
                    if seed_o is None:
                        continue
                    cands = word8.get(seed_w, ())
                    if not cands or len(cands) > 5000:
                        continue
                    hits = []
                    for pos in cands:
                        base = pos - seed_o
                        if base < 0 or base + len(d_data) > len(dr_bytes):
                            continue
                        if any(dr_bytes[base + o:base + o + 8] != b"\x00" * 8 for o in rel_offs):
                            continue
                        if any(dr_bytes[base + o:base + o + 8] != w for o, w in nr_words):
                            continue
                        hits.append(dr_va0 + base)
                        if len(hits) > 1:
                            break
                    if len(hits) != 1:
                        continue
                    d_va = hits[0]
                for roff, rty, rsi, radd in d_rels:
                    _, _, shndx, sval, _ = obj.syms[rsi]
                    if shndx != 0 and shndx < len(obj.names) and (obj.names[shndx] == ".rodata" or obj.names[shndx].startswith(".rodata.")):
                        rdata = obj.data(shndx)
                        rpos = sval + radd
                        if 0 <= rpos < len(rdata) and roff + 16 <= len(d_data) and (roff + 8) not in rel_offs:
                            L, = struct.unpack_from("<Q", d_data, roff + 8)
                            if 6 <= L <= len(rdata) - rpos:
                                if is_loc and not rdata[rpos:rpos + L].endswith(b".rs"):
                                    continue
                                n_ro = find_unique_ro_str(rdata, rpos, L, check_nul=True)
                                if n_ro is not None:
                                    if is_loc:
                                        loc_cands.append((d_va + roff, n_ro, "obj-direct-loc", tag, rdata[rpos:rpos + L]))
                                        loc_n += 1
                                    else:
                                        record_pred(d_va + roff, n_ro, "obj-direct-str", tag)

        matched_text = dict(sys_matched_text)
        unique_text = set(sys_matched_text.keys())
        sym_text_defs, sym_data_defs, sym_rodata_defs = {}, {}, {}
        multi_t, multi_d, multi_r = set(), set(), set()
        for oi in range(len(sys_objs), len(objs)):
            obj = objs[oi]
            for si, nm in enumerate(obj.names):
                if (nm == ".text" or nm.startswith(".text.")) and obj.sec[si][1] == 1 and obj.sec[si][5] >= 12:
                    ranges, nr = reloc_mask_ranges(obj.sec[si][5], obj.relocs(si))
                    if ranges is not None and nr >= 12:
                        hits = get_pairs(obj.data(si), ranges)
                        if len(hits) == 1:
                            matched_text[oi, si] = hits[0]
                            unique_text.add((oi, si))
            for snm, sinfo, shndx, sval, _ in obj.syms:
                if not snm or shndx == 0 or shndx >= len(obj.names) or (sinfo >> 4) not in (1, 2):
                    continue
                tnm = obj.names[shndx]
                if tnm == ".text" or tnm.startswith(".text."):
                    if snm in sym_text_defs:
                        multi_t.add(snm)
                    else:
                        sym_text_defs[snm] = (oi, shndx, sval)
                elif tnm == ".data.rel.ro" or tnm.startswith(".data.rel.ro.") or tnm == ".data" or tnm.startswith(".data."):
                    if snm in sym_data_defs:
                        multi_d.add(snm)
                    else:
                        sym_data_defs[snm] = (oi, shndx, sval)
                elif tnm == ".rodata" or tnm.startswith(".rodata."):
                    if snm in sym_rodata_defs:
                        multi_r.add(snm)
                    else:
                        sym_rodata_defs[snm] = (oi, shndx, sval)
        for snm in multi_t:
            sym_text_defs.pop(snm, None)
        for snm in multi_d:
            sym_data_defs.pop(snm, None)
        for snm in multi_r:
            sym_rodata_defs.pop(snm, None)

        s2t = dict(sys_sym_to_text)
        for snm, (toi, tsh, tsval) in sym_text_defs.items():
            if (toi, tsh) in matched_text:
                s2t[snm] = matched_text[toi, tsh] + tsval

        verified_caller = set()
        for (oi, si), func_va in matched_text.items():
            obj = objs[oi]
            ok_c = bad_c = ok_r = bad_r = 0
            for off, rtype, sym_i, addend in obj.relocs(si):
                snm, _, shndx, sval, _ = obj.syms[sym_i]
                if rtype == 4:
                    disp, = struct.unpack_from("<i", tx_bytes, func_va - tx_va0 + off)
                    cva = func_va + off + disp - addend
                    want = matched_text[oi, shndx] + sval if (shndx != 0 and (oi, shndx) in matched_text) else s2t.get(snm)
                    if want is not None:
                        if want == cva:
                            ok_c += 1
                        else:
                            bad_c += 1
                elif rtype == 2:
                    r_obj, r_sh, r_pos = None, None, sval + addend + 4
                    if shndx != 0 and shndx < len(obj.names) and (obj.names[shndx] == ".rodata" or obj.names[shndx].startswith(".rodata.")):
                        r_obj, r_sh = obj, shndx
                    elif snm in sym_rodata_defs:
                        roi, rsh, rsval = sym_rodata_defs[snm]
                        r_obj, r_sh, r_pos = objs[roi], rsh, rsval + addend + 4
                    if r_obj is not None:
                        rdata = r_obj.data(r_sh)
                        if 0 <= r_pos < len(rdata):
                            rem = rdata[r_pos:r_pos + 32]
                            if (r_obj.sec[r_sh][2] & 0x30) == 0x30 and b"\x00" in rem:
                                rem = rem[:rem.index(b"\x00") + 1]
                            if len(rem) >= 8:
                                disp, = struct.unpack_from("<i", tx_bytes, func_va - tx_va0 + off)
                                if read_node_sec(".rodata", func_va + off + 4 + disp, len(rem)) == rem:
                                    ok_r += 1
                                else:
                                    bad_r += 1
            if bad_c == 0 and bad_r == 0 and (ok_c >= 1 or ok_r >= 1 or len(obj.relocs(si)) <= 2):
                verified_caller.add((oi, si))

        verified_sym_to_text = dict(sys_sym_to_text)
        for snm, (toi, tsh, tsval) in sym_text_defs.items():
            if (toi, tsh) in verified_caller and (toi, tsh) in unique_text:
                verified_sym_to_text[snm] = matched_text[toi, tsh] + tsval

        anchored_data, anchored_data_conflicts = {}, set()
        anchored_ro, anchored_ro_conflicts = {}, set()
        for (oi, si), func_va in matched_text.items():
            if (oi, si) not in verified_caller:
                continue
            obj = objs[oi]
            for off, rtype, sym_i, addend in obj.relocs(si):
                snm, _, shndx, sval, _ = obj.syms[sym_i]
                disp, = struct.unpack_from("<i", tx_bytes, func_va - tx_va0 + off)
                eff_va = func_va + off + 4 + disp
                is_relaxed_lea = False
                if rtype in (9, 41, 42) and addend == -4:
                    op = tx_bytes[func_va - tx_va0 + off - 2:func_va - tx_va0 + off]
                    if got_lo <= eff_va < got_hi and eff_va % 8 == 0 and (op[0] in (0x8b, 0xff) or op[1] in (0x15, 0x25)):
                        tva = None
                        if shndx != 0 and (oi, shndx) in verified_caller and (oi, shndx) in unique_text:
                            tva = matched_text[oi, shndx] + sval
                        elif snm in verified_sym_to_text:
                            tva = verified_sym_to_text[snm]
                        if tva is not None:
                            record_pred(eff_va, tva, ".got->.text", tag)
                    elif rtype in (41, 42) and op[0] == 0x8d:
                        is_relaxed_lea = True
                if rtype == 2 or is_relaxed_lea:
                    d_key, d_pos = None, sval + addend + 4
                    if shndx != 0 and shndx < len(obj.names):
                        tnm = obj.names[shndx]
                        if tnm == ".data.rel.ro" or tnm.startswith(".data.rel.ro."):
                            d_key = (oi, shndx, ".data.rel.ro")
                        elif tnm == ".data" or tnm.startswith(".data."):
                            d_key = (oi, shndx, ".data")
                        elif tnm == ".rodata" or tnm.startswith(".rodata."):
                            d_key = (oi, shndx, ".rodata")
                    elif snm in sym_data_defs:
                        doi, dsh, dsval = sym_data_defs[snm]
                        grp = ".data.rel.ro" if objs[doi].names[dsh].startswith(".data.rel.ro") else ".data"
                        d_key, d_pos = (doi, dsh, grp), dsval + addend + 4
                    elif snm in sym_rodata_defs:
                        doi, dsh, dsval = sym_rodata_defs[snm]
                        d_key, d_pos = (doi, dsh, ".rodata"), dsval + addend + 4
                    if d_key is not None:
                        doi, dsh, grp = d_key
                        d_obj = objs[doi]
                        d_va = eff_va - d_pos
                        d_data = d_obj.data(dsh)
                        if grp == ".rodata":
                            if (doi, dsh) in anchored_ro_conflicts or (d_obj.sec[dsh][2] & 0x10) or len(d_data) < 8:
                                continue
                            if read_node_sec(".rodata", d_va, len(d_data)) == d_data:
                                prev_r = anchored_ro.get((doi, dsh))
                                if prev_r is not None and prev_r != d_va:
                                    del anchored_ro[doi, dsh]
                                    anchored_ro_conflicts.add((doi, dsh))
                                else:
                                    anchored_ro[doi, dsh] = d_va
                        else:
                            if (doi, dsh) in anchored_data_conflicts:
                                continue
                            d_rels = d_obj.relocs(dsh)
                            rel_mask = bytearray(len(d_data))
                            ok_r = True
                            for roff, rty, _, _ in d_rels:
                                if rty != 1 or roff + 8 > len(d_data):
                                    ok_r = False
                                    break
                                rel_mask[roff:roff + 8] = b"\1" * 8
                            if ok_r and len(d_data) - sum(rel_mask) >= 8:
                                nd = read_node_sec(grp, d_va, len(d_data))
                                if nd is not None and all(d_data[k] == nd[k] for k in range(len(d_data)) if not rel_mask[k]):
                                    prev_a = anchored_data.get((doi, dsh))
                                    if prev_a is not None and prev_a[0] != d_va:
                                        del anchored_data[doi, dsh]
                                        anchored_data_conflicts.add((doi, dsh))
                                    else:
                                        anchored_data[doi, dsh] = (d_va, grp)

        sym_to_data_va = {snm: (anchored_data[doi, dsh][0] + dsval, anchored_data[doi, dsh][1])
                          for snm, (doi, dsh, dsval) in sym_data_defs.items() if (doi, dsh) in anchored_data}
        for (doi, dsh), (d_va, grp) in anchored_data.items():
            d_obj = objs[doi]
            if ".data.rel.ro._Z" in d_obj.names[dsh]:
                continue
            d_data = d_obj.data(dsh)
            d_rels = d_obj.relocs(dsh)
            rel_offs = {roff for roff, _, _, _ in d_rels}
            for roff, rty, rsym_i, radd in d_rels:
                if rty != 1:
                    continue
                slot_va = d_va + roff
                snm, _, shndx, sval, _ = d_obj.syms[rsym_i]
                tva = kind = None
                if shndx != 0 and (doi, shndx) in verified_caller and (doi, shndx) in unique_text:
                    tva, kind = matched_text[doi, shndx] + sval + radd, f"{grp}->.text"
                elif snm in verified_sym_to_text:
                    tva, kind = verified_sym_to_text[snm] + radd, f"{grp}->.text"
                elif shndx != 0 and (doi, shndx) in anchored_data:
                    tva, kind = anchored_data[doi, shndx][0] + sval + radd, f"{grp}->{anchored_data[doi, shndx][1]}"
                elif snm in sym_to_data_va:
                    tva, kind = sym_to_data_va[snm][0] + radd, f"{grp}->{sym_to_data_va[snm][1]}"
                else:
                    roi, rsh, rsval = None, None, None
                    if shndx != 0 and shndx < len(d_obj.names) and (d_obj.names[shndx] == ".rodata" or d_obj.names[shndx].startswith(".rodata.")):
                        roi, rsh, rsval = doi, shndx, sval
                    elif shndx == 0 and snm in sym_rodata_defs:
                        roi, rsh, rsval = sym_rodata_defs[snm]
                    if roi is not None:
                        robj = objs[roi]
                        rdata = robj.data(rsh)
                        rflags = robj.sec[rsh][2]
                        pos = rsval + radd
                        if 0 <= pos < len(rdata):
                            if (roi, rsh) in anchored_ro and not (rflags & 0x10):
                                tva, kind = anchored_ro[roi, rsh] + pos, f"{grp}->.rodata(anc)"
                            if tva is None and not (rflags & 0x10) and len(rdata) >= 8:
                                u = find_unique_ro(rdata)
                                if u is not None:
                                    tva, kind = u + pos, f"{grp}->.rodata(sec)"
                            if tva is None and roff + 16 <= len(d_data) and (roff + 8) not in rel_offs:
                                L, = struct.unpack_from("<Q", d_data, roff + 8)
                                if 6 <= L <= len(rdata) - pos:
                                    u = find_unique_ro_str(rdata, pos, L, check_nul=True)
                                    if u is not None:
                                        tva, kind = u, f"{grp}->.rodata(str)"
                            if tva is None and len(rdata) - pos >= 8:
                                u = find_unique_ro(rdata[pos:])
                                if u is not None:
                                    tva, kind = u, f"{grp}->.rodata(suf)"
                if tva is not None:
                    record_pred(slot_va, tva, kind, tag)
        per_build[tag] = {"objs": len(objs) - len(sys_objs), "direct_preds": len(all_preds) - before, "loc_cands": loc_n}

    # Same-file (+/-32 KB) / same-crate (+/-16 KB) spatial locality filter on direct loc16 candidates (ZERO .rela.dyn input!)
    loc_by_slot = {}
    loc_bad_slot = set()
    for slot_va, tva, kind, tag, fb in loc_cands:
        if slot_va in loc_bad_slot:
            continue
        prev = loc_by_slot.get(slot_va)
        if prev is None:
            loc_by_slot[slot_va] = (tva, kind, tag, fb)
        elif prev[0] != tva:
            del loc_by_slot[slot_va]
            loc_bad_slot.add(slot_va)
    by_file = defaultdict(list)
    by_crate = defaultdict(list)
    for slot_va, (tva, kind, tag, fb) in loc_by_slot.items():
        by_file[fb].append(slot_va)
        by_crate[crate_key_from_path(fb.decode("utf-8", "replace"))].append(slot_va)
    loc_kept = loc_dropped = 0
    for slot_va, (tva, kind, tag, fb) in sorted(loc_by_slot.items()):
        ck = crate_key_from_path(fb.decode("utf-8", "replace"))
        same_f = any(other != slot_va and abs(other - slot_va) <= 0x8000 for other in by_file[fb])
        same_c = any(other != slot_va and abs(other - slot_va) <= 0x4000 for other in by_crate[ck])
        if same_f or same_c or slot_va in all_preds:
            record_pred(slot_va, tva, kind, tag)
            loc_kept += 1
        else:
            loc_dropped += 1

    # NOW and ONLY now read Node #115 .rela.dyn to grade and materialize!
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
    print(f"=== SCAN TOTAL ({time.time()-t0:.1f}s): EXACT NEW={len(rows_out):,d} ({len(rows_out)*24:,d} B), WRONG={len(wrong)}, ALREADY={already}, CONFLICTS={len(conflicted)}, LOC_DROPPED={loc_dropped} ===", flush=True)
    print("  by_kind:", dict(sorted(exact_by_kind.items())), flush=True)
    require(len(wrong) == 0, f"non-zero wrong predictions: {len(wrong)} (sample: {wrong[:5]})")
    return rows_out, {
        "target_sha256": TARGET,
        "total_records": len(rows_out),
        "total_bytes": len(rows_out) * 24,
        "by_kind": dict(sorted(exact_by_kind.items())),
        "skipped_already_covered": already,
        "skipped_conflicts": len(conflicted),
        "loc_locality_kept": loc_kept,
        "loc_locality_dropped": loc_dropped,
        "elf_count": sum(1 for k in per_build if k.startswith("elf:")),
        "obj_build_count": sum(1 for k in per_build if k.startswith("obj:")),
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
            "id": f"node115-rela-dyn-rust-fwd-w2-{cur_start:x}",
            "target": "node115",
            "component": "foundation",
            "dependency": "vendored-crates",
            "section": ".rela.dyn",
            "address": cur_start,
            "size": size,
            "target_body_sha256": sha(chunk),
            "source_kind": "RELATIVE records forward-predicted from rustc 1.95.0 compiled ThinLTO .o and --emit-relocs ELFs (zero .rela.dyn input)",
            "label": f"{cur_count} RELATIVE records forward-predicted from rustc 1.95.0 builds (Wave 2)",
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
    print(f"CHECK PASS: {len(rows):,d} Rust forward .rela.dyn Wave 2 records ({len(blob):,d} B) across {len(windows):,d} windows verified against node #115")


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
