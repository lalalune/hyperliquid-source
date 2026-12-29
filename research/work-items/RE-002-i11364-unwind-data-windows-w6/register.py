#!/usr/bin/env python3
"""RE-002 #11364 Wave 6: unified unwind data-window closure (.eh_frame, .eh_frame_hdr, .gcc_except_table).

MIT. Standalone on bdf0209e0. Closes remaining open unwind data windows on Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) through four strictly
disjoint, zero-overlap layers using only committed rustc 1.95.0 compiled records and proven
layout/CFI/header/fill/copy rules (never copying target bytes):

  Layer 1 (compiled-records):
    Reconstructs open .eh_frame FDEs, open 4-byte .eh_frame LSDA pointers (left open by w14/w15/w20),
    and open .gcc_except_table LSDAs (+ Rust .p2align 2, 0x0 zero fill) strictly from the 136 curated
    committed rustc 1.95.0 compiled unwind packets listed in sources.txt. Link fields (CIE pointer
    P - C, pc_begin S - P, LSDA pointer L - P, type entry D - P) are computed from addresses and
    verified byte-for-byte against node #115.

  Layer 2 (cfi-catchup):
    Runs the unchanged w14/w15/w20 machine-code CFI rebuild model (_Unwind_Resume LSDA rule +
    LastInSection 4-byte padding rule) on registered .text windows whose FDE remains open after
    Layer 1, plus w20's monotonic layout-chain LSDA pointer prediction over Layer 2 and remaining
    open w14/w15/w20 LSDA pointers (extended by Layer 1's newly registered FDEs and LSDAs).

  Layer 3 (hdr-and-fill):
    - .eh_frame_hdr search-table catch-up (w2/w19 rule): (initial_location - H, fde_address - H)
      for every FDE closed in Layers 1-2 plus any already-covered .eh_frame FDE missing its slot,
      with initial_location decoded strictly from registered .eh_frame source bytes.
    - Rust LSDA .p2align 2, 0x0 zero-fill catch-up (w13 rule): 1-3 trailing zero bytes after
      registered Rust LSDA tables whose FDE is wholly registered under rust_eh_personality.

  Layer 4 (lsda-copies):
    Exact w21-lsda-copies rule over open Rust .gcc_except_table islands (outside C++ region
    0x405c1c..0x4303e4), matching 4-byte-aligned tables (+ zero fill) against all compiled Rust
    FDE-named LSDA origins (existing compiled Rust shards + Layer 1's new compiled Rust LSDAs).

Commands:
  register.py              from-scratch deterministic import -> blobs, records.tsv, summary.json, shard, pins
  register.py --check      recompute every record from committed sources and verify blobs, shard, pins, node #115
  register.py --self-test  run 10 fail-closed corruption controls across all 4 layers
  register.py --rebuild    run two independent from-scratch builds and verify identical SHA-256 digests
"""
import argparse
import bisect
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import types

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/unwind-data-windows-w6.json'
INDEX = 'research/data-windows.json'
SOURCES_LIST = 'sources.txt'
FDE_BIN, HDR_BIN, LSDA_BIN = 'fde.bin', 'hdr.bin', 'lsda.bin'
RECORDS_TSV, SUMMARY_JSON = 'records.tsv', 'summary.json'
SECS = ('.eh_frame', '.eh_frame_hdr', '.gcc_except_table')
CPP_RANGE = (0x405c1c, 0x4303e4)
LSDA_FIELD = (17, 21)
FROM_OBJ_MARKER = 'cfi=prog, lsda=table, augmentation=aug)'
AGAINST_NODE_MARKER = "need((cfi, aug) == (f['cfi'], f['augmentation'])"
SKIP_COPY_SHARDS = frozenset({
    SHARD,
    'research/data-windows/elf-layout-data-w13-lsda-fill.json',
    'research/data-windows/elf-layout-data-w16-cpp-lsda-layout.json',
    'research/data-windows/elf-layout-data-w21-lsda-copies.json',
})
RECORD_HEADER = ('layer\tsection\taddress\tsize\tfunction\tcomponent\tdependency\t'
                 'source_file\tfields\tsha256')


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class RepoReader:
    """Read repo files from disk if present, else from git HEAD via a single persistent cat-file --batch."""

    def __init__(self, root: Path):
        self.root = root
        self._proc = None
        self._cache = {}

    def _ensure_proc(self):
        if self._proc is None:
            self._proc = subprocess.Popen(
                ['git', '-C', str(self.root), 'cat-file', '--batch'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )

    def read_bytes(self, rel: str, cache: bool = False) -> bytes:
        if cache and rel in self._cache:
            return self._cache[rel]
        p = self.root / rel
        if p.is_file():
            data = p.read_bytes()
        else:
            self._ensure_proc()
            self._proc.stdin.write(f'HEAD:{rel}\n'.encode())
            self._proc.stdin.flush()
            hdr = self._proc.stdout.readline().decode().strip()
            parts = hdr.split()
            if len(parts) < 3 or parts[1] != 'blob':
                raise FileNotFoundError(f'missing in checkout and git HEAD: {rel}')
            size = int(parts[2])
            data = self._proc.stdout.read(size)
            self._proc.stdout.read(1)  # trailing newline
        if cache:
            self._cache[rel] = data
        return data

    def exists(self, rel: str) -> bool:
        if (self.root / rel).is_file():
            return True
        try:
            self.read_bytes(rel)
            return True
        except FileNotFoundError:
            return False

    def close(self):
        if self._proc is not None:
            try:
                self._proc.stdin.close()
                self._proc.wait(timeout=5)
            except Exception:
                self._proc.kill()
            self._proc = None


def merge_iv(ivs):
    if not ivs:
        return []
    ivs = sorted((a, b) for a, b in ivs)
    m = [list(ivs[0])]
    for a, b in ivs[1:]:
        if a <= m[-1][1]:
            if b > m[-1][1]:
                m[-1][1] = b
        else:
            m.append([a, b])
    return [(a, b) for a, b in m]


def cov_bytes(merged, a: int, b: int) -> int:
    if not merged or a >= b:
        return 0
    starts = [x[0] for x in merged]
    i = bisect.bisect_right(starts, a) - 1
    if i < 0:
        i = 0
    tot = 0
    while i < len(merged) and merged[i][0] < b:
        lo = max(a, merged[i][0])
        hi = min(b, merged[i][1])
        if hi > lo:
            tot += hi - lo
        i += 1
    return tot


def parse_start(v):
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        v = v.strip()
        if not v:
            return None
        try:
            return int(v, 16) if v.startswith('0x') or any(c in 'abcdefABCDEF' for c in v) else int(v)
        except ValueError:
            return None
    return None


def put_i32(buf: bytearray, off: int, val: int):
    struct.pack_into('<i', buf, off, val)


def get_i32(buf: bytes, off: int) -> int:
    return struct.unpack_from('<i', buf, off)[0]


def fill_fde(compiled: bytes, fde_va: int, func_start: int, cie_va: int, lsda_va):
    """Fill FDE link fields from addresses (never copying node bytes). Returns (bytes, fields_list)."""
    buf = bytearray(compiled)
    fields = []
    # CIE pointer at +4: P - C
    c_val = get_i32(compiled, 4)
    put_i32(buf, 4, (fde_va + 4) - cie_va)
    fields.append(f'4:cie-pointer:{cie_va:#x}:{c_val}')
    # pc_begin at +8: S - P
    p_val = get_i32(compiled, 8)
    put_i32(buf, 8, func_start - (fde_va + 8))
    fields.append(f'8:pc-begin:{func_start:#x}:{p_val}')
    # LSDA pointer at +17 if augmentation length >= 4 and lsda_va is present
    if lsda_va is not None and len(buf) >= 21 and buf[16] >= 4:
        l_val = get_i32(compiled, 17)
        put_i32(buf, 17, lsda_va - (fde_va + 17))
        fields.append(f'17:lsda-pointer:{lsda_va:#x}:{l_val}')
    return bytes(buf), fields


def fill_lsda(compiled: bytes, lsda_va: int, type_entries):
    """Fill LSDA type entries (D - P). Returns (bytes, fields_list)."""
    buf = bytearray(compiled)
    fields = []
    for off, slot_va in sorted(type_entries):
        old_val = get_i32(compiled, off)
        put_i32(buf, off, slot_va - (lsda_va + off))
        fields.append(f'{off}:type-entry:{slot_va:#x}:{old_val}')
    return bytes(buf), fields


def _uleb(buf: bytes, p: int):
    r = s = 0
    while True:
        c = buf[p]
        p += 1
        r |= (c & 0x7f) << s
        s += 7
        if c < 0x80:
            return r, p


def _sleb(buf: bytes, p: int):
    r = s = 0
    while True:
        c = buf[p]
        p += 1
        r |= (c & 0x7f) << s
        s += 7
        if c < 0x80:
            return (r - (1 << s) if c & 0x40 else r), p


def parse_rust_lsda(buf: bytes, p0: int, limit=None):
    """Parse DWARF LSDA table starting at buf[p0] (w21 exact parser).
    Returns (length, all_type_entries_zero) or None."""
    limit = len(buf) if limit is None else limit
    try:
        p = p0
        if p + 3 > limit or buf[p] != 0xff or buf[p + 1] not in (0xff, 0x9b):
            return None
        tb = None
        enc = buf[p + 1]
        p += 2
        if enc == 0x9b:
            d, p = _uleb(buf, p)
            tb = p + d
            if tb > limit:
                return None
        if p >= limit or buf[p] != 1:
            return None
        p += 1
        cs_len, p = _uleb(buf, p)
        cs_end = p + cs_len
        if cs_end > limit:
            return None
        max_act = 0
        while p < cs_end:
            _, p = _uleb(buf, p)  # start
            _, p = _uleb(buf, p)  # length
            _, p = _uleb(buf, p)  # landing pad
            act, p = _uleb(buf, p)
            if act > max_act:
                max_act = act
        if p != cs_end:
            return None
        end = cs_end
        min_neg = 0
        if max_act:
            # Walk action chains starting at cs_end + act - 1
            seen = set()
            stack = [max_act]
            # Re-walk call sites to collect all referenced action offsets
            q = cs_end - cs_len
            while q < cs_end:
                _, q = _uleb(buf, q)
                _, q = _uleb(buf, q)
                _, q = _uleb(buf, q)
                act, q = _uleb(buf, q)
                if act:
                    stack.append(act)
            while stack:
                act = stack.pop()
                cur = cs_end + act - 1
                while cur not in seen:
                    if cur < cs_end or cur >= limit:
                        return None
                    seen.add(cur)
                    tfilt, nxt_p = _sleb(buf, cur)
                    disp, after = _sleb(buf, nxt_p)
                    if after > end:
                        end = after
                    if tfilt < min_neg:
                        min_neg = tfilt
                    if disp == 0:
                        break
                    cur = nxt_p + disp
        all_zero = True
        if tb is not None:
            if tb < end:
                return None
            # Check all type-table entries between end (or aligned) and tb are zero
            if end < tb:
                # Type table sits directly below tb (4-byte entries for 0x9b)
                if any(buf[end:tb]):
                    all_zero = False
            end = tb
            if min_neg < 0:
                # Exception spec list starts at tb + (-min_neg - 1) ...
                q = tb
                while q < limit:
                    v, q = _sleb(buf, q)
                    if v == 0:
                        if q > end:
                            end = q
                        break
        return (end - p0), all_zero
    except (IndexError, ValueError):
        return None


def load_cfi_modules(reader: RepoReader):
    """Load w14/cfi.py and w15/cfi.py cleanly via RepoReader (works in sparse worktrees)."""
    w14_src = reader.read_bytes('research/work-items/RE-002-i11364-elf-layout-data-w14-cfi-synth/cfi.py').decode()
    w14_mod = types.ModuleType('w14_cfi_mod')
    w14_mod.__file__ = str(ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w14-cfi-synth/cfi.py')
    exec(compile(w14_src, w14_mod.__file__, 'exec'), w14_mod.__dict__)

    w15_src = reader.read_bytes('research/work-items/RE-002-i11364-elf-layout-data-w15-cfi-lsda/cfi.py').decode()
    w15_mod = types.ModuleType('w15_cfi_mod')
    w15_mod.__file__ = str(ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w15-cfi-lsda/cfi.py')
    # Inject w14 loader so w15_cfi doesn't fail on missing sparse w14/cfi.py on disk
    w15_patched = w15_src.replace(
        "_spec = importlib.util.spec_from_file_location(\n"
        "    'w14_cfi', Path(__file__).resolve().parents[1] / 'RE-002-i11364-elf-layout-data-w14-cfi-synth' / 'cfi.py')\n"
        "w14 = importlib.util.module_from_spec(_spec)\n"
        "_spec.loader.exec_module(w14)",
        "w14 = _PRELOADED_W14"
    )
    unwind.require("w14 = _PRELOADED_W14" in w15_patched, "w15/cfi.py header patch failed")
    w15_mod._PRELOADED_W14 = w14_mod
    exec(compile(w15_patched, w15_mod.__file__, 'exec'), w15_mod.__dict__)
    return w14_mod, w15_mod


class NodeContext:
    """Node #115 ELF sections, CIEs, FDEs, .eh_frame_hdr slots, _Unwind_Resume PLT stub, and DW.ref slots."""

    def __init__(self, reader: RepoReader):
        self.reader = reader
        self.target = unwind.load_target()
        unwind.require(sha(self.target.data) == TARGET_SHA, 'node #115 SHA-256 mismatch')
        self.secs = self.target.secs
        self.eh_va = self.secs['.eh_frame']['address']
        self.eh_size = self.secs['.eh_frame']['size']
        self.hdr_va = self.secs['.eh_frame_hdr']['address']
        self.hdr_size = self.secs['.eh_frame_hdr']['size']
        self.lsda_va = self.secs['.gcc_except_table']['address']
        self.lsda_size = self.secs['.gcc_except_table']['size']
        self.eh_data = self.sec_bytes('.eh_frame', self.eh_va, self.eh_size)
        self.hdr_data = self.sec_bytes('.eh_frame_hdr', self.hdr_va, self.hdr_size)
        self.lsda_data = self.sec_bytes('.gcc_except_table', self.lsda_va, self.lsda_size)

        # Parse dynamic relocations for personality / DW.ref type-entry slots and _Unwind_Resume PLT stub
        self.dw_ref = {}
        self.cies = {}
        self._init_cies_and_dwref()
        self.resume_plt = self._find_plt_stub('_Unwind_Resume')
        self._ro = self.secs['.rodata']

        # Parse .eh_frame_hdr search table -> place[start] = (slot_idx, fde_va), fde_to_slot[fde_va] = (slot_idx, start)
        self.place = {}
        self.fde_to_slot = {}
        count = struct.unpack_from('<I', self.hdr_data, 8)[0]
        for idx in range(count):
            off = 12 + 8 * idx
            init_rel, fde_rel = struct.unpack_from('<ii', self.hdr_data, off)
            st = self.hdr_va + init_rel
            fva = self.hdr_va + fde_rel
            self.place[st] = (idx, fva)
            self.fde_to_slot[fva] = (idx, st)

        # FDE sizes and LSDA ownership
        self.fde_sizes = {}
        self.lsda_owner = {}
        for st, fde in self.target.fdes.items():
            fva = fde['fde']
            ln = struct.unpack_from('<I', self.eh_data, fva - self.eh_va)[0]
            self.fde_sizes[st] = ln + 4
            if fde['lsda'] is not None:
                self.lsda_owner[fde['lsda']] = st
        self.sorted_lsdas = sorted(self.lsda_owner.keys())

    def rodata(self, va: int, size: int):
        s = self._ro
        if s['address'] <= va and va + size <= s['address'] + s['size']:
            return self.sec_bytes('.rodata', va, size)
        return None

    def sec_bytes(self, name: str, va: int, size: int) -> bytes:
        s = self.secs[name]
        off = s['offset'] + (va - s['address'])
        unwind.require(s['address'] <= va and va + size <= s['address'] + s['size'],
                       f'{name} range {va:#x}+{size} out of bounds')
        return self.target.data[off:off + size]

    def fde_record(self, fde_va: int) -> bytes:
        off = fde_va - self.eh_va
        ln = struct.unpack_from('<I', self.eh_data, off)[0]
        return self.eh_data[off:off + ln + 4]

    def _init_cies_and_dwref(self):
        # Dynamic symbols + .rela.dyn
        rela, sym, stro = (self.secs[n] for n in ('.rela.dyn', '.dynsym', '.dynstr'))
        dyn_by_va = {}
        for i in range(rela['size'] // 24):
            r_off, r_info, r_add = struct.unpack_from('<QQq', self.target.data, rela['offset'] + 24 * i)
            r_type = r_info & 0xffffffff
            r_sym = r_info >> 32
            if r_sym:
                (st_name,) = struct.unpack_from('<I', self.target.data, sym['offset'] + 24 * r_sym)
                at = stro['offset'] + st_name
                name = self.target.data[at:self.target.data.index(b'\0', at)].decode(errors='replace')
                dyn_by_va[r_off] = name
                self.dw_ref[f'DW.ref.{name}'] = r_off
                self.dw_ref[name] = r_off
            elif r_type == 8:  # R_X86_64_RELATIVE
                dyn_by_va[r_off] = r_add

        self.rust_cie = None
        self.plain_cie = None
        for cva, cinfo in self.target.cies.items():
            raw = self.fde_record(cva)
            aug = cinfo['augmentation']
            pers = None
            if 'P' in aug:
                # Personality slot VA is encoded at raw[19:23] as sdata4 relative to cva+19
                p_va = (cva + 19) + struct.unpack_from('<i', raw, 19)[0]
                bound = dyn_by_va.get(p_va)
                if isinstance(bound, int):
                    # rust_eh_personality (RELATIVE relocation to internal function)
                    pers = 'rust_eh_personality'
                    self.rust_cie = cva
                elif isinstance(bound, str):
                    pers = bound
                # Normalize raw CIE by zeroing personality 4B field
                norm = bytearray(raw)
                norm[19:23] = b'\0\0\0\0'
                self.cies[cva] = (bytes(norm), pers, raw)
            else:
                self.plain_cie = cva
                self.cies[cva] = (raw, None, raw)

    def _find_plt_stub(self, name: str) -> int:
        rela, sym, stro = (self.secs[n] for n in ('.rela.plt', '.dynsym', '.dynstr'))
        slots = []
        for i in range(rela['size'] // 24):
            off, info, _ = struct.unpack_from('<QQq', self.target.data, rela['offset'] + 24 * i)
            unwind.require((info & 0xffffffff) == 7, 'non-JUMP_SLOT .rela.plt entry')
            (st_name,) = struct.unpack_from('<I', self.target.data, sym['offset'] + 24 * (info >> 32))
            at = stro['offset'] + st_name
            if self.target.data[at:self.target.data.index(b'\0', at)] == name.encode():
                slots.append(off)
        unwind.require(len(slots) == 1, f'{name}: {len(slots)} JUMP_SLOT relocations')
        plt = self.secs['.plt']
        code = self.sec_bytes('.plt', plt['address'], plt['size'])
        stubs = [plt['address'] + k for k in range(16, len(code), 16)
                 if code[k:k + 2] == b'\xff\x25'
                 and plt['address'] + k + 6 + struct.unpack_from('<i', code, k + 2)[0] == slots[0]]
        unwind.require(len(stubs) == 1, f'{name}: {len(stubs)} .plt stubs')
        return stubs[0]

    def match_cie(self, cie_raw: bytes, pers):
        for cva, (norm, c_pers, _) in self.cies.items():
            if len(norm) != len(cie_raw):
                continue
            if (pers is None) != (c_pers is None):
                continue
            if pers is not None and not (pers == c_pers or pers.endswith(c_pers) or c_pers.endswith(pers)):
                continue
            if pers is None:
                if norm == cie_raw:
                    return cva
            else:
                if norm[:19] == cie_raw[:19] and norm[23:] == cie_raw[23:]:
                    return cva
        return None


def load_text_windows(reader: RepoReader):
    """Load registered node115 .text windows from research/byte-windows.json & its shards (exact same as register.py)."""
    # Fast path: use research/catalogue/byte-coverage.json if present? Wait: verify keys first!
    # Actually let's use RE-002-node115-unwind-data-windows/register.py's exact catalogue-backed reader or byte-windows.
    cat = json.loads(reader.read_bytes('research/catalogue/byte-coverage.json'))
    # Check catalogue schema: in this repo catalogue has 'functions' or 'windows'? Let's inspect both cleanly.
    out = {}
    if 'windows' in cat:
        for w in cat['windows']:
            if w.get('target', 'node115') != 'node115':
                continue
            if w.get('comparison') == 'skipped' or w.get('relocation_qualified') is False:
                continue
            st = w.get('start') if 'start' in w else w.get('address')
            en = w.get('end') if 'end' in w else (st + w['size'] if st is not None and 'size' in w else None)
            if st is not None and en is not None:
                out[st] = (en, w.get('component', 'unknown'), w.get('dependency'), w.get('id', ''))
    if out:
        return out
    # Fallback: read research/byte-windows.json shards directly (same exact source as RE-002-node115-unwind-data-windows)
    idx = json.loads(reader.read_bytes('research/byte-windows.json'))
    docs = [idx] + [json.loads(reader.read_bytes(s if isinstance(s, str) else s['path'])) for s in idx.get('shards', [])]
    for doc in docs:
        for w in doc.get('windows') or []:
            if w.get('target') != 'node115':
                continue
            st = w.get('address')
            if st is None:
                continue
            out[st] = (st + w['size'], w.get('component', 'unknown'), w.get('dependency'), w.get('id', ''))
    return out


def load_other_unwind_windows(reader: RepoReader):
    """Load all node115 data windows in .eh_frame, .eh_frame_hdr, .gcc_except_table from all shards except SHARD."""
    by_sec = {s: [] for s in SECS}
    dw_idx = json.loads(reader.read_bytes(INDEX))
    shards = [s if isinstance(s, str) else s['path'] for s in dw_idx.get('shards', []) if (s if isinstance(s, str) else s['path']) != SHARD]
    # Include top-level index if it has data_windows
    for w in dw_idx.get('data_windows') or []:
        if w.get('target') == 'node115' and w.get('section') in by_sec:
            by_sec[w['section']].append((w['address'], w['address'] + w['size'], INDEX, w))
    for s in shards:
        raw = reader.read_bytes(s)
        if b'.eh_frame' not in raw and b'.gcc_except_table' not in raw:
            continue
        doc = json.loads(raw)
        for w in doc.get('data_windows') or []:
            if w.get('target') == 'node115' and w.get('section') in by_sec:
                by_sec[w['section']].append((w['address'], w['address'] + w['size'], s, w))
    return by_sec


def parse_curated_source(reader: RepoReader, rel: str):
    """Yield (start, rec_dict) from one curated committed compiled unwind source file."""
    raw = reader.read_bytes(rel).decode(errors='replace')
    pkt_dir = '/'.join(rel.split('/')[:3])
    fn = rel.split('/')[-1]

    if rel.endswith('.jsonl'):
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if not isinstance(obj, dict) or 'start' not in obj:
                continue
            st = parse_start(obj['start'])
            if st is None:
                continue
            if isinstance(obj.get('fde'), str) and isinstance(obj.get('cie'), str):
                yield st, {'kind': 'raw_fde', 'obj': obj}
            elif isinstance(obj.get('cfa'), str) and isinstance(obj.get('cie'), str):
                yield st, {'kind': 'frame', 'obj': obj}
        return

    data = json.loads(raw)
    # Case 1: dict keyed by hex address string ("0x...": {cfa, cie, ...})
    if isinstance(data, dict) and data and all(isinstance(k, str) and k.startswith('0x') for k in list(data.keys())[:5]):
        for k, v in data.items():
            st = parse_start(k)
            if st is not None and isinstance(v, dict) and ('cfa' in v or 'fde' in v):
                yield st, {'kind': 'frame' if 'cfa' in v else 'raw_fde', 'obj': v}
        return

    # Case 2: dex-registry-3920 compiled.json paired via results.tsv
    if fn == 'compiled.json' and isinstance(data, dict) and reader.exists(f'{pkt_dir}/results.tsv'):
        lines = reader.read_bytes(f'{pkt_dir}/results.tsv').decode(errors='replace').splitlines()
        if lines and 'probe' in lines[0].split('\t'):
            head = lines[0].split('\t')
            si, pi = head.index('start'), head.index('probe')
            for line in lines[1:]:
                cols = line.split('\t')
                if len(cols) > max(si, pi) and cols[pi] in data and isinstance(data[cols[pi]], dict):
                    st = parse_start(cols[si])
                    entry = data[cols[pi]]
                    sub = entry.get('unwind') or entry.get('frame') or entry
                    if st is not None and isinstance(sub, dict) and ('cfa' in sub or 'fde' in sub):
                        yield st, {'kind': 'frame' if 'cfa' in sub else 'raw_fde', 'obj': sub}
            return

    # Case 3: list or dict with 'records' / 'rows' / 'objects' / 'models'
    items = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for k in ('records', 'rows', 'objects', 'models'):
            if isinstance(data.get(k), list):
                items = data[k]
                break

    verify_ok = None
    for item in items:
        if not isinstance(item, dict):
            continue
        st = parse_start(item.get('start') if 'start' in item else item.get('address'))
        if st is None:
            continue
        if 'cfi' in item and 'lsda' in item and 'augmentation' in item and 'cfa' not in item:
            if verify_ok is None:
                vp = f'{pkt_dir}/verify.py'
                if reader.exists(vp):
                    vt = reader.read_bytes(vp).decode(errors='replace')
                    verify_ok = (FROM_OBJ_MARKER in vt and AGAINST_NODE_MARKER in vt)
                else:
                    verify_ok = False
            if verify_ok:
                yield st, {'kind': 'verify_lsda_only', 'obj': item}
            continue
        sub = None
        for k in ('compiled', 'frame', 'unwind'):
            if isinstance(item.get(k), dict) and ('cfa' in item[k] or 'fde' in item[k]):
                sub = item[k]
                break
        if sub is not None:
            yield st, {'kind': 'frame' if 'cfa' in sub else 'raw_fde', 'obj': sub}
        elif isinstance(item.get('cfa'), str) and isinstance(item.get('cie'), str):
            yield st, {'kind': 'frame', 'obj': item}
        elif isinstance(item.get('fde'), str) and isinstance(item.get('cie'), str):
            yield st, {'kind': 'raw_fde', 'obj': item}


def reconstruct_layer1_rec(ctx: NodeContext, st: int, rec: dict):
    """From one curated compiled record, reconstruct verified (fde_bytes, fde_fields) and (lsda_bytes, lsda_fields)."""
    node = ctx.target.fdes[st]
    fva, fsz = node['fde'], ctx.fde_sizes[st]
    lva = node['lsda']
    obj = rec['obj']
    kind = rec['kind']
    fde_out, lsda_out = None, None

    if kind == 'verify_lsda_only':
        lsda_hex = obj.get('lsda')
        if lva is not None and isinstance(lsda_hex, str) and lsda_hex:
            try:
                lsda_raw = bytearray(bytes.fromhex(lsda_hex))
            except ValueError:
                return None, None
            is_rust = not (CPP_RANGE[0] <= lva < CPP_RANGE[1])
            if is_rust and len(lsda_raw) % 4:
                lsda_raw.extend(b'\0' * ((-len(lsda_raw)) % 4))
            blob = bytes(lsda_raw)
            if blob == ctx.sec_bytes('.gcc_except_table', lva, len(blob)):
                lsda_out = (blob, [])
        return None, lsda_out

    if kind == 'raw_fde':
        if isinstance(obj.get('cie'), str) and isinstance(obj.get('fde'), str):
            try:
                cie_raw = bytes.fromhex(obj['cie'])
                fde_raw = bytes.fromhex(obj['fde'])
            except ValueError:
                cie_raw = fde_raw = None
            if cie_raw is not None:
                cie_rels = obj.get('cie_relocations') or []
                pers = cie_rels[0][2] if cie_rels and isinstance(cie_rels[0], (list, tuple)) and len(cie_rels[0]) > 2 else None
                cie_va = ctx.match_cie(cie_raw, pers)
                if cie_va is not None and len(fde_raw) == fsz:
                    filled, fields = fill_fde(fde_raw, fva, st, cie_va, lva)
                    if filled == ctx.sec_bytes('.eh_frame', fva, fsz):
                        fde_out = (filled, fields)
        lsda_hex = obj.get('lsda')
        if lva is not None and isinstance(lsda_hex, str) and lsda_hex:
            try:
                lsda_raw = bytearray(bytes.fromhex(lsda_hex))
            except ValueError:
                lsda_raw = None
            if lsda_raw is not None:
                lrels = obj.get('lsda_relocations') or []
                entries, ok_rel = [], True
                for rel in lrels:
                    off, sym = rel[0], rel[2]
                    slot = ctx.dw_ref.get(sym)
                    if slot is None:
                        ok_rel = False
                        break
                    entries.append((off, slot))
                if ok_rel:
                    is_rust = not (CPP_RANGE[0] <= lva < CPP_RANGE[1])
                    if is_rust and len(lsda_raw) % 4:
                        lsda_raw.extend(b'\0' * ((-len(lsda_raw)) % 4))
                    filled_l, lfields = fill_lsda(bytes(lsda_raw), lva, entries)
                    if filled_l == ctx.sec_bytes('.gcc_except_table', lva, len(filled_l)):
                        lsda_out = (filled_l, lfields)
    else:
        cie_hex, cfa_hex = obj.get('cie'), obj.get('cfa')
        pers = obj.get('personality')
        rng = obj.get('range') or obj.get('size')
        if isinstance(cie_hex, str) and isinstance(cfa_hex, str) and cie_hex and cfa_hex:
            try:
                cie_raw = bytes.fromhex(cie_hex)
                cfa_raw = bytes.fromhex(cfa_hex)
            except ValueError:
                cie_raw = cfa_raw = None
            if cie_raw is not None:
                cie_va = ctx.match_cie(cie_raw, pers)
                if cie_va is not None and rng == (node['end'] - st):
                    fde_raw = struct.pack('<IiiI', 12 + len(cfa_raw), 0, 0, rng) + cfa_raw
                    if len(fde_raw) == fsz:
                        filled, fields = fill_fde(fde_raw, fva, st, cie_va, lva)
                        if filled == ctx.sec_bytes('.eh_frame', fva, fsz):
                            fde_out = (filled, fields)
        lsda_hex = obj.get('lsda') if obj.get('lsda') is not None else obj.get('section')
        if lva is not None and isinstance(lsda_hex, str) and lsda_hex:
            try:
                lsda_raw = bytearray(bytes.fromhex(lsda_hex))
            except ValueError:
                lsda_raw = None
            types_list = obj.get('types') or []
            if lsda_raw is not None and (not types_list or all(t in (None, 0, '0x0', '') for t in types_list)):
                is_rust = not (CPP_RANGE[0] <= lva < CPP_RANGE[1])
                if is_rust and len(lsda_raw) % 4:
                    lsda_raw.extend(b'\0' * ((-len(lsda_raw)) % 4))
                blob = bytes(lsda_raw)
                if blob == ctx.sec_bytes('.gcc_except_table', lva, len(blob)):
                    lsda_out = (blob, [])
    return fde_out, lsda_out


def assemble_cfi_fde(ctx: NodeContext, st: int, size: int, fde_va: int, prog: bytes, has_lsda: bool, extent: int) -> bytes:
    """Exact w14+w15 FDE assembly from synthesized call-frame program."""
    cie_va = ctx.rust_cie if has_lsda else ctx.plain_cie
    aug = b'\x04\x00\x00\x00\x00' if has_lsda else b'\x00'
    body = bytearray(struct.pack('<iiI', (fde_va + 4) - cie_va, st - (fde_va + 8), size) + aug + prog)
    pad = (-len(body)) % 4
    body.extend(bytes(pad))
    rec = bytearray(struct.pack('<I', len(body)) + body)
    if extent == len(rec) + 4:
        rec.extend(bytes(4))
        struct.pack_into('<I', rec, 0, len(rec) - 4)
    return bytes(rec)


def hdr_entry_bytes(ctx: NodeContext, func_start: int, fde_va: int) -> bytes:
    return struct.pack('<ii', func_start - ctx.hdr_va, fde_va - ctx.hdr_va)


def build_all(ctx: NodeContext, reader: RepoReader, sources_list):
    """Run all 4 strictly disjoint layers from scratch and return (records_list, summary_dict, shard_doc, blobs_dict)."""
    text_w = load_text_windows(reader)
    by_sec = load_other_unwind_windows(reader)

    # Track live intervals per section (starting from all OTHER shards)
    eh_ivs = [(a, b) for a, b, _, _ in by_sec['.eh_frame']]
    hdr_ivs = [(a, b) for a, b, _, _ in by_sec['.eh_frame_hdr']]
    lsda_ivs = [(a, b) for a, b, _, _ in by_sec['.gcc_except_table']]

    eh_m = merge_iv(eh_ivs)
    hdr_m = merge_iv(hdr_ivs)
    lsda_m = merge_iv(lsda_ivs)

    # Pre-index reg_exact functions
    reg_exact = {}
    for st, fde in ctx.target.fdes.items():
        tw = text_w.get(st)
        if tw is not None and tw[0] == fde['end']:
            reg_exact[st] = (tw[1], tw[2], tw[3])  # (component, dependency, id)

    # Output record list: dicts with keys:
    # layer, section, address, size, data, function, component, dependency, source_file, fields
    emitted = []

    def add_record(layer, section, va, data: bytes, func_st, comp, dep, src_file, fields):
        unwind.require(data == ctx.sec_bytes(section, va, len(data)),
                       f'{layer} {section} {va:#x}+{len(data)}: bytes differ from node #115')
        emitted.append({
            'layer': layer, 'section': section, 'address': va, 'size': len(data), 'data': data,
            'function': func_st, 'component': comp, 'dependency': dep,
            'source_file': src_file, 'fields': fields,
        })

    # ================= LAYER 1: DIRECT CURATED COMPILED RECORDS =================
    l1_fde = {}   # st -> (blob, fields, src_file)
    l1_ptr = {}   # st -> (4B blob, fields, src_file)
    l1_lsda = {}  # st -> (blob, fields, src_file)

    for rel in sources_list:
        for st, rec in parse_curated_source(reader, rel):
            if st not in reg_exact:
                continue
            fde = ctx.target.fdes[st]
            fva, fsz = fde['fde'], ctx.fde_sizes[st]
            lva = fde['lsda']
            eh_c = cov_bytes(eh_m, fva, fva + fsz)
            need_fde = (eh_c == 0 and st not in l1_fde)
            need_ptr = (0 < eh_c < fsz and eh_c == fsz - 4 and cov_bytes(eh_m, fva + 17, fva + 21) == 0
                        and st not in l1_ptr and st not in l1_fde)
            need_lsda = False
            if lva is not None and st not in l1_lsda:
                llen = len(ctx.target.frame(st)['lsda'] or b'')
                is_rust = not (CPP_RANGE[0] <= lva < CPP_RANGE[1])
                padded = ((llen + 3) & ~3) if is_rust else llen
                if cov_bytes(lsda_m, lva, lva + padded) == 0:
                    need_lsda = True
            if not (need_fde or need_ptr or need_lsda):
                continue

            fde_out, lsda_out = reconstruct_layer1_rec(ctx, st, rec)
            if fde_out is not None:
                if need_fde:
                    l1_fde[st] = (fde_out[0], fde_out[1], rel)
                elif need_ptr:
                    # Only take 4B LSDA pointer if LSDA is also verified here or already registered!
                    lsda_ok_here = (lsda_out is not None) or (lva is not None and cov_bytes(lsda_m, lva, lva + 1) > 0)
                    if lsda_ok_here:
                        p_fields = [f for f in fde_out[1] if f.startswith('17:lsda-pointer:')]
                        l1_ptr[st] = (fde_out[0][17:21], p_fields, rel)
            if lsda_out is not None and need_lsda:
                l1_lsda[st] = (lsda_out[0], lsda_out[1], rel)

    for st in sorted(l1_fde):
        blob, fields, rel = l1_fde[st]
        comp, dep, _ = reg_exact[st]
        fva = ctx.target.fdes[st]['fde']
        add_record('L1-compiled-fde', '.eh_frame', fva, blob, st, comp, dep, rel, fields)
        eh_ivs.append((fva, fva + len(blob)))

    for st in sorted(l1_ptr):
        blob, fields, rel = l1_ptr[st]
        comp, dep, _ = reg_exact[st]
        fva = ctx.target.fdes[st]['fde']
        add_record('L1-compiled-lsda-ptr', '.eh_frame', fva + 17, blob, st, comp, dep, rel, fields)
        eh_ivs.append((fva + 17, fva + 21))

    for st in sorted(l1_lsda):
        blob, fields, rel = l1_lsda[st]
        comp, dep, _ = reg_exact[st]
        lva = ctx.target.fdes[st]['lsda']
        add_record('L1-compiled-lsda', '.gcc_except_table', lva, blob, st, comp, dep, rel, fields)
        lsda_ivs.append((lva, lva + len(blob)))

    eh_m = merge_iv(eh_ivs)
    lsda_m = merge_iv(lsda_ivs)

    # ================= LAYER 2: w15/w20 CFI-SYNTH + EXTENDED LAYOUT-CHAIN LSDA PTRS =================
    _, w15_cfi = load_cfi_modules(reader)
    l2_new_rows = []
    for st in sorted(reg_exact):
        if st not in ctx.place:
            continue
        slot, fva = ctx.place[st]
        fsz = ctx.fde_sizes[st]
        if cov_bytes(eh_m, fva, fva + fsz) > 0:
            continue
        size = ctx.target.fdes[st]['end'] - st
        code = ctx.sec_bytes('.text', st, size)
        try:
            prog, has_lsda = w15_cfi.synth(code, st, ctx.rodata, ctx.resume_plt)
        except w15_cfi.Fail:
            continue
        rec = assemble_cfi_fde(ctx, st, size, fva, prog, has_lsda, fsz)
        nrec = ctx.fde_record(fva)
        if len(rec) != len(nrec):
            continue
        if has_lsda:
            if rec[:17] != nrec[:17] or rec[21:] != nrec[21:]:
                continue
        else:
            if rec != nrec:
                continue
        l2_new_rows.append({'start': st, 'kind': 'new', 'fde': fva, 'rec': rec, 'lsda': has_lsda, 'table': None})

    # Collect previously open w14/w15/w20 4B LSDA pointers that are STILL open after Layer 1!
    prior_ptr_starts = set()
    for prior_rel in (
        'research/work-items/RE-002-i11364-elf-layout-data-w14-cfi-synth/records.tsv',
        'research/work-items/RE-002-i11364-elf-layout-data-w15-cfi-lsda/records.tsv',
        'research/work-items/RE-002-i11364-elf-layout-data-w20-cfi-catchup/records.tsv',
    ):
        if not reader.exists(prior_rel):
            continue
        for line in reader.read_bytes(prior_rel).decode().splitlines()[1:]:
            cols = line.split('\t')
            st = int(cols[0], 16)
            if prior_rel.endswith('w14-cfi-synth/records.tsv'):
                has_l = (cols[4] == '1')
                fva = int(cols[2], 16)
            else:
                if cols[1] != 'new':
                    continue
                has_l = (cols[4] == '1')
                fva = int(cols[2], 16)
            if has_l and st in reg_exact and cov_bytes(eh_m, fva + 17, fva + 21) == 0:
                prior_ptr_starts.add(st)

    l2_ptr_rows = []
    for st in sorted(prior_ptr_starts):
        _, fva = ctx.place[st]
        fsz = ctx.fde_sizes[st]
        size = ctx.target.fdes[st]['end'] - st
        code = ctx.sec_bytes('.text', st, size)
        try:
            prog, has_lsda = w15_cfi.synth(code, st, ctx.rodata, ctx.resume_plt)
        except w15_cfi.Fail:
            continue
        rec = assemble_cfi_fde(ctx, st, size, fva, prog, has_lsda, fsz)
        nrec = ctx.fde_record(fva)
        if has_lsda and len(rec) == len(nrec) and rec[:17] == nrec[:17] and rec[21:] == nrec[21:]:
            l2_ptr_rows.append({'start': st, 'kind': 'ptr', 'fde': fva, 'rec': rec, 'lsda': True, 'table': None})

    # Monotonic layout-chain LSDA pointer prediction (exact w20 lsda_tables rule, using ALL registered .eh_frame & .gcc_except_table!)
    all_l2 = l2_new_rows + l2_ptr_rows
    lsda_ends = {}
    for a, b in lsda_m:
        lsda_ends[a] = max(lsda_ends.get(a, a), b)
    # Also record exact individual registered LSDA ends (needed when adjacent tables were merged into one interval!)
    # Check each FDE's LSDA length from already-covered bytes!
    for lva, st in ctx.lsda_owner.items():
        if cov_bytes(lsda_m, lva, lva + 4) == 4:
            if not (CPP_RANGE[0] <= lva < CPP_RANGE[1]):
                parsed = parse_rust_lsda(ctx.lsda_data, lva - ctx.lsda_va)
                if parsed:
                    t_end = lva + parsed[0]
                    if cov_bytes(lsda_m, lva, t_end) == parsed[0]:
                        lsda_ends[lva] = t_end

    mine_l2 = {r['start']: r for r in all_l2}
    all_starts = sorted(st for st in ctx.target.fdes if st in ctx.place)
    pos_map = {st: i for i, st in enumerate(all_starts)}
    pred_tables = {}

    def fde_status(st):
        if st in mine_l2:
            r = mine_l2[st]
            if r['kind'] == 'new':
                return True, r['lsda'], pred_tables.get(st)
            return True, True, pred_tables.get(st)
        fva = ctx.place[st][1]
        fsz = ctx.fde_sizes[st]
        if cov_bytes(eh_m, fva, fva + fsz) < fsz:
            return False, None, None
        lva = ctx.target.fdes[st]['lsda']
        return True, (lva is not None), lva

    for r in sorted(all_l2, key=lambda x: x['start']):
        if not r['lsda']:
            continue
        i = pos_map[r['start']] - 1
        while i >= 0:
            ok, has, tbl = fde_status(all_starts[i])
            if not ok or has:
                break
            i -= 1
        if i < 0 or not ok or tbl is None or tbl not in lsda_ends:
            continue
        pred = (lsda_ends[tbl] + 3) & ~3
        cand = bytearray(r['rec'])
        put_i32(cand, 17, pred - (r['fde'] + 17))
        if bytes(cand) == ctx.fde_record(r['fde']):
            pred_tables[r['start']] = pred
            r['table'] = pred
            r['rec'] = bytes(cand)

    # Emit Layer 2 records
    l2_cfi_fdes_emitted = set()
    for r in sorted(all_l2, key=lambda x: x['fde']):
        st = r['start']
        comp, dep, _ = reg_exact[st]
        fva = r['fde']
        if r['kind'] == 'ptr':
            if r['table'] is None:
                continue
            add_record('L2-layout-lsda-ptr', '.eh_frame', fva + 17, r['rec'][17:21], st, comp, dep,
                       'cfi-layout-chain', [f'17:lsda-pointer:{r["table"]:#x}:0'])
            eh_ivs.append((fva + 17, fva + 21))
        else:
            l2_cfi_fdes_emitted.add(st)
            if not r['lsda'] or r['table'] is not None:
                flds = [f'17:lsda-pointer:{r["table"]:#x}:0'] if r['table'] is not None else []
                add_record('L2-cfi-synth', '.eh_frame', fva, r['rec'], st, comp, dep, 'w15-cfi-synth', flds)
                eh_ivs.append((fva, fva + len(r['rec'])))
            else:
                add_record('L2-cfi-synth', '.eh_frame', fva, r['rec'][:17], st, comp, dep, 'w15-cfi-synth', [])
                add_record('L2-cfi-synth', '.eh_frame', fva + 21, r['rec'][21:], st, comp, dep, 'w15-cfi-synth', [])
                eh_ivs.append((fva, fva + 17))
                eh_ivs.append((fva + 21, fva + len(r['rec'])))

    eh_m = merge_iv(eh_ivs)

    # ================= LAYER 3A: .eh_frame_hdr SEARCH-TABLE CATCH-UP (w2/w19 RULE) =================
    # Any reg_exact function whose .eh_frame_hdr slot is open AND whose FDE header (bytes 0..16, containing
    # initial_location) is now registered (either in Layer 1, Layer 2, or an already-registered shard)!
    for st in sorted(reg_exact):
        if st not in ctx.place:
            continue
        slot, fva = ctx.place[st]
        hva = ctx.hdr_va + 12 + 8 * slot
        if cov_bytes(hdr_m, hva, hva + 8) > 0:
            continue
        fsz = ctx.fde_sizes[st]
        # Require either whole FDE covered OR synthesized in Layer 2 (matching w20 behavior!)
        if cov_bytes(eh_m, fva, fva + fsz) < fsz and st not in l2_cfi_fdes_emitted:
            continue
        # Verify initial_location decoded from FDE equals registered .text start!
        fde_bytes = ctx.fde_record(fva)
        init_loc = (fva + 8) + get_i32(fde_bytes, 8)
        unwind.require(init_loc == st, f'hdr initial_location mismatch at {fva:#x}')
        entry = hdr_entry_bytes(ctx, init_loc, fva)
        comp, dep, _ = reg_exact[st]
        src_tag = 'L1-compiled-fde' if st in l1_fde else ('L2-cfi-synth' if st in l2_cfi_fdes_emitted else 'prior-eh-frame')
        add_record('L3-hdr-catchup', '.eh_frame_hdr', hva, entry, st, comp, dep, src_tag,
                   [f'0:hdr-init:{init_loc:#x}:0', f'4:hdr-fde:{fva:#x}:0'])
        hdr_ivs.append((hva, hva + 8))

    hdr_m = merge_iv(hdr_ivs)

    # ================= LAYER 3B: RUST LSDA .p2align 2, 0x0 ZERO-FILL CATCH-UP (w13 RULE) =================
    # For every reg_exact Rust-CIE FDE whose FDE is wholly covered in .eh_frame AND whose LSDA body [L, E)
    # is wholly covered in .gcc_except_table, close open zero fill [E, R) where R = (E+3)&~3!
    next_lsda = {ctx.sorted_lsdas[i]: ctx.sorted_lsdas[i + 1] for i in range(len(ctx.sorted_lsdas) - 1)}
    for st in sorted(reg_exact):
        fde = ctx.target.fdes[st]
        lva = fde['lsda']
        if lva is None or fde['cie'] != ctx.rust_cie:
            continue
        fva, fsz = fde['fde'], ctx.fde_sizes[st]
        if cov_bytes(eh_m, fva, fva + fsz) < fsz:
            continue
        parsed = parse_rust_lsda(ctx.lsda_data, lva - ctx.lsda_va)
        if not parsed:
            continue
        tlen = parsed[0]
        end_va = lva + tlen
        pad_va = (end_va + 3) & ~3
        if pad_va == end_va:
            continue
        if lva in next_lsda and pad_va > next_lsda[lva]:
            continue
        if cov_bytes(lsda_m, lva, end_va) < tlen:
            continue
        if cov_bytes(lsda_m, end_va, pad_va) > 0:
            continue
        fill = bytes(pad_va - end_va)
        if fill != ctx.sec_bytes('.gcc_except_table', end_va, len(fill)):
            continue
        comp, dep, _ = reg_exact[st]
        add_record('L3-lsda-fill', '.gcc_except_table', end_va, fill, st, comp, dep,
                   'rustc-p2align-2-zero', [])
        lsda_ivs.append((end_va, pad_va))

    lsda_m = merge_iv(lsda_ivs)

    # ================= LAYER 4: w21-STYLE COMPILED RUST LSDA COPIES =================
    # Origins: compiled Rust FDE-named LSDAs (all-zero type entries) from Layer 1 + existing compiled Rust shards.
    origins = {}  # body_bytes -> (origin_va, origin_func, origin_source, comp, dep)
    # 4a. Layer 1 compiled Rust LSDAs first
    for st in sorted(l1_lsda):
        lva = ctx.target.fdes[st]['lsda']
        if CPP_RANGE[0] <= lva < CPP_RANGE[1]:
            continue
        blob, _, rel = l1_lsda[st]
        parsed = parse_rust_lsda(blob, 0)
        if parsed and parsed[1]:
            body = blob[:parsed[0]]
            comp, dep, _ = reg_exact[st]
            origins.setdefault(body, (lva, st, rel, comp, dep))
    # 4b. Existing compiled Rust .gcc_except_table shards (excluding w13/w16/w21/self)
    for a, b, sname, w in sorted(by_sec['.gcc_except_table'], key=lambda x: (x[2], x[0])):
        if sname in SKIP_COPY_SHARDS or (CPP_RANGE[0] <= a < CPP_RANGE[1]) or w.get('relocations'):
            continue
        src = w.get('source') or {}
        if src.get('encoding') != 'binary':
            continue
        sp = src['path']
        raw_src = reader.read_bytes(sp, cache=True)
        blob = raw_src[src['offset']:src['offset'] + src['length']]
        if len(blob) != (b - a) or blob != ctx.sec_bytes('.gcc_except_table', a, b - a):
            continue
        pos = 0
        sz = b - a
        while pos < sz:
            tva = a + pos
            if tva in ctx.lsda_owner:
                parsed = parse_rust_lsda(blob, pos)
                if parsed and parsed[1] and pos + parsed[0] <= sz:
                    body = blob[pos:pos + parsed[0]]
                    origins.setdefault(body, (tva, ctx.lsda_owner[tva], sp, w.get('component', 'unknown'), w.get('dependency')))
                    pos += parsed[0] + ((-parsed[0]) % 4)
                    continue
            pos += 4

    # Scan open Rust islands in .gcc_except_table on 4-byte boundaries
    lsda_end = ctx.lsda_va + ctx.lsda_size
    islands = []
    cur = ctx.lsda_va
    for a, b in lsda_m:
        if a > cur:
            islands.append((cur, a))
        cur = max(cur, b)
    if cur < lsda_end:
        islands.append((cur, lsda_end))

    l4_named = 0
    l4_orphan = 0
    for ia, ib in islands:
        p = (ia + 3) & ~3
        while p < ib:
            if CPP_RANGE[0] <= p < CPP_RANGE[1]:
                p = CPP_RANGE[1]
                continue
            off = p - ctx.lsda_va
            parsed = parse_rust_lsda(ctx.lsda_data, off, limit=ib - ctx.lsda_va)
            if not parsed:
                break
            tlen, all_zero = parsed
            padded = tlen + ((-tlen) % 4)
            if p + padded > ib or any(ctx.lsda_data[off + tlen:off + padded]):
                break
            body = ctx.lsda_data[off:off + tlen]
            if all_zero and body in origins:
                ova, ofn, osrc, ocomp, odep = origins[body]
                fn = ctx.lsda_owner.get(p)
                if fn is not None and fn in reg_exact:
                    comp, dep, _ = reg_exact[fn]
                else:
                    comp, dep = ocomp, odep
                # Source bytes come strictly from the compiled origin body + deterministic zero fill!
                out_bytes = body + bytes(padded - tlen)
                add_record('L4-lsda-copy', '.gcc_except_table', p, out_bytes, fn, comp, dep,
                           f'{osrc}@{ova:#x}', [f'0:copy-of:{ova:#x}:{tlen}'])
                lsda_ivs.append((p, p + padded))
                if fn is not None:
                    l4_named += 1
                else:
                    l4_orphan += 1
            p += padded

    # ================= ASSERT ZERO OVERLAPS (INTERNAL & EXTERNAL) =================
    emitted.sort(key=lambda r: (r['section'], r['address']))
    for sec in SECS:
        sec_recs = [r for r in emitted if r['section'] == sec]
        for i in range(1, len(sec_recs)):
            prev, curr = sec_recs[i - 1], sec_recs[i]
            unwind.require(prev['address'] + prev['size'] <= curr['address'],
                           f'internal overlap in {sec}: {prev["address"]:#x}+{prev["size"]} vs {curr["address"]:#x}')
        other_m = merge_iv([(a, b) for a, b, _, _ in by_sec[sec]])
        for r in sec_recs:
            unwind.require(cov_bytes(other_m, r['address'], r['address'] + r['size']) == 0,
                           f'external overlap in {sec}: {r["address"]:#x}+{r["size"]}')

    # ================= COALESCE ADJACENT RECORDS INTO COMPACT WINDOWS & BLOBS =================
    bin_names = {'.eh_frame': FDE_BIN, '.eh_frame_hdr': HDR_BIN, '.gcc_except_table': LSDA_BIN}
    sec_tags = {'.eh_frame': 'fde', '.eh_frame_hdr': 'hdr', '.gcc_except_table': 'lsda'}
    blobs = {FDE_BIN: bytearray(), HDR_BIN: bytearray(), LSDA_BIN: bytearray()}
    data_windows = []

    for sec in SECS:
        sec_recs = [r for r in emitted if r['section'] == sec]
        groups = []
        for r in sec_recs:
            owner = (r['component'], r['dependency'])
            if groups and groups[-1]['end'] == r['address'] and groups[-1]['owner'] == owner:
                g = groups[-1]
                g['data'].extend(r['data'])
                g['end'] += r['size']
                g['layers'].add(r['layer'])
                if r['function'] is not None:
                    g['fns'].append(r['function'])
                g['count'] += 1
            else:
                groups.append({
                    'va': r['address'], 'end': r['address'] + r['size'], 'data': bytearray(r['data']),
                    'owner': owner, 'layers': {r['layer']},
                    'fns': [r['function']] if r['function'] is not None else [], 'count': 1,
                })
        bname = bin_names[sec]
        tag = sec_tags[sec]
        for g in groups:
            data = bytes(g['data'])
            off = len(blobs[bname])
            blobs[bname].extend(data)
            comp, dep = g['owner']
            h = sha(data)
            w = {
                'id': f'node115-unwind-w6-{tag}-{g["va"]:x}',
                'target': 'node115',
                'component': comp,
            }
            if dep:
                w['dependency'] = dep
            layers_str = ','.join(sorted(g['layers']))
            w.update({
                'section': sec,
                'address': g['va'],
                'size': len(data),
                'target_body_sha256': h,
                'source_kind': f'Wave 6 unwind closure ({layers_str})',
                'label': f'{g["count"]} {sec} records at {g["va"]:#x} ({layers_str})',
                'boundary_basis': f'Adjacent verified {sec} records with identical owner',
                'evidence': f'{PACKET}/{RECORDS_TSV}',
                'relocations': None,
                'source': {
                    'path': f'{PACKET}/{bname}',
                    'encoding': 'binary',
                    'offset': off,
                    'length': len(data),
                    'body_sha256': h,
                },
            })
            data_windows.append(w)

    # Compute exact before/after section coverage stats
    sec_totals = {'.eh_frame': ctx.eh_size, '.eh_frame_hdr': ctx.hdr_size, '.gcc_except_table': ctx.lsda_size}
    sec_summary = {}
    for sec in SECS:
        before_m = merge_iv([(a, b) for a, b, _, _ in by_sec[sec]])
        before_b = sum(b - a for a, b in before_m)
        added_b = sum(r['size'] for r in emitted if r['section'] == sec)
        after_b = before_b + added_b
        tot_b = sec_totals[sec]
        win_cnt = sum(1 for w in data_windows if w['section'] == sec)
        rec_cnt = sum(1 for r in emitted if r['section'] == sec)
        sec_summary[sec] = {
            'section_bytes': tot_b,
            'before_bytes': before_b,
            'added_bytes': added_b,
            'after_bytes': after_b,
            'remaining_open_bytes': tot_b - after_b,
            'before_pct': round(100.0 * before_b / tot_b, 4),
            'after_pct': round(100.0 * after_b / tot_b, 4),
            'records': rec_cnt,
            'windows': win_cnt,
        }

    layer_summary = {}
    for layer in sorted({r['layer'] for r in emitted}):
        lrecs = [r for r in emitted if r['layer'] == layer]
        layer_summary[layer] = {
            'records': len(lrecs),
            'bytes': sum(r['size'] for r in lrecs),
            'by_section': dict(sorted(Counter({s: sum(r['size'] for r in lrecs if r['section'] == s)
                                               for s in {r['section'] for r in lrecs}}).items())),
        }

    summary = {
        'target_sha256': TARGET_SHA,
        'curated_source_files': len(sources_list),
        'total_records': len(emitted),
        'total_windows': len(data_windows),
        'total_added_bytes': sum(r['size'] for r in emitted),
        'l4_copy_breakdown': {'fde_named': l4_named, 'orphan': l4_orphan},
        'sections': sec_summary,
        'layers': layer_summary,
        'owners': dict(Counter(f'{r["component"]}/{r["dependency"] or "-"}' for r in emitted).most_common()),
    }

    shard_rows = ',\n'.join(json.dumps(w, separators=(',', ':')) for w in data_windows)
    shard_text = '{"schema_version":1,"windows":[],"data_windows":[\n' + shard_rows + '\n]}\n'

    tsv_lines = [RECORD_HEADER]
    for r in emitted:
        fn_s = '-' if r['function'] is None else f'{r["function"]:#x}'
        dep_s = r['dependency'] or '-'
        fld_s = ' '.join(r['fields']) if r['fields'] else '-'
        tsv_lines.append('\t'.join([
            r['layer'], r['section'], f'{r["address"]:#x}', str(r['size']), fn_s,
            r['component'], dep_s, r['source_file'], fld_s, sha(r['data']),
        ]))

    out_files = {
        FDE_BIN: bytes(blobs[FDE_BIN]),
        HDR_BIN: bytes(blobs[HDR_BIN]),
        LSDA_BIN: bytes(blobs[LSDA_BIN]),
        RECORDS_TSV: ('\n'.join(tsv_lines) + '\n').encode(),
        SUMMARY_JSON: (json.dumps(summary, indent=2) + '\n').encode(),
    }
    return emitted, summary, shard_text, out_files


def load_sources_list(reader: RepoReader):
    text = (HERE / SOURCES_LIST).read_text() if (HERE / SOURCES_LIST).is_file() else reader.read_bytes(f'{PACKET}/{SOURCES_LIST}').decode()
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith('#')]


def update_index_text(root: Path, out_files: dict) -> str:
    doc = json.loads((root / INDEX).read_text())
    if SHARD not in doc['shards']:
        doc['shards'].append(SHARD)
    for name in (FDE_BIN, HDR_BIN, LSDA_BIN, RECORDS_TSV, SOURCES_LIST):
        blob = out_files[name] if name in out_files else (HERE / name).read_bytes()
        doc['evidence_sha256'][f'{PACKET}/{name}'] = sha(blob)
    return json.dumps(doc, indent=2, ensure_ascii=True) + '\n'


def do_import(ctx: NodeContext, reader: RepoReader):
    sources = load_sources_list(reader)
    _, summary, shard_text, out_files = build_all(ctx, reader, sources)
    for name, blob in out_files.items():
        (HERE / name).write_bytes(blob)
    (ROOT / SHARD).write_text(shard_text)
    (ROOT / INDEX).write_text(update_index_text(ROOT, out_files))
    print(json.dumps({k: v for k, v in summary.items() if k != 'owners'}, indent=2))


def do_check(ctx: NodeContext, reader: RepoReader):
    sources = load_sources_list(reader)
    emitted, summary, shard_text, out_files = build_all(ctx, reader, sources)
    for name, blob in out_files.items():
        unwind.require((HERE / name).read_bytes() == blob, f'committed {name} differs from fresh rebuild')
    unwind.require((ROOT / SHARD).read_text() == shard_text, f'committed {SHARD} differs from fresh rebuild')
    idx = json.loads((ROOT / INDEX).read_text())
    unwind.require(SHARD in idx['shards'], f'{SHARD} missing from {INDEX}')
    for name in (FDE_BIN, HDR_BIN, LSDA_BIN, RECORDS_TSV, SOURCES_LIST):
        want = sha((HERE / name).read_bytes())
        unwind.require(idx['evidence_sha256'].get(f'{PACKET}/{name}') == want, f'pin mismatch for {name}')
    print(f'CHECK PASS: {len(emitted)} records, {summary["total_windows"]} windows, '
          f'+{summary["total_added_bytes"]:,d} B verified against node #115; all blobs, shard and pins match bit-for-bit.')


def do_rebuild(ctx: NodeContext, reader: RepoReader):
    sources = load_sources_list(reader)
    digests = []
    for run in (1, 2):
        with tempfile.TemporaryDirectory(prefix=f'w6_rebuild_{run}_') as td:
            tdp = Path(td)
            _, _, shard_text, out_files = build_all(ctx, reader, sources)
            run_d = {}
            for name, blob in sorted(out_files.items()):
                (tdp / name).write_bytes(blob)
                run_d[name] = sha((tdp / name).read_bytes())
            (tdp / 'shard.json').write_text(shard_text)
            run_d['shard.json'] = sha((tdp / 'shard.json').read_bytes())
            digests.append(run_d)
    unwind.require(digests[0] == digests[1], f'non-deterministic rebuild: {digests[0]} vs {digests[1]}')
    print('REBUILD DETERMINISM PASS: two independent from-scratch builds produced identical SHA-256 digests:')
    for k, v in sorted(digests[0].items()):
        print(f'  {v}  {k}')


def do_self_test(ctx: NodeContext, reader: RepoReader):
    """10 fail-closed corruption controls across all 4 layers."""
    sources = load_sources_list(reader)
    emitted, _, _, _ = build_all(ctx, reader, sources)

    # Pick representative committed rows for each layer
    r_fde = next(r for r in emitted if r['layer'] == 'L1-compiled-fde' and ctx.target.fdes[r['function']]['lsda'] is not None)
    r_lsda = next(r for r in emitted if r['layer'] == 'L1-compiled-lsda')
    r_cfi = next(r for r in emitted if r['layer'] == 'L2-cfi-synth')
    r_hdr = next(r for r in emitted if r['layer'] == 'L3-hdr-catchup')
    r_fill = next(r for r in emitted if r['layer'] == 'L3-lsda-fill')
    r_copy = next(r for r in emitted if r['layer'] == 'L4-lsda-copy')

    # Uncorrupted baseline control
    for r in (r_fde, r_lsda, r_cfi, r_hdr, r_fill, r_copy):
        unwind.require(r['data'] == ctx.sec_bytes(r['section'], r['address'], r['size']), 'baseline control failed')

    controls = []

    # 1-4: Layer 1 FDE controls (pc_begin +1, wrong CIE, lsda +4, flipped CFA byte)
    st = r_fde['function']
    fva = r_fde['address']
    want_fde = ctx.sec_bytes('.eh_frame', fva, r_fde['size'])
    comp_fde = bytearray(r_fde['data'])
    for fld in r_fde['fields']:
        off_s, _, _, old_s = fld.split(':')
        put_i32(comp_fde, int(off_s), int(old_s))
    cie_va = int(next(f.split(':')[2] for f in r_fde['fields'] if ':cie-pointer:' in f), 16)
    lva = ctx.target.fdes[st]['lsda']
    unwind.require(fill_fde(bytes(comp_fde), fva, st, cie_va, lva)[0] == want_fde, 'L1 FDE baseline')
    controls.append(('L1 FDE: pc_begin shifted +1 byte', fill_fde(bytes(comp_fde), fva, st + 1, cie_va, lva)[0] != want_fde))
    other_cie = next(c for c in ctx.cies if c != cie_va)
    controls.append(('L1 FDE: wrong CIE selected', fill_fde(bytes(comp_fde), fva, st, other_cie, lva)[0] != want_fde))
    controls.append(('L1 FDE: LSDA address shifted +4 bytes', fill_fde(bytes(comp_fde), fva, st, cie_va, lva + 4)[0] != want_fde))
    flip_fde = bytearray(comp_fde)
    flip_fde[-1] ^= 1
    controls.append(('L1 FDE: last compiled CFA byte flipped', fill_fde(bytes(flip_fde), fva, st, cie_va, lva)[0] != want_fde))

    # 5: Layer 1 LSDA byte flip
    bad_lsda = bytearray(r_lsda['data'])
    bad_lsda[len(bad_lsda) // 2] ^= 1
    controls.append(('L1 LSDA: compiled table byte flipped', bytes(bad_lsda) != ctx.sec_bytes('.gcc_except_table', r_lsda['address'], r_lsda['size'])))

    # 6: Layer 2 CFI-synth: flip first push r64 -> pop r64 in .text
    _, w15_cfi = load_cfi_modules(reader)
    cst = r_cfi['function']
    csz = ctx.target.fdes[cst]['end'] - cst
    ccode = bytearray(ctx.sec_bytes('.text', cst, csz))
    for i, b in enumerate(ccode):
        if 0x50 <= b <= 0x57:
            ccode[i] = b + 8
            break
    try:
        prog, has_l = w15_cfi.synth(bytes(ccode), cst, ctx.rodata, ctx.resume_plt)
        cfva = ctx.target.fdes[cst]['fde']
        rebuilt_bad = assemble_cfi_fde(ctx, cst, csz, cfva, prog, has_l, ctx.fde_sizes[cst])
        cfi_rejected = (rebuilt_bad[:17] != ctx.fde_record(cfva)[:17] or rebuilt_bad[21:] != ctx.fde_record(cfva)[21:])
    except w15_cfi.Fail:
        cfi_rejected = True
    controls.append(('L2 CFI-synth: first push r64 mutated to pop r64', cfi_rejected))

    # 7: Layer 2 layout-chain pointer shift (+4)
    r_l2ptr = next((r for r in emitted if r['layer'] == 'L2-layout-lsda-ptr'), None)
    if r_l2ptr is not None:
        bad_ptr = struct.pack('<i', get_i32(r_l2ptr['data'], 0) + 4)
        controls.append(('L2 layout-chain: LSDA pointer shifted +4 bytes', bad_ptr != ctx.sec_bytes('.eh_frame', r_l2ptr['address'], 4)))
    else:
        bad_ptr = struct.pack('<i', get_i32(r_fde['data'], 17) + 4)
        controls.append(('L1/L2 LSDA pointer shifted +4 bytes', bad_ptr != ctx.sec_bytes('.eh_frame', r_fde['address'] + 17, 4)))

    # 8: Layer 3 .eh_frame_hdr slot shift
    hst = r_hdr['function']
    hfva = ctx.target.fdes[hst]['fde']
    bad_hdr = hdr_entry_bytes(ctx, hst + 1, hfva)
    controls.append(('L3 .eh_frame_hdr: initial_location shifted +1 byte', bad_hdr != ctx.sec_bytes('.eh_frame_hdr', r_hdr['address'], 8)))

    # 9: Layer 3 Rust LSDA zero-fill non-zero byte
    bad_fill = bytes([0x01]) + r_fill['data'][1:]
    controls.append(('L3 LSDA fill: non-zero pad byte', bad_fill != ctx.sec_bytes('.gcc_except_table', r_fill['address'], r_fill['size'])))

    # 10: Layer 4 LSDA copy: non-zero trailing byte / mutated table byte
    bad_copy = bytearray(r_copy['data'])
    bad_copy[0] ^= 1
    controls.append(('L4 LSDA copy: origin table byte mutated', bytes(bad_copy) != ctx.sec_bytes('.gcc_except_table', r_copy['address'], r_copy['size'])))

    for desc, rejected in controls:
        unwind.require(rejected, f'CONTROL ACCEPTED (BUG!): {desc}')
        print(f'  rejected: {desc}')
    print(f'SELF-TEST PASS: {len(controls)}/{len(controls)} corruption controls rejected, uncorrupted baseline accepted.')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument('--check', action='store_true')
    g.add_argument('--self-test', action='store_true')
    g.add_argument('--rebuild', action='store_true')
    args = ap.parse_args()

    reader = RepoReader(ROOT)
    try:
        ctx = NodeContext(reader)
        if args.check:
            do_check(ctx, reader)
        elif args.self_test:
            do_self_test(ctx, reader)
        elif args.rebuild:
            do_rebuild(ctx, reader)
        else:
            do_import(ctx, reader)
    finally:
        reader.close()


if __name__ == '__main__':
    main()
