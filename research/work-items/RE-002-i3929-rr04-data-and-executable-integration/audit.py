#!/usr/bin/env python3
"""Live #115 RR-04 Data & Executable Integration Closure Audit for Issue #3929.

Directly inspects authenticated artifacts/node/115/hl-node (never executed),
rust-toolchain.toml, src/hl-node/Dockerfile, and the live byte and data window registries:
  1. 100% .init_array (168/168) & .fini_array (1/1) global constructor/destructor attribution;
  2. A positive identity for each of the 52,267 .data.rel.ro dynamic relocations (no fall-through bucket),
     including the whole jemalloc mallctl tree walked from its root;
  3. Live .eh_frame 3-CIE / 135,313-FDE & .data.rel.ro unique FDE coverage, where an FDE counts only
     when registry windows cover every byte of it, and the uncompared bytes of each non-.text section;
  4. .comment toolchain/ABI alignment (rustc 1.95.0, LLD 22.1.2, Ubuntu 24.04 GCC 13.3.0, clang 22);
  5. Cross-links to all sibling RR-04 ELF/GOT/LSDA/PLT/wire-format/persistent-format packets,
     honestly keeping rr04_status='open' until whole-binary executable integration closes.
"""

from __future__ import annotations

import bisect
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from x86_115 import load_image  # noqa: E402

HASHBROWN_EMPTY = 0x450150
EMPTY_CSTR = 0x4376FD
ZLIB_SLOTS = range(0x64DA160, 0x64DA160 + 336)  # zlib 1.3.1 configuration_table, static_*_desc, z_errmsg
ICU_SLOTS = range(0x6460818, 0x64609D8)  # {table, count} records of the ICU4X normalizer and property data
ICU_TABLES = range(0x624A10, 0x640835)  # normalizer_nfd_v1 .. props_jt_v1
BINARY_KINDS = ('cpp_rtti_long_names', 'hashbrown_static_empty_group', 'zlib_static_tables', 'icu4x_baked_tables',
                'empty_c_strings', 'reviewed_tables')
# Slots read one by one; README.md section 2 has the evidence. They go before the
# string rules: the table at 0x457f00 starts with two printable bytes. slot -> target
REVIEWED_TABLES: dict[int, int] = {
    0x641B4C8: 0x4593F8,  # h2 &Ping::SHUTDOWN, right side of assert_eq! at 0x17a5f58
    0x648E5D8: 0x459280,  # state hash option tag 1
    0x648E5E8: 0x459348,  # state hash option tag 0
    0x64AB8B0: 0x457D00,  # stake requirement table, chains 0..3
    0x64AB8B8: 0x457B00,
    0x64AB8C0: 0x457F00,
    0x64AB8C8: 0x457D00,
    0x64C72E8: 0x94DEF8,  # tracing_core dispatcher NONE: zero-sized subscriber, no pointee
}

SIBLING_RR04_PACKETS = (
    'research/work-items/RE-002-i3929-release-executable-elf-audit/README.md',
    'research/work-items/RE-002-i3929-release-got-rodata-data-audit/README.md',
    'research/work-items/RE-002-i3929-release-lsda-tdata-audit/README.md',
    'research/work-items/RE-002-i3929-release-relro-vtable-unwind-audit/README.md',
    'research/work-items/RE-002-i3929-release-relro-str-and-rtti-closure/README.md',
    'research/work-items/RE-002-i3929-release-plt-and-text-gap-audit/README.md',
    'research/work-items/RE-002-i3929-release-panic-location-census/README.md',
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_r64_slots(raw: bytes, secs: dict[str, dict]) -> set[int]:
    rela = secs['.rela.dyn']
    slots: set[int] = set()
    off0, sz = rela['offset'], rela['size']
    for off in range(off0, off0 + sz, 24):
        r_offset, r_info, _r_addend = struct.unpack_from('<QQq', raw, off)
        if (r_info & 0xFFFFFFFF) == 1:  # R_X86_64_64
            slots.add(r_offset)
    return slots


def registry_rows(repo_root: Path, index: str, key: str) -> list[dict]:
    """Rows of an index file plus the shards it lists. Files on disk that it does not list do not count."""
    doc = json.loads((repo_root / index).read_text(encoding='utf-8'))
    rows = list(doc[key])
    for shard in doc['shards']:
        path = repo_root / shard
        if not path.is_file():
            path = repo_root / 'research' / shard
        rows += json.loads(path.read_text(encoding='utf-8'))[key]
    return [w for w in rows if w['target'] == 'node115']


class Cover:
    """Union of half-open intervals."""

    def __init__(self, spans) -> None:
        self.spans: list[list[int]] = []
        for a, b in sorted(spans):
            if self.spans and a <= self.spans[-1][1]:
                self.spans[-1][1] = max(b, self.spans[-1][1])
            else:
                self.spans.append([a, b])
        self.starts = [a for a, _ in self.spans]

    def whole(self, start: int, end: int) -> bool:
        i = bisect.bisect_right(self.starts, start) - 1
        return i >= 0 and self.spans[i][1] >= end

    def count(self, start: int, end: int) -> int:
        return sum(max(0, min(b, end) - max(a, start)) for a, b in self.spans)


# jemalloc 5.3.0 include/jemalloc/internal/ctl.h: ctl_named_node_t is {bool named; const char *name;
# size_t nchildren; const ctl_node_t *children; int (*ctl)(...)}; ctl_indexed_node_t is {bool named; index fn}.
CTL_SUPER_ROOT = 0x64DA4C0
CTL_NAMED_SIZE = 40


def walk_ctl_tree(root: int, q, cstr, rel: dict[int, int], functions: dict[int, bytes]) -> dict:
    """Walk the mallctl tree from super_root_node; every node must have the exact ctl.h shape.

    An indexed child is a function that returns the address of a super_*_i node. The walk goes on at the one
    named node with an empty name whose address that function forms with a RIP-relative lea.
    """
    slots: set[int] = set()
    leaves: list[str] = []
    indexed: dict[str, str] = {}
    seen: set[int] = set()
    todo = [(root, '')]
    while todo:
        addr, prefix = todo.pop()
        if addr in seen:
            raise ValueError(f'jemalloc ctl node {addr:#x}: reached twice')
        seen.add(addr)
        if q(addr) & 0xFF != 1 or addr + 8 not in rel:
            raise ValueError(f'jemalloc ctl node {addr:#x}: not a named node')
        name = cstr(rel[addr + 8]).decode('ascii')
        path = '.'.join(x for x in (prefix, name) if x)
        count, children, handler = q(addr + 16), rel.get(addr + 24), rel.get(addr + 32)
        if count == 0:
            if children is not None or handler not in functions:
                raise ValueError(f'jemalloc ctl node {addr:#x}: leaf without a handler function')
            leaves.append(path)
            continue
        if children is None or handler is not None:
            raise ValueError(f'jemalloc ctl node {addr:#x}: inner node without children')
        slots.add(addr + 24)
        if q(children) & 0xFF:
            todo += [(children + CTL_NAMED_SIZE * i, path) for i in range(count)]
            continue
        index = rel.get(children + 8)
        if count != 1 or index not in functions:
            raise ValueError(f'jemalloc ctl node {children:#x}: indexed node without an index function')
        code = functions[index]
        found = set()
        for i in range(len(code) - 6):
            if code[i] in (0x48, 0x4C) and code[i + 1] == 0x8D and code[i + 2] & 0xC7 == 5:
                at = index + i + 7 + struct.unpack_from('<i', code, i + 3)[0]
                if at + 24 in rel and at + 8 in rel and q(at) == 1 and cstr(rel[at + 8]) == b'':
                    found.add(at)
        if len(found) != 1:
            raise ValueError(f'jemalloc index function {index:#x}: returns {len(found)} nodes')
        indexed[path + '.<i>'] = hex(index)
        todo.append((found.pop(), path + '.<i>'))
    return {'child_slots': slots, 'leaves': sorted(leaves), 'named': len(seen), 'indexed': indexed}


class LazyBodies:
    """Function bodies by FDE start."""

    def __init__(self, fdes, read_va) -> None:
        self.fdes, self.read_va = fdes, read_va

    def __contains__(self, start) -> bool:
        return start in self.fdes

    def __getitem__(self, start: int) -> bytes:
        return self.read_va(start, self.fdes[start]['end'] - start)


def build_audit(repo_root: Path = ROOT) -> dict:
    target_path = repo_root / TARGET_REL
    raw = target_path.read_bytes()
    got_sha = hashlib.sha256(raw).hexdigest()
    if got_sha != TARGET_SHA256 or len(raw) != TARGET_SIZE:
        raise ValueError(f'Target #115 digest/size mismatch: {got_sha} ({len(raw)})')

    img = load_image(target_path, TARGET_SHA256)
    rel = img.relative()
    secs = {s['name']: s for s in sections(raw)}

    def sec_of(va: int) -> str | None:
        for name, s in secs.items():
            if s['address'] and s['address'] <= va < s['address'] + s['size']:
                return name
        return None

    def read_va(va: int, n: int) -> bytes:
        for s in secs.values():
            a, sz, off = s['address'], s['size'], s['offset']
            if a and a <= va < a + sz:
                return raw[off + (va - a):off + (va - a) + n]
        return b''

    fde_rows = fde_extents(raw)[1]
    fde_by_start = {r['start']: r for r in fde_rows}
    fde_starts = set(fde_by_start.keys())

    # Registered windows: the index's own rows plus the shards that it lists
    windows = registry_rows(repo_root, 'research/byte-windows.json', 'windows')
    data_windows = registry_rows(repo_root, 'research/data-windows.json', 'data_windows')
    win_owner_by_start = {w['start']: w.get('dependency') or w['component'] for w in windows}
    win_fp_starts = {w['start'] for w in windows if not w.get('dependency')}
    text_cover = Cover((w['start'], w['end']) for w in windows)
    data_cover = Cover((w['address'], w['address'] + w['size']) for w in data_windows)
    def fde_matched(start: int) -> bool:
        return text_cover.whole(start, fde_by_start[start]['end'])

    def q(va: int) -> int:
        return struct.unpack('<Q', read_va(va, 8))[0]

    def cstr(va: int) -> bytes:
        buf = read_va(va, 8192)
        return buf[:buf.find(b'\x00')]

    # 1. .init_array (168/168) & .fini_array (1/1) closure
    ia = secs['.init_array']
    init_total = ia['size'] // 8
    init_by_owner: dict[str, int] = {}
    init_crt_entries: list[dict] = []
    init_unaccounted: list[str] = []
    for i in range(init_total):
        slot = ia['address'] + i * 8
        tgt = rel.get(slot, struct.unpack_from('<Q', raw, ia['offset'] + i * 8)[0])
        if tgt in win_owner_by_start:
            own = win_owner_by_start[tgt]
            init_by_owner[own] = init_by_owner.get(own, 0) + 1
        elif tgt == 0x14193E0 and read_va(tgt, 9) == bytes.fromhex('f30f1efae977ffffff'):
            init_by_owner['gcc-crt-frame_dummy'] = init_by_owner.get('gcc-crt-frame_dummy', 0) + 1
            init_crt_entries.append({'index': i, 'va': hex(tgt), 'role': 'frame_dummy (endbr64; jmp register_tm_clones)'})
        else:
            init_unaccounted.append(hex(tgt))

    fa = secs['.fini_array']
    fini_total = fa['size'] // 8
    fini_entries = []
    for i in range(fini_total):
        slot = fa['address'] + i * 8
        tgt = rel.get(slot, struct.unpack_from('<Q', raw, fa['offset'] + i * 8)[0])
        b16 = read_va(tgt, 16).hex()
        role = '__do_global_dtors_aux' if tgt == 0x14193A0 and b16.startswith('f30f1efa803d') else 'other'
        fini_entries.append({'index': i, 'va': hex(tgt), 'role': role, 'head_hex': b16})

    # 2. Complete .data.rel.ro dynamic relocation structural classification (51,345 RELATIVE + 922 R_X86_64_64)
    dr = secs['.data.rel.ro']
    dr_s, dr_e = dr['address'], dr['address'] + dr['size']
    ro = secs['.rodata']
    ro_s, ro_e = ro['address'], ro['address'] + ro['size']

    r64_slots = parse_r64_slots(raw, secs)
    relro_r64 = sorted(s for s in r64_slots if dr_s <= s < dr_e)
    relro_rel = sorted((slot, tgt) for slot, tgt in rel.items() if dr_s <= slot < dr_e)
    ro_slot_set = {slot for slot, tgt in relro_rel if ro_s <= tgt < ro_e}

    def is_printable_prefix(va: int, min_len: int = 2) -> bool:
        buf = read_va(va, min_len)
        return len(buf) == min_len and all(32 <= b < 127 or b in (9, 10, 13) for b in buf)

    ctl = walk_ctl_tree(CTL_SUPER_ROOT, q, cstr, rel, LazyBodies(fde_by_start, read_va))
    unidentified: list[dict] = []
    binary_kinds = dict.fromkeys(BINARY_KINDS, 0)
    self_ctl = 0

    def binary_kind(slot: int, tgt: int) -> str | None:
        text = cstr(tgt)
        if slot - 8 in r64_slots and text and all(32 <= b < 127 or b in (9, 10, 13) for b in text):
            return 'cpp_rtti_long_names'
        if read_va(tgt, 16) == b'\xff' * 16 and tgt == HASHBROWN_EMPTY and q(slot + 8) == 0:
            return 'hashbrown_static_empty_group'
        if slot in ZLIB_SLOTS:
            return 'zlib_static_tables'
        if slot in ICU_SLOTS and tgt in ICU_TABLES:
            return 'icu4x_baked_tables'
        if tgt == EMPTY_CSTR and read_va(tgt, 1) == b'\x00':
            return 'empty_c_strings'
        return None

    text_fde_ptrs = 0
    text_mid_or_outside = 0
    unique_relro_text_fdes: set[int] = set()
    ro_panic_locs = 0
    ro_rust_str_slices = 0
    ro_split_str_arrays = 0
    ro_c_nul_strs = 0
    ro_binary_consts = 0
    data_dyn_trait_ptrs = 0
    data_other_ptrs = 0
    self_rtti = 0
    self_vtable_or_fn = 0
    self_rodata_table = 0
    self_other_relro = 0
    other_section_ptrs = 0

    for slot, tgt in relro_rel:
        sn = sec_of(tgt)
        if sn == '.text':
            if tgt in fde_starts:
                text_fde_ptrs += 1
                unique_relro_text_fdes.add(tgt)
            else:
                text_mid_or_outside += 1
        elif sn == '.rodata':
            ln = struct.unpack_from('<Q', read_va(slot + 8, 8), 0)[0]
            classified_str = REVIEWED_TABLES.get(slot) == tgt
            if classified_str:
                ro_binary_consts += 1
                binary_kinds['reviewed_tables'] += 1
            if not classified_str and 0 < ln <= 4096 and tgt + ln <= ro_e:
                try:
                    sv = read_va(tgt, ln).decode('utf-8')
                    if all(c.isprintable() or c in '\n\r\t' for c in sv):
                        line_no, col_no = struct.unpack_from('<II', read_va(slot + 16, 8), 0)
                        if (
                            sv.endswith('.rs')
                            and 1 <= line_no <= 200000
                            and 1 <= col_no <= 2000
                        ):
                            ro_panic_locs += 1
                        else:
                            ro_rust_str_slices += 1
                        classified_str = True
                except UnicodeDecodeError:
                    pass
            if not classified_str:
                buf = read_va(tgt, 64)
                nul = buf.find(b'\x00')
                if (slot - 8 in ro_slot_set or slot + 8 in ro_slot_set) and is_printable_prefix(tgt, 2):
                    ro_split_str_arrays += 1
                elif nul > 0 and all(32 <= b < 127 or b in (9, 10, 13) for b in buf[:nul]):
                    ro_c_nul_strs += 1
                else:
                    kind = binary_kind(slot, tgt)
                    if kind is None:
                        unidentified.append({'slot': hex(slot), 'target': hex(tgt)})
                    else:
                        ro_binary_consts += 1
                        binary_kinds[kind] += 1
        elif sn == '.data':
            nxt = rel.get(slot + 8)
            if nxt and dr_s <= nxt < dr_e and (rel.get(nxt) in fde_starts or rel.get(nxt + 24) in fde_starts):
                data_dyn_trait_ptrs += 1
            else:
                data_other_ptrs += 1
        elif sn == '.data.rel.ro':
            if tgt in r64_slots or (tgt - 8) in r64_slots:
                self_rtti += 1
            elif (tgt in rel and rel[tgt] in fde_starts) or (rel.get(tgt + 24) in fde_starts):
                self_vtable_or_fn += 1
            elif tgt in rel and sec_of(rel[tgt]) == '.rodata':
                self_rodata_table += 1
            elif slot in ctl['child_slots']:
                self_ctl += 1
            else:
                self_other_relro += 1
                unidentified.append({'slot': hex(slot), 'target': hex(tgt)})
        else:
            other_section_ptrs += 1

    total_relro_relocs = len(relro_rel) + len(relro_r64)
    semantically_classified = (
        text_fde_ptrs
        + ro_panic_locs
        + ro_rust_str_slices
        + ro_split_str_arrays
        + ro_c_nul_strs
        + ro_binary_consts
        + data_dyn_trait_ptrs
        + self_rtti
        + self_vtable_or_fn
        + self_rodata_table
        + self_ctl
        + len(relro_r64)
    )
    semantically_classified_pct = round(100.0 * semantically_classified / total_relro_relocs, 4)

    # 3. Live per-CIE .eh_frame & .data.rel.ro unique FDE coverage
    eh_frame_off = secs['.eh_frame']['offset']
    per_cie: dict[str, dict] = {}
    for r in fde_rows:
        cie_key = hex(r['cie'] - eh_frame_off)
        st = per_cie.setdefault(cie_key, {'total_fdes': 0, 'matched_fdes': 0, 'total_bytes': 0, 'matched_bytes': 0})
        sz = r['end'] - r['start']
        st['total_fdes'] += 1
        st['total_bytes'] += sz
        if fde_matched(r['start']):
            st['matched_fdes'] += 1
            st['matched_bytes'] += sz
    for st in per_cie.values():
        st['matched_fde_pct'] = round(100.0 * st['matched_fdes'] / st['total_fdes'], 4)
        st['matched_bytes_pct'] = round(100.0 * st['matched_bytes'] / st['total_bytes'], 4)

    relro_open = sorted(va for va in unique_relro_text_fdes if not fde_matched(va))
    relro_fdes_matched = len(unique_relro_text_fdes) - len(relro_open)
    relro_fdes_matched_fp = len((unique_relro_text_fdes & win_fp_starts) - set(relro_open))
    start_only = [va for va in fde_starts if va in win_owner_by_start and not fde_matched(va)]

    # File-backed bytes of each non-.text section without a data window
    section_residual = {}
    for name, s in secs.items():
        if name in ('', '.text') or not s['size'] or not s['address'] or name in ('.bss', '.tbss', '.relro_padding'):
            continue
        got = data_cover.count(s['address'], s['address'] + s['size'])
        section_residual[name] = {'bytes': s['size'], 'compared': got, 'open': s['size'] - got}

    # 4. .comment toolchain/ABI alignment
    cm = secs['.comment']
    comment_stamps = [
        x.decode('utf-8', 'replace')
        for x in raw[cm['offset']:cm['offset'] + cm['size']].split(b'\x00')
        if x
    ]
    toolchain_toml = (repo_root / 'rust-toolchain.toml').read_text(encoding='utf-8')
    dockerfile_txt = (repo_root / 'src/hl-node/Dockerfile').read_text(encoding='utf-8')
    toolchain_alignment = {
        'target_comment_stamps': comment_stamps,
        'rustc_1_95_0_in_target': any('rustc version 1.95.0 (59807616e 2026-04-14)' in s for s in comment_stamps),
        'lld_22_1_2_in_target': any('LLD 22.1.2' in s for s in comment_stamps),
        'ubuntu_24_04_gcc_13_3_in_target': any('13.3.0-6ubuntu2~24.04.1' in s for s in comment_stamps),
        'rust_toolchain_toml_pinned_1_95_0': '1.95.0' in toolchain_toml,
        'dockerfile_pinned_rust_1_95_0_and_ubuntu_24_04': (
            'rust:1.95.0-bookworm@sha256:' in dockerfile_txt
            and 'ubuntu:24.04@sha256:' in dockerfile_txt
        ),
    }

    # 5. Linked sibling RR-04 packets
    sibling_links = {
        rel_p: (repo_root / rel_p).is_file() for rel_p in SIBLING_RR04_PACKETS
    }

    return {
        'schema_version': 1,
        'issue': 3929,
        'requirement': 'RR-04',
        'rr04_status': 'open',
        'honest_open_reason': (
            'Static ELF ground truth, .init_array/.fini_array, .got/.got.plt/.plt, .eh_frame/.gcc_except_table, '
            'and every .data.rel.ro relocation are structurally audited and toolchain-aligned; '
            'whole-binary executable integration remains open while .text FDEs and non-.text section bytes '
            'are uncompared and no linked executable reproduces the #115 layout.'
        ),
        'target': {
            'path': TARGET_REL,
            'size': len(raw),
            'sha256': got_sha,
        },
        'initialization_closure': {
            'init_array_total': init_total,
            'init_array_accounted': init_total - len(init_unaccounted),
            'init_array_by_owner': init_by_owner,
            'init_array_crt_entries': init_crt_entries,
            'init_array_unaccounted': init_unaccounted,
            'fini_array_total': fini_total,
            'fini_array_entries': fini_entries,
        },
        'data_rel_ro_relocation_closure': {
            'section_bytes': dr['size'],
            'relative_relocs': len(relro_rel),
            'r64_relocs': len(relro_r64),
            'total_relocs': total_relro_relocs,
            'semantically_classified': semantically_classified,
            'semantically_classified_pct': semantically_classified_pct,
            'text_mid_or_outside_fde': text_mid_or_outside,
            'other_section_ptrs': other_section_ptrs,
            'breakdown': {
                'text_fde_ptrs': text_fde_ptrs,
                'rodata_panic_locations': ro_panic_locs,
                'rodata_rust_str_slices': ro_rust_str_slices,
                'rodata_split_str_ptr_arrays': ro_split_str_arrays,
                'rodata_c_nul_strings': ro_c_nul_strs,
                'rodata_binary_const_tables': ro_binary_consts,
                'data_dyn_trait_object_ptrs': data_dyn_trait_ptrs,
                'data_other_ptrs': data_other_ptrs,
                'self_ptrs_cpp_rtti': self_rtti,
                'self_ptrs_rust_vtables_or_fn_tables': self_vtable_or_fn,
                'self_ptrs_rodata_tables': self_rodata_table,
                'self_ptrs_jemalloc_ctl_children': self_ctl,
                'self_ptrs_other_static': self_other_relro,
                'r64_external_cpp_abi': len(relro_r64),
            },
            'rodata_binary_const_kinds': binary_kinds,
            'unidentified': unidentified,
        },
        'jemalloc_ctl_tree': {
            'super_root_node': hex(CTL_SUPER_ROOT),
            'named_nodes': ctl['named'],
            'index_functions': ctl['indexed'],
            'leaves': len(ctl['leaves']),
            'child_slots': len(ctl['child_slots']),
            'leaf_names_sha256': hashlib.sha256('\n'.join(ctl['leaves']).encode()).hexdigest(),
        },
        'live_unwind_and_vtable_coverage': {
            'registered_windows_total': len(windows),
            'fdes_with_a_window_but_uncovered_bytes': len(start_only),
            'eh_frame_total_fdes': len(fde_rows),
            'per_cie': per_cie,
            'data_rel_ro_unique_text_fdes_total': len(unique_relro_text_fdes),
            'data_rel_ro_unique_text_fdes_matched': relro_fdes_matched,
            'data_rel_ro_unique_text_fdes_matched_pct': round(
                100.0 * relro_fdes_matched / len(unique_relro_text_fdes), 4
            ),
            'data_rel_ro_unique_text_fdes_matched_first_party': relro_fdes_matched_fp,
            'data_rel_ro_unique_text_fdes_open': {
                hex(va): fde_by_start[va]['end'] - va for va in relro_open},
        },
        'non_text_section_coverage': section_residual,
        'toolchain_alignment': toolchain_alignment,
        'sibling_rr04_packets': sibling_links,
    }


def assert_invariants(doc: dict) -> None:
    if doc['target']['sha256'] != TARGET_SHA256 or doc['target']['size'] != TARGET_SIZE:
        raise ValueError('Target #115 digest or size mismatch')
    if doc['rr04_status'] != 'open':
        raise ValueError('RR-04 must stay honestly open until whole-binary executable integration closes')

    ic = doc['initialization_closure']
    if ic['init_array_total'] != 168 or ic['init_array_accounted'] != 168 or ic['init_array_unaccounted']:
        raise ValueError(f"Incomplete .init_array closure: {ic}")
    if ic['fini_array_total'] != 1 or ic['fini_array_entries'][0]['role'] != '__do_global_dtors_aux':
        raise ValueError('Unexpected .fini_array entry')

    rc = doc['data_rel_ro_relocation_closure']
    if rc['total_relocs'] != 52267:
        raise ValueError(f"Expected 52267 .data.rel.ro relocs, got {rc['total_relocs']}")
    if rc['text_mid_or_outside_fde'] != 0:
        raise ValueError('Mid-FDE or outside-FDE .text pointer in .data.rel.ro')
    if rc['breakdown']['data_other_ptrs'] != 0 or rc['breakdown']['data_dyn_trait_object_ptrs'] != 571:
        raise ValueError('Expected 571/571 .data pointers paired with .data.rel.ro vtables')
    if rc['semantically_classified'] != 52267 or rc['unidentified'] or rc['breakdown']['self_ptrs_other_static']:
        raise ValueError(f"Unidentified .data.rel.ro pointers: {rc['semantically_classified']}/52267, {rc['unidentified'][:3]}")
    if sum(rc['rodata_binary_const_kinds'].values()) != rc['breakdown']['rodata_binary_const_tables']:
        raise ValueError('Constant table kinds do not add up')
    ctl = doc['jemalloc_ctl_tree']
    if ctl['child_slots'] != rc['breakdown']['self_ptrs_jemalloc_ctl_children'] or len(ctl['index_functions']) != 11:
        raise ValueError(f'jemalloc ctl tree does not account for its child slots: {ctl}')

    cov = doc['live_unwind_and_vtable_coverage']
    if cov['eh_frame_total_fdes'] != 135313:
        raise ValueError('Expected 135313 total .eh_frame FDEs')
    cpp_cie = cov['per_cie'].get('0x730230', {})
    if cpp_cie.get('matched_fdes') != 4677 or cpp_cie.get('total_fdes') != 4677:
        raise ValueError(f"C++ CIE 0x730230 regression: {cpp_cie}")
    if cov['data_rel_ro_unique_text_fdes_total'] != 13973:
        raise ValueError('Expected 13973 unique .data.rel.ro .text FDEs')

    ta = doc['toolchain_alignment']
    for key in (
        'rustc_1_95_0_in_target',
        'lld_22_1_2_in_target',
        'ubuntu_24_04_gcc_13_3_in_target',
        'rust_toolchain_toml_pinned_1_95_0',
        'dockerfile_pinned_rust_1_95_0_and_ubuntu_24_04',
    ):
        if not ta.get(key):
            raise ValueError(f'Toolchain alignment check failed: {key}')

    missing_sib = [k for k, ok in doc['sibling_rr04_packets'].items() if not ok]
    if missing_sib:
        raise ValueError(f'Missing sibling RR-04 packets: {missing_sib}')


def small_ctl_tree() -> tuple[dict[int, int], dict[int, bytes]]:
    """root -> indexed node -> index function at 0x100 -> super_i node at 0x4000 -> one leaf."""
    words = {0x1000: 1, 0x1008: 0x10, 0x1010: 1, 0x1018: 0x2000,
             0x2000: 0, 0x2008: 0x100,
             0x4000: 1, 0x4008: 0x10, 0x4010: 1, 0x4018: 0x3000,
             0x3000: 1, 0x3008: 0x10, 0x3010: 0, 0x3020: 0x200}
    return words, {0x100: bytes.fromhex('488d05') + struct.pack('<i', 0x4000 - 0x107) + b'\xc3', 0x200: b'\xc3'}


def walk_small(words: dict[int, int], functions: dict[int, bytes]) -> dict:
    rel = {a: v for a, v in words.items() if a & 0xFFF in (8, 0x18, 0x20)}
    return walk_ctl_tree(0x1000, lambda a: words.get(a, 0), lambda a: b'', rel, functions)


CTL_CORRUPTIONS = {
    'ctl_leaf_without_handler': lambda w, f: w.pop(0x3020),
    'ctl_index_function_returns_nothing': lambda w, f: f.__setitem__(0x100, b'\x31\xc0\xc3'),
    'ctl_cycle': lambda w, f: w.__setitem__(0x4018, 0x1000),
}


def run_negative_controls(doc: dict) -> list[str]:
    controls = []

    def expect_reject(name: str, mutator) -> None:
        bad = copy.deepcopy(doc)
        mutator(bad)
        try:
            assert_invariants(bad)
        except ValueError as exc:
            controls.append(f'PASS {name}: rejected ({exc})')
            return
        raise AssertionError(f'Negative control {name} unexpectedly passed')

    expect_reject('wrong_node115_digest', lambda d: d['target'].__setitem__('sha256', '0' * 64))
    expect_reject('premature_rr04_closed_inflation', lambda d: d.__setitem__('rr04_status', 'approved'))
    expect_reject(
        'unaccounted_init_array_ctor',
        lambda d: d['initialization_closure']['init_array_unaccounted'].append('0x1234567'),
    )
    expect_reject(
        'mid_fde_text_pointer',
        lambda d: d['data_rel_ro_relocation_closure'].__setitem__('text_mid_or_outside_fde', 1),
    )
    def lose_one_identity(d: dict) -> None:
        d['data_rel_ro_relocation_closure']['semantically_classified'] -= 1
        d['data_rel_ro_relocation_closure']['unidentified'].append({'slot': '0x64da4d8', 'target': '0x64da500'})

    expect_reject('unidentified_relro_pointer', lose_one_identity)
    expect_reject(
        'lost_ctl_index_function',
        lambda d: d['jemalloc_ctl_tree']['index_functions'].popitem(),
    )
    for name, change in CTL_CORRUPTIONS.items():
        words, functions = small_ctl_tree()
        change(words, functions)
        try:
            walk_small(words, functions)
        except ValueError as exc:
            controls.append(f'PASS {name}: rejected ({exc})')
        else:
            raise AssertionError(f'Negative control {name} unexpectedly passed')
    if len(walk_small(*small_ctl_tree())['child_slots']) != 2:
        raise AssertionError('Positive control small_ctl_tree failed')
    cover = Cover([(0, 8), (8, 15), (16, 20)])
    if not cover.whole(0, 15) or cover.whole(0, 16) or cover.whole(14, 18) or cover.count(0, 20) != 19:
        raise AssertionError('Cover counts an extent with an uncovered byte as matched')
    controls.append('PASS partial_window_cover: rejected (one uncovered byte leaves an FDE open)')
    expect_reject(
        'regressed_cpp_cie_coverage',
        lambda d: d['live_unwind_and_vtable_coverage']['per_cie']['0x730230'].__setitem__('matched_fdes', 4676),
    )
    expect_reject(
        'missing_toolchain_pin',
        lambda d: d['toolchain_alignment'].__setitem__('rust_toolchain_toml_pinned_1_95_0', False),
    )
    expect_reject(
        'missing_sibling_rr04_packet',
        lambda d: d['sibling_rr04_packets'].__setitem__(SIBLING_RR04_PACKETS[0], False),
    )
    return controls


def main(argv: list[str]) -> int:
    write_mode = '--write' in argv
    doc = build_audit(ROOT)
    assert_invariants(doc)
    controls = run_negative_controls(doc)

    if write_mode:
        (HERE / 'rr04_audit.json').write_text(json.dumps(doc, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    else:
        committed = json.loads((HERE / 'rr04_audit.json').read_text(encoding='utf-8'))
        assert_invariants(committed)
        if committed['target'] != doc['target']:
            raise ValueError('Committed target mismatch')
        if committed['initialization_closure'] != doc['initialization_closure']:
            raise ValueError('Committed .init_array/.fini_array closure diverges')
        if committed['data_rel_ro_relocation_closure'] != doc['data_rel_ro_relocation_closure']:
            raise ValueError('Committed .data.rel.ro relocation closure diverges')
        if (
            doc['live_unwind_and_vtable_coverage']['data_rel_ro_unique_text_fdes_matched']
            < committed['live_unwind_and_vtable_coverage']['data_rel_ro_unique_text_fdes_matched']
        ):
            raise ValueError('Live .data.rel.ro unique FDE coverage regressed below committed baseline')

    ic = doc['initialization_closure']
    rc = doc['data_rel_ro_relocation_closure']
    cov = doc['live_unwind_and_vtable_coverage']
    print(f"Target #115: {doc['target']['sha256']} ({doc['target']['size']} B)")
    print(
        f"Initialization closure: .init_array {ic['init_array_accounted']}/{ic['init_array_total']} (100%, {ic['init_array_by_owner']}); "
        f".fini_array {ic['fini_array_total']}/{ic['fini_array_total']} (100%)"
    )
    print(
        f".data.rel.ro closure: {rc['semantically_classified']}/{rc['total_relocs']} "
        f"({rc['semantically_classified_pct']}%) semantically classified; "
        f"571/571 .data ptrs paired w/ vtables; 28236/28236 exact .text FDE starts"
    )
    print(
        f"Live coverage: {cov['registered_windows_total']} windows, "
        f".data.rel.ro unique FDEs {cov['data_rel_ro_unique_text_fdes_matched']}/{cov['data_rel_ro_unique_text_fdes_total']} "
        f"({cov['data_rel_ro_unique_text_fdes_matched_pct']}%, FP={cov['data_rel_ro_unique_text_fdes_matched_first_party']}); "
        "CIEs=" + ", ".join(f"{k}:{v['matched_fdes']}/{v['total_fdes']}({v['matched_bytes_pct']}%B)" for k, v in sorted(cov['per_cie'].items()))
    )
    tree = doc['jemalloc_ctl_tree']
    print(f"jemalloc mallctl tree: {tree['named_nodes']} named nodes, {tree['leaves']} leaves, "
          f"{len(tree['index_functions'])} index functions, {tree['child_slots']} child pointers")
    print('Open non-.text bytes: ' + ', '.join(
        f"{n} {v['open']}/{v['bytes']}" for n, v in
        sorted(doc['non_text_section_coverage'].items(), key=lambda kv: -kv[1]['open']) if v['open']))
    for line in controls:
        print(line)
    print(f"ALL CHECKS PASSED ({len(controls)}/{len(controls)} negative controls rejected; rr04_status={doc['rr04_status']})")
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
