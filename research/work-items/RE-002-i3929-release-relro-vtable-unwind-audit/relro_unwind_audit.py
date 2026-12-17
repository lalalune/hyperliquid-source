#!/usr/bin/env python3
"""Pure-Python .eh_frame CIE/LSDA, .data.rel.ro vtable, .init_array, and .dynsym audit.

Issue #3929 (Release Requirement #4: Data and executable integration — constants,
vtables, relocations, exception/unwind metadata, constructors, and dynamic imports).
Parses authenticated artifacts/node/115/hl-node directly in pure Python without
executing the target binary, and cross-references FDE personality classes and
.data.rel.ro function-pointer targets against research/byte-windows.json.
"""
import argparse
import bisect
import hashlib
import json
from pathlib import Path
import struct
import sys

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VALID_RUST_ALIGNS = frozenset(1 << k for k in range(13))  # 1..=4096


def _cstr(buf: bytes, off: int) -> str:
    return buf[off : buf.index(0, off)].decode('utf-8', 'replace')


def _uleb(buf: bytes, pos: int):
    val = shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _sleb(buf: bytes, pos: int):
    val = shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if b & 0x40:
                val |= -(1 << shift)
            return val, pos


def _read_enc(buf: bytes, pos: int, va_of_pos: int, enc: int):
    if enc == 0xFF:
        return None, pos
    fmt = enc & 0x0F
    rel = enc & 0x70
    if fmt in (0x00, 0x04):
        (val,) = struct.unpack_from('<Q', buf, pos)
        size = 8
    elif fmt == 0x02:
        (val,) = struct.unpack_from('<H', buf, pos)
        size = 2
    elif fmt == 0x03:
        (val,) = struct.unpack_from('<I', buf, pos)
        size = 4
    elif fmt == 0x0A:
        (val,) = struct.unpack_from('<h', buf, pos)
        size = 2
    elif fmt == 0x0B:
        (val,) = struct.unpack_from('<i', buf, pos)
        size = 4
    elif fmt == 0x0C:
        (val,) = struct.unpack_from('<q', buf, pos)
        size = 8
    else:
        raise ValueError(f'Unsupported DWARF pointer encoding: 0x{enc:x}')
    if rel == 0x10:
        val = (va_of_pos + val) & 0xFFFFFFFFFFFFFFFF
    elif rel != 0x00:
        raise ValueError(f'Unsupported DWARF relative encoding: 0x{enc:x}')
    return val, pos + size


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object)


def analyze_target_static(target_path: Path):
    data = target_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError(f'Target #115 SHA-256 mismatch: {digest}')

    (e_shoff,) = struct.unpack_from('<Q', data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    (shstr_off,) = struct.unpack_from('<Q', data, e_shoff + e_shstrndx * e_shentsize + 24)
    secs = {}
    non_tls_alloc = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, _, _, _, _ = struct.unpack_from(
            '<IIQQQQIIQQ', data, base
        )
        name = _cstr(data, shstr_off + sh_name)
        secs[name] = (sh_addr, sh_off, sh_size, sh_flags, sh_type)
        if (sh_flags & 0x2) and sh_size > 0 and not ((sh_flags & 0x400) and sh_type == 8):
            non_tls_alloc.append((name, sh_addr, sh_addr + sh_size))

    def section_of_va(va: int) -> str:
        for name, lo, hi in non_tls_alloc:
            if lo <= va < hi:
                return name
        return '<outside>'

    # 1. VERNEED -> .dynsym per-library attribution
    dynstr_off = secs['.dynstr'][1]
    dynsym_off, dynsym_sz = secs['.dynsym'][1], secs['.dynsym'][2]
    versym_off = secs['.gnu.version'][1]
    verneed_off = secs['.gnu.version_r'][1]

    ver_idx_to_lib = {}
    pos = verneed_off
    while True:
        _, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from('<HHIII', data, pos)
        lib_name = _cstr(data, dynstr_off + vn_file)
        apos = pos + vn_aux
        for _ in range(vn_cnt):
            _, _, vna_other, vna_name, vna_next = struct.unpack_from('<IHHII', data, apos)
            ver_idx_to_lib[vna_other] = lib_name
            if vna_next == 0:
                break
            apos += vna_next
        if vn_next == 0:
            break
        pos += vn_next

    dynsym_undef_by_lib = {}
    n_sym = dynsym_sz // 24
    for i in range(1, n_sym):
        st_shndx, = struct.unpack_from('<H', data, dynsym_off + i * 24 + 6)
        if st_shndx != 0:
            continue
        (vs,) = struct.unpack_from('<H', data, versym_off + i * 2)
        vs &= 0x7FFF
        lib = ver_idx_to_lib.get(vs, 'unversioned')
        dynsym_undef_by_lib[lib] = dynsym_undef_by_lib.get(lib, 0) + 1

    # 2. .rela.dyn index (R_X86_64_RELATIVE + R_X86_64_64 + R_X86_64_GLOB_DAT)
    rela_off, rela_sz = secs['.rela.dyn'][1], secs['.rela.dyn'][2]
    rel_by_off = {}
    r64_by_off = {}
    r64_by_section = {}
    r64_syms = {}
    for i in range(rela_sz // 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, rela_off + i * 24)
        rtype = r_info & 0xFFFFFFFF
        if rtype == 8:
            rel_by_off[r_off] = r_add
        elif rtype == 1:
            sym_idx = r_info >> 32
            (st_name,) = struct.unpack_from('<I', data, dynsym_off + sym_idx * 24)
            sname = _cstr(data, dynstr_off + st_name)
            r64_by_off[r_off] = (sname, r_add)
            sec = section_of_va(r_off)
            r64_by_section[sec] = r64_by_section.get(sec, 0) + 1
            r64_syms[sname] = r64_syms.get(sname, 0) + 1

    # 3. Complete .eh_frame CIE/FDE/LSDA parse
    eh_va, eh_off, eh_sz, _, _ = secs['.eh_frame']
    gcc_va, _, gcc_sz, _, _ = secs['.gcc_except_table']
    text_va, _, text_sz, _, _ = secs['.text']
    dr_va, dr_off, dr_sz, _, _ = secs['.data.rel.ro']

    pos = eh_off
    end = eh_off + eh_sz
    cies = {}
    fdes = []
    lsdas = set()
    lsda_outside_gcc = 0
    while pos < end:
        rec_start = pos
        (length,) = struct.unpack_from('<I', data, pos)
        pos += 4
        if length == 0:
            break
        rec_end = pos + length
        (cie_id,) = struct.unpack_from('<I', data, pos)
        if cie_id == 0:
            p = pos + 4
            p += 1  # version
            aug = _cstr(data, p)
            p += len(aug) + 1
            _, p = _uleb(data, p)
            _, p = _sleb(data, p)
            p += 1  # return_address_register
            pers_enc = lsda_enc = fde_enc = 0xFF
            pers_ptr = None
            if aug.startswith('z'):
                _, p = _uleb(data, p)
                for ch in aug[1:]:
                    if ch == 'R':
                        fde_enc = data[p]
                        p += 1
                    elif ch == 'L':
                        lsda_enc = data[p]
                        p += 1
                    elif ch == 'P':
                        pers_enc = data[p]
                        p += 1
                        pers_va = eh_va + (p - eh_off)
                        pers_ptr, p = _read_enc(data, p, pers_va, pers_enc & 0x7F)
            cies[rec_start - eh_off] = {
                'cie_offset': f'0x{rec_start - eh_off:x}',
                'augmentation': aug,
                'fde_enc': f'0x{fde_enc:x}',
                'lsda_enc': f'0x{lsda_enc:x}',
                'personality_enc': f'0x{pers_enc:x}',
                'personality_slot_va': f'0x{pers_ptr:x}' if pers_ptr is not None else None,
                'personality_target': (
                    f'0x{rel_by_off[pers_ptr]:x}'
                    if pers_ptr in rel_by_off
                    else (r64_by_off[pers_ptr][0] if pers_ptr in r64_by_off else None)
                ),
                'fde_count': 0,
                'fde_bytes': 0,
                'lsda_count': 0,
                '_fde_enc': fde_enc,
                '_lsda_enc': lsda_enc,
            }
        else:
            cie_rel = (pos - eh_off) - cie_id
            cie = cies[cie_rel]
            p = pos + 4
            pc_va = eh_va + (p - eh_off)
            pc_begin, p = _read_enc(data, p, pc_va, cie['_fde_enc'])
            pc_range, p = _read_enc(data, p, 0, cie['_fde_enc'] & 0x0F)
            lsda = None
            if cie['augmentation'].startswith('z'):
                alen, p = _uleb(data, p)
                if cie['_lsda_enc'] != 0xFF and alen > 0:
                    lva = eh_va + (p - eh_off)
                    lv, _ = _read_enc(data, p, lva, cie['_lsda_enc'])
                    if lv and lv != lva:
                        lsda = lv
                        lsdas.add(lv)
                        if not (gcc_va <= lv < gcc_va + gcc_sz):
                            lsda_outside_gcc += 1
            cie['fde_count'] += 1
            cie['fde_bytes'] += pc_range
            if lsda is not None:
                cie['lsda_count'] += 1
            fdes.append((pc_begin, pc_begin + pc_range, cie_rel, lsda))
        pos = rec_end

    fde_starts = {f[0]: f for f in fdes}
    fdes_sorted = sorted(fdes)
    fde_start_list = [f[0] for f in fdes_sorted]

    def find_fde(va: int):
        idx = bisect.bisect_right(fde_start_list, va) - 1
        if idx >= 0:
            s, e, c, l = fdes_sorted[idx]
            if s <= va < e:
                return (s, e, c, l)
        return None

    # 4. .init_array constructor attribution (168 entries)
    ia_va, _, ia_sz, _, _ = secs['.init_array']
    ia_exact = ia_mid = ia_nofde = 0
    ia_by_cie = {}
    for i in range(ia_sz // 8):
        tgt = rel_by_off[ia_va + i * 8]
        f = find_fde(tgt)
        if f is None:
            ia_nofde += 1
            ia_by_cie['outside_fde'] = ia_by_cie.get('outside_fde', 0) + 1
        else:
            if f[0] == tgt:
                ia_exact += 1
            else:
                ia_mid += 1
            key = f'0x{f[2]:x}'
            ia_by_cie[key] = ia_by_cie.get(key, 0) + 1

    # 5. .data.rel.ro -> .text pointer & Rust/C++ vtable structure
    dr_rel_set = {va for va in rel_by_off if dr_va <= va < dr_va + dr_sz}
    dr_r64_set = {va for va in r64_by_off if dr_va <= va < dr_va + dr_sz}
    dr_any_rel = dr_rel_set | dr_r64_set

    dr_text_exact = dr_text_mid = dr_text_nofde = 0
    dr_text_unique_fdes = set()
    dr_text_by_cie = {}
    for slot_va in dr_rel_set:
        tgt = rel_by_off[slot_va]
        if text_va <= tgt < text_va + text_sz:
            f = find_fde(tgt)
            if f is None:
                dr_text_nofde += 1
            else:
                dr_text_unique_fdes.add(f[0])
                key = f'0x{f[2]:x}'
                dr_text_by_cie[key] = dr_text_by_cie.get(key, 0) + 1
                if f[0] == tgt:
                    dr_text_exact += 1
                else:
                    dr_text_mid += 1

    rust_vtables = 0
    rust_vtable_fn_slots = 0
    for slot_va in sorted(dr_rel_set):
        tgt = rel_by_off[slot_va]
        if not (text_va <= tgt < text_va + text_sz and tgt in fde_starts):
            continue
        if (slot_va + 8) in dr_any_rel or (slot_va + 16) in dr_any_rel:
            continue
        if slot_va + 24 > dr_va + dr_sz:
            continue
        off = dr_off + (slot_va - dr_va)
        sz_val, al_val = struct.unpack_from('<QQ', data, off + 8)
        if sz_val < (1 << 30) and al_val in VALID_RUST_ALIGNS and (sz_val % al_val == 0):
            m_cnt = 0
            pva = slot_va + 24
            while pva in dr_rel_set and text_va <= rel_by_off[pva] < text_va + text_sz:
                m_cnt += 1
                pva += 8
            if m_cnt >= 1:
                rust_vtables += 1
                rust_vtable_fn_slots += 1 + m_cnt

    cpp_rtti_prefixes = (
        '_ZTVN10__cxxabiv120__si_class_type_infoE',
        '_ZTVN10__cxxabiv117__class_type_infoE',
        '_ZTVN10__cxxabiv121__vmi_class_type_infoE',
        '_ZTVN10__cxxabiv120__function_type_infoE',
        '_ZTVN10__cxxabiv119__pointer_type_infoE',
    )
    cpp_rtti_counts = {sym: r64_syms.get(sym, 0) for sym in cpp_rtti_prefixes}

    cie_summary = {}
    for k, c in sorted(cies.items()):
        cie_summary[f'0x{k:x}'] = {
            kk: vv for kk, vv in c.items() if not kk.startswith('_')
        }

    static_doc = {
        'target': {'path': TARGET_REL, 'sha256': digest, 'size': len(data)},
        'eh_frame_cies': cie_summary,
        'eh_frame_totals': {
            'cie_count': len(cies),
            'fde_count': len(fdes),
            'fde_total_bytes': sum(e - s for s, e, _, _ in fdes),
            'fdes_with_lsda': sum(1 for _, _, _, l in fdes if l is not None),
            'unique_lsda_pointers': len(lsdas),
            'lsda_outside_gcc_except_table': lsda_outside_gcc,
        },
        'init_array_constructors': {
            'total_entries': ia_sz // 8,
            'exact_fde_starts': ia_exact,
            'mid_fde': ia_mid,
            'outside_fde': ia_nofde,
            'by_cie': dict(sorted(ia_by_cie.items())),
        },
        'data_rel_ro_structure': {
            'section_bytes': dr_sz,
            'relative_reloc_slots': len(dr_rel_set),
            'r64_reloc_slots': len(dr_r64_set),
            'text_pointer_slots_total': dr_text_exact + dr_text_mid + dr_text_nofde,
            'text_pointer_exact_fde_starts': dr_text_exact,
            'text_pointer_mid_fde': dr_text_mid,
            'text_pointer_outside_fde': dr_text_nofde,
            'text_pointer_unique_fdes': len(dr_text_unique_fdes),
            'text_pointer_slots_by_cie': dict(sorted(dr_text_by_cie.items())),
            'candidate_rust_trait_vtables': rust_vtables,
            'candidate_rust_trait_vtable_fn_slots': rust_vtable_fn_slots,
            'cpp_rtti_descriptors_by_vtable': cpp_rtti_counts,
            'cpp_rtti_descriptors_total': sum(cpp_rtti_counts.values()),
            'cpp_pure_virtual_slots': r64_syms.get('__cxa_pure_virtual', 0),
        },
        'r64_relocations': {
            'total': sum(r64_by_section.values()),
            'by_section': dict(sorted(r64_by_section.items())),
            'unique_symbols': len(r64_syms),
            'top_symbols': [
                [sym, cnt]
                for sym, cnt in sorted(r64_syms.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
            ],
        },
        'dynsym_undefined_by_library': dict(sorted(dynsym_undef_by_lib.items())),
        'dynsym_undefined_total': sum(dynsym_undef_by_lib.values()),
    }
    return static_doc, fdes, dr_text_unique_fdes


def cross_reference_byte_windows(repo_root: Path, fdes, dr_text_unique_fdes) -> dict:
    # research/byte-windows.json is an index of shards; load_registry joins them.
    tools = str(Path(__file__).resolve().parents[3] / 'tools')
    if tools not in sys.path:
        sys.path.insert(0, tools)
    from byte_progress import load_registry
    bw = load_registry(repo_root)
    matched_all = {w['start'] for w in bw['windows'] if w.get('target') == 'node115'}
    matched_fp = {
        w['start']
        for w in bw['windows']
        if w.get('target') == 'node115' and 'dependency' not in w
    }
    cie_totals = {}
    cie_matched = {}
    cie_matched_bytes = {}
    cie_total_bytes = {}
    for s, e, c, _ in fdes:
        k = f'0x{c:x}'
        cie_totals[k] = cie_totals.get(k, 0) + 1
        cie_total_bytes[k] = cie_total_bytes.get(k, 0) + (e - s)
        if s in matched_all:
            cie_matched[k] = cie_matched.get(k, 0) + 1
            cie_matched_bytes[k] = cie_matched_bytes.get(k, 0) + (e - s)

    per_cie = {}
    for k in sorted(cie_totals):
        tot_f = cie_totals[k]
        mat_f = cie_matched.get(k, 0)
        tot_b = cie_total_bytes[k]
        mat_b = cie_matched_bytes.get(k, 0)
        per_cie[k] = {
            'total_fdes': tot_f,
            'matched_fdes': mat_f,
            'unmatched_fdes': tot_f - mat_f,
            'matched_fde_pct': round(100.0 * mat_f / tot_f, 4),
            'total_bytes': tot_b,
            'matched_bytes': mat_b,
            'unmatched_bytes': tot_b - mat_b,
            'matched_bytes_pct': round(100.0 * mat_b / tot_b, 4),
        }

    return {
        'registered_node115_windows': len(matched_all),
        'registered_first_party_windows': len(matched_fp),
        'data_rel_ro_unique_text_fdes_total': len(dr_text_unique_fdes),
        'data_rel_ro_unique_text_fdes_matched': len(dr_text_unique_fdes & matched_all),
        'data_rel_ro_unique_text_fdes_matched_first_party': len(dr_text_unique_fdes & matched_fp),
        'data_rel_ro_unique_text_fdes_unmatched': len(dr_text_unique_fdes - matched_all),
        'per_cie_coverage': per_cie,
    }


def assert_static_invariants(doc: dict) -> None:
    if doc['target']['sha256'] != TARGET_SHA256:
        raise ValueError('Target #115 SHA-256 mismatch')
    et = doc['eh_frame_totals']
    if et['cie_count'] != 3 or et['fde_count'] != 135313:
        raise ValueError('Unexpected CIE/FDE count in .eh_frame')
    if et['lsda_outside_gcc_except_table'] != 0:
        raise ValueError('LSDA pointer escaped .gcc_except_table')
    if et['fdes_with_lsda'] != et['unique_lsda_pointers']:
        raise ValueError('Duplicate LSDA pointer across FDEs')
    if doc['eh_frame_cies']['0x39672c']['personality_target'] != '0x5cad7b0':
        raise ValueError('Rust personality target mismatch')
    if doc['eh_frame_cies']['0x730230']['personality_target'] != '__gxx_personality_v0':
        raise ValueError('C++ personality target mismatch')
    dr = doc['data_rel_ro_structure']
    if dr['text_pointer_mid_fde'] != 0 or dr['text_pointer_outside_fde'] != 0:
        raise ValueError('.data.rel.ro -> .text pointer did not land on FDE start')
    if dr['text_pointer_exact_fde_starts'] != 28236:
        raise ValueError('.data.rel.ro -> .text exact FDE start count mismatch')
    if doc['init_array_constructors']['total_entries'] != 168:
        raise ValueError('.init_array constructor count mismatch')
    if doc['dynsym_undefined_total'] != 508:
        raise ValueError('Undefined .dynsym count mismatch')


def run_negative_controls(doc: dict) -> dict:
    controls = {}

    def expect_fail(name, mutator):
        mut = json.loads(json.dumps(doc))
        mutator(mut)
        try:
            assert_static_invariants(mut)
        except ValueError as err:
            controls[name] = str(err)
            return
        raise AssertionError(f'Negative control unexpectedly passed: {name}')

    expect_fail(
        'lsda_outside_gcc_except_table',
        lambda d: d['eh_frame_totals'].__setitem__('lsda_outside_gcc_except_table', 1),
    )
    expect_fail(
        'duplicate_lsda_collision',
        lambda d: d['eh_frame_totals'].__setitem__('unique_lsda_pointers', 52681),
    )
    expect_fail(
        'mid_fde_data_rel_ro_pointer',
        lambda d: d['data_rel_ro_structure'].__setitem__('text_pointer_mid_fde', 1),
    )
    expect_fail(
        'altered_rust_personality',
        lambda d: d['eh_frame_cies']['0x39672c'].__setitem__('personality_target', '0xdeadbeef'),
    )
    expect_fail(
        'altered_cpp_personality',
        lambda d: d['eh_frame_cies']['0x730230'].__setitem__('personality_target', 'wrong'),
    )
    expect_fail(
        'altered_init_array_count',
        lambda d: d['init_array_constructors'].__setitem__('total_entries', 167),
    )
    return controls


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generate', action='store_true', help='Write records.json')
    parser.add_argument('--verify', action='store_true', help='Verify live static ELF + monotonic byte-windows')
    parser.add_argument('--self-test', action='store_true', help='Verify + 6 negative controls')
    args = parser.parse_args()

    packet_dir = Path(__file__).resolve().parent
    repo_root = packet_dir.parents[2]
    rec_path = packet_dir / 'records.json'

    static_doc, fdes, dr_text_unique_fdes = analyze_target_static(repo_root / TARGET_REL)
    assert_static_invariants(static_doc)
    xref = cross_reference_byte_windows(repo_root, fdes, dr_text_unique_fdes)

    if args.generate:
        payload = {
            'schema_version': 1,
            'issue': 3929,
            'static_elf_ground_truth': static_doc,
            'byte_windows_cross_reference_snapshot': xref,
        }
        rec_path.write_text(json.dumps(payload, indent=2) + '\n', encoding='utf-8')
        print(
            f"Wrote {rec_path}: 3 CIEs / {static_doc['eh_frame_totals']['fde_count']} FDEs, "
            f"{static_doc['data_rel_ro_structure']['text_pointer_exact_fde_starts']} .data.rel.ro->.text ptrs, "
            f"{static_doc['data_rel_ro_structure']['candidate_rust_trait_vtables']} Rust trait vtables, "
            f"{static_doc['data_rel_ro_structure']['cpp_rtti_descriptors_total']} C++ RTTI descriptors."
        )
        return 0

    if args.verify or args.self_test:
        committed = load_json(rec_path)
        if committed['static_elf_ground_truth'] != static_doc:
            raise ValueError('Live static ELF parse drifted from committed records.json')
        snap = committed['byte_windows_cross_reference_snapshot']
        # C++ CIE 0x730230 must stay 100% matched; total matched windows must not regress
        if xref['per_cie_coverage']['0x730230']['unmatched_fdes'] != 0:
            raise ValueError('C++ CIE 0x730230 coverage regressed below 100%')
        if xref['registered_node115_windows'] < snap['registered_node115_windows']:
            raise ValueError('Registered node115 byte-window count regressed')
        print(
            f"Verified static ground truth (135,313 FDEs across 3 CIEs, 52,682 unique LSDAs in .gcc_except_table, "
            f"28,236/28,236 exact FDE-start .data.rel.ro->.text ptrs, 168 .init_array ctors, 508 .dynsym imports) "
            f"+ live C++ CIE 4,677/4,677 (100.00%) matched."
        )
        if args.self_test:
            controls = run_negative_controls(static_doc)
            print(f'Negative controls rejected ({len(controls)}/6): {", ".join(sorted(controls))}')
        return 0

    parser.print_help()
    return 2


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, AssertionError) as exc:
        print(f'relro_unwind_audit: {exc}', file=sys.stderr)
        raise SystemExit(1)
