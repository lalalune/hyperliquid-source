#!/usr/bin/env python3
"""Pure-Python ELF64 dynamic-linking, section, relocation, and unwind audit.

Issue #3929 (Release Requirements #3, #4, #6): parses the authenticated Linux
x86-64 node #115 binary (artifacts/node/115/hl-node) and compares every loadable
segment, allocated section, PT_DYNAMIC/DT_NEEDED/VERNEED binding, .rela.dyn
relocation landing section, .eh_frame_hdr FDE count, TLS layout, and .comment
toolchain stamp against the offline-built src/hl-node release executable.

Never executes the captured target binary.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032

PT_NAMES = {
    1: 'PT_LOAD',
    2: 'PT_DYNAMIC',
    3: 'PT_INTERP',
    4: 'PT_NOTE',
    6: 'PT_PHDR',
    7: 'PT_TLS',
    0x6474E550: 'PT_GNU_EH_FRAME',
    0x6474E551: 'PT_GNU_STACK',
    0x6474E552: 'PT_GNU_RELRO',
    0x6474E553: 'PT_GNU_PROPERTY',
}

SHT_NOBITS = 8
SHF_ALLOC = 0x2
SHF_TLS = 0x400

DT_NULL = 0
DT_NEEDED = 1
DT_PLTRELSZ = 2
DT_PLTGOT = 3
DT_STRTAB = 5
DT_SYMTAB = 6
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_STRSZ = 10
DT_PLTREL = 20
DT_JMPREL = 23
DT_BIND_NOW = 24
DT_INIT_ARRAY = 25
DT_FINI_ARRAY = 26
DT_INIT_ARRAYSZ = 27
DT_FINI_ARRAYSZ = 28
DT_FLAGS = 30
DT_RELRSZ = 35
DT_RELR = 36
DT_RELACOUNT = 0x6FFFFFF9
DT_FLAGS_1 = 0x6FFFFFFB
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF

DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

RELA_TYPES = {
    1: 'R_X86_64_64',
    5: 'R_X86_64_COPY',
    6: 'R_X86_64_GLOB_DAT',
    7: 'R_X86_64_JUMP_SLOT',
    8: 'R_X86_64_RELATIVE',
    16: 'R_X86_64_DTPMOD64',
    17: 'R_X86_64_DTPOFF64',
    18: 'R_X86_64_TPOFF64',
    37: 'R_X86_64_IRELATIVE',
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _cstr(buf: bytes, offset: int) -> str:
    end = buf.index(0, offset)
    return buf[offset:end].decode('utf-8', 'replace')


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object)


def parse_elf(path: Path, compute_sha256: bool = True) -> dict:
    data = path.read_bytes()
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        raise ValueError(f'Not a 64-bit little-endian ELF: {path}')

    e_type, e_machine, e_version, e_entry, e_phoff, e_shoff = struct.unpack_from(
        '<HHIQQQ', data, 16
    )
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
        '<HHHHH', data, 54
    )

    phdrs = []
    for i in range(e_phnum):
        base = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
            struct.unpack_from('<IIQQQQQQ', data, base)
        )
        phdrs.append({
            'index': i,
            'type': PT_NAMES.get(p_type, f'0x{p_type:x}'),
            'flags': p_flags,
            'offset': p_offset,
            'vaddr': p_vaddr,
            'filesz': p_filesz,
            'memsz': p_memsz,
            'align': p_align,
        })

    shstr_off, = struct.unpack_from('<Q', data, e_shoff + e_shstrndx * e_shentsize + 24)
    sections = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        (
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_off,
            sh_size,
            sh_link,
            sh_info,
            sh_align,
            sh_entsize,
        ) = struct.unpack_from('<IIQQQQIIQQ', data, base)
        sections.append({
            'index': i,
            'name': _cstr(data, shstr_off + sh_name),
            'type': sh_type,
            'flags': sh_flags,
            'addr': sh_addr,
            'offset': sh_off,
            'size': sh_size,
            'link': sh_link,
            'info': sh_info,
            'align': sh_align,
            'entsize': sh_entsize,
        })
    sec_by_name = {s['name']: s for s in sections}

    # Map ordinary PT_LOAD VAs to section names (skip SHF_TLS NOBITS .tbss
    # because .tbss shares VA with .fini_array/.init_array/.data.rel.ro).
    non_tls_alloc = [
        s
        for s in sections
        if (s['flags'] & SHF_ALLOC)
        and s['size'] > 0
        and not ((s['flags'] & SHF_TLS) and s['type'] == SHT_NOBITS)
    ]

    def section_of_va(va: int) -> str:
        for s in non_tls_alloc:
            if s['addr'] <= va < s['addr'] + s['size']:
                return s['name']
        for s in non_tls_alloc:
            if va == s['addr'] + s['size']:
                return s['name'] + '+end'
        return '<outside>'

    # PT_DYNAMIC parsing
    dyn_sec = sec_by_name.get('.dynamic')
    dynstr_sec = sec_by_name.get('.dynstr')
    dyn_info = {
        'dt_needed': [],
        'dt_flags': 0,
        'dt_flags_1': 0,
        'bind_now': False,
        'pie': False,
        'dt_relr_present': False,
        'dt_relasz': 0,
        'dt_relacount': 0,
        'dt_pltrelsz': 0,
        'dt_pltrel_is_rela': False,
        'dt_init_arraysz': 0,
        'init_array_entries': 0,
        'dt_fini_arraysz': 0,
        'fini_array_entries': 0,
        'dt_verneednum': 0,
    }
    if dyn_sec and dynstr_sec:
        n_dyn = dyn_sec['size'] // 16
        for i in range(n_dyn):
            d_tag, d_val = struct.unpack_from('<qQ', data, dyn_sec['offset'] + i * 16)
            if d_tag == DT_NULL:
                break
            elif d_tag == DT_NEEDED:
                dyn_info['dt_needed'].append(_cstr(data, dynstr_sec['offset'] + d_val))
            elif d_tag == DT_FLAGS:
                dyn_info['dt_flags'] = d_val
                if d_val & DF_BIND_NOW:
                    dyn_info['bind_now'] = True
            elif d_tag == DT_BIND_NOW:
                dyn_info['bind_now'] = True
            elif d_tag == DT_FLAGS_1:
                dyn_info['dt_flags_1'] = d_val
                if d_val & DF_1_NOW:
                    dyn_info['bind_now'] = True
                if d_val & DF_1_PIE:
                    dyn_info['pie'] = True
            elif d_tag in (DT_RELR, DT_RELRSZ):
                dyn_info['dt_relr_present'] = True
            elif d_tag == DT_RELASZ:
                dyn_info['dt_relasz'] = d_val
            elif d_tag == DT_RELACOUNT:
                dyn_info['dt_relacount'] = d_val
            elif d_tag == DT_PLTRELSZ:
                dyn_info['dt_pltrelsz'] = d_val
            elif d_tag == DT_PLTREL:
                dyn_info['dt_pltrel_is_rela'] = d_val == DT_RELA
            elif d_tag == DT_INIT_ARRAYSZ:
                dyn_info['dt_init_arraysz'] = d_val
                dyn_info['init_array_entries'] = d_val // 8
            elif d_tag == DT_FINI_ARRAYSZ:
                dyn_info['dt_fini_arraysz'] = d_val
                dyn_info['fini_array_entries'] = d_val // 8
            elif d_tag == DT_VERNEEDNUM:
                dyn_info['dt_verneednum'] = d_val

    # .gnu.version_r (VERNEED) parsing
    verneed = {}
    verneed_sec = sec_by_name.get('.gnu.version_r')
    if verneed_sec and dynstr_sec and dyn_info['dt_verneednum'] > 0:
        pos = verneed_sec['offset']
        for _ in range(dyn_info['dt_verneednum']):
            vn_version, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from(
                '<HHIII', data, pos
            )
            lib_name = _cstr(data, dynstr_sec['offset'] + vn_file)
            versions = []
            aux_pos = pos + vn_aux
            for _ in range(vn_cnt):
                vna_hash, vna_flags, vna_other, vna_name, vna_next = struct.unpack_from(
                    '<IHHII', data, aux_pos
                )
                versions.append(_cstr(data, dynstr_sec['offset'] + vna_name))
                if vna_next == 0:
                    break
                aux_pos += vna_next
            verneed[lib_name] = versions
            if vn_next == 0:
                break
            pos += vn_next

    # .dynsym summary
    dynsym_summary = {'total': 0, 'undefined': 0, 'defined': 0}
    dynsym_sec = sec_by_name.get('.dynsym')
    if dynsym_sec:
        n_sym = dynsym_sec['size'] // 24
        dynsym_summary['total'] = n_sym
        for i in range(1, n_sym):
            st_shndx, = struct.unpack_from('<H', data, dynsym_sec['offset'] + i * 24 + 6)
            if st_shndx == 0:
                dynsym_summary['undefined'] += 1
            else:
                dynsym_summary['defined'] += 1

    # .rela.dyn and .rela.plt analysis
    relocations = {}
    for rname in ('.rela.dyn', '.rela.plt'):
        rsec = sec_by_name.get(rname)
        if not rsec:
            continue
        n_ent = rsec['size'] // 24
        type_counts = {}
        rel_offset_secs = {}
        rel_addend_secs = {}
        for i in range(n_ent):
            r_off, r_info, r_add = struct.unpack_from('<QQq', data, rsec['offset'] + i * 24)
            rtype = r_info & 0xFFFFFFFF
            tlabel = RELA_TYPES.get(rtype, f'TYPE_{rtype}')
            type_counts[tlabel] = type_counts.get(tlabel, 0) + 1
            if rtype == 8:  # R_X86_64_RELATIVE
                osec = section_of_va(r_off)
                asec = section_of_va(r_add)
                rel_offset_secs[osec] = rel_offset_secs.get(osec, 0) + 1
                rel_addend_secs[asec] = rel_addend_secs.get(asec, 0) + 1
        entry = {
            'entries': n_ent,
            'by_type': dict(sorted(type_counts.items())),
        }
        if rel_offset_secs:
            entry['relative_r_offset_sections'] = dict(sorted(rel_offset_secs.items()))
            entry['relative_r_addend_sections'] = dict(sorted(rel_addend_secs.items()))
        relocations[rname] = entry

    # .eh_frame_hdr parsing
    eh_hdr_info = None
    eh_hdr_sec = sec_by_name.get('.eh_frame_hdr')
    if eh_hdr_sec and eh_hdr_sec['size'] >= 12:
        ver, eh_ptr_enc, fde_cnt_enc, tbl_enc = struct.unpack_from(
            '<BBBB', data, eh_hdr_sec['offset']
        )
        eh_ptr_rel, fde_count = struct.unpack_from('<ii', data, eh_hdr_sec['offset'] + 4)
        eh_hdr_info = {
            'version': ver,
            'eh_frame_ptr_enc': eh_ptr_enc,
            'fde_count_enc': fde_cnt_enc,
            'table_enc': tbl_enc,
            'fde_count': fde_count,
            'eh_frame_hdr_bytes': eh_hdr_sec['size'],
            'eh_frame_bytes': sec_by_name['.eh_frame']['size'] if '.eh_frame' in sec_by_name else 0,
            'gcc_except_table_bytes': (
                sec_by_name['.gcc_except_table']['size']
                if '.gcc_except_table' in sec_by_name
                else 0
            ),
        }

    # .comment strings
    comment_strings = []
    comment_sec = sec_by_name.get('.comment')
    if comment_sec:
        raw_comment = data[comment_sec['offset'] : comment_sec['offset'] + comment_sec['size']]
        comment_strings = [
            chunk.decode('utf-8', 'replace')
            for chunk in raw_comment.split(b'\x00')
            if chunk
        ]

    # .note.ABI-tag and .note.gnu.build-id
    notes = {}
    for nname in ('.note.ABI-tag', '.note.gnu.build-id'):
        nsec = sec_by_name.get(nname)
        if not nsec or nsec['size'] < 12:
            continue
        namesz, descsz, ntype = struct.unpack_from('<III', data, nsec['offset'])
        desc_off = nsec['offset'] + 12 + ((namesz + 3) & ~3)
        desc = data[desc_off : desc_off + descsz]
        if nname == '.note.ABI-tag' and len(desc) >= 16:
            os_id, maj, minor, patch = struct.unpack_from('<IIII', desc, 0)
            notes['abi_tag'] = {'os': os_id, 'version': f'{maj}.{minor}.{patch}'}
        elif nname == '.note.gnu.build-id':
            notes['build_id'] = desc.hex()

    # PT_GNU_STACK & PT_GNU_RELRO & PT_TLS
    gnu_stack = next((p for p in phdrs if p['type'] == 'PT_GNU_STACK'), None)
    gnu_relro = next((p for p in phdrs if p['type'] == 'PT_GNU_RELRO'), None)
    pt_tls = next((p for p in phdrs if p['type'] == 'PT_TLS'), None)
    pt_loads = [p for p in phdrs if p['type'] == 'PT_LOAD']

    # Allocated section sizes map
    alloc_sections = {
        s['name']: {
            'addr': s['addr'],
            'offset': s['offset'],
            'size': s['size'],
            'align': s['align'],
            'flags': s['flags'],
            'nobits': s['type'] == SHT_NOBITS,
        }
        for s in sections
        if (s['flags'] & SHF_ALLOC) and s['name']
    }

    result = {
        'file_size': len(data),
        'e_type': e_type,
        'e_machine': e_machine,
        'e_phnum': e_phnum,
        'e_shnum': e_shnum,
        'pt_load_count': len(pt_loads),
        'pt_load_total_filesz': sum(p['filesz'] for p in pt_loads),
        'pt_load_total_memsz': sum(p['memsz'] for p in pt_loads),
        'pt_tls': {
            'filesz': pt_tls['filesz'],
            'memsz': pt_tls['memsz'],
            'align': pt_tls['align'],
            'tbss_bytes': pt_tls['memsz'] - pt_tls['filesz'],
        }
        if pt_tls
        else None,
        'pt_gnu_relro': {
            'vaddr': gnu_relro['vaddr'],
            'filesz': gnu_relro['filesz'],
            'memsz': gnu_relro['memsz'],
        }
        if gnu_relro
        else None,
        'pt_gnu_stack_non_executable': bool(gnu_stack and (gnu_stack['flags'] & 1) == 0),
        'dynamic': dyn_info,
        'verneed': verneed,
        'verneed_total_versions': sum(len(v) for v in verneed.values()),
        'dynsym': dynsym_summary,
        'relocations': relocations,
        'unwind': eh_hdr_info,
        'comment': comment_strings,
        'notes': notes,
        'alloc_sections': alloc_sections,
    }
    if compute_sha256:
        result['sha256'] = sha256_bytes(data)
    return result


KEY_SECTIONS = (
    '.text',
    '.rodata',
    '.eh_frame',
    '.eh_frame_hdr',
    '.gcc_except_table',
    '.rela.dyn',
    '.rela.plt',
    '.data.rel.ro',
    '.got',
    '.got.plt',
    '.init_array',
    '.fini_array',
    '.tdata',
    '.tbss',
    '.data',
    '.bss',
)


def compare_target_and_rebuilt(target: dict, rebuilt: dict) -> dict:
    section_deltas = {}
    for name in KEY_SECTIONS:
        t_sz = target['alloc_sections'].get(name, {}).get('size', 0)
        r_sz = rebuilt['alloc_sections'].get(name, {}).get('size', 0)
        section_deltas[name] = {
            'target_bytes': t_sz,
            'rebuilt_bytes': r_sz,
            'gap_bytes': t_sz - r_sz,
            'rebuilt_pct_of_target': round(100.0 * r_sz / t_sz, 4) if t_sz else None,
        }

    t_needed = target['dynamic']['dt_needed']
    r_needed = rebuilt['dynamic']['dt_needed']
    t_comment = set(target['comment'])
    r_comment = set(rebuilt['comment'])

    return {
        'loader_policy_matches': {
            'pie': target['e_type'] == 3 and rebuilt['e_type'] == 3 and target['dynamic']['pie'] and rebuilt['dynamic']['pie'],
            'bind_now': target['dynamic']['bind_now'] and rebuilt['dynamic']['bind_now'],
            'pt_gnu_relro': bool(target['pt_gnu_relro']) and bool(rebuilt['pt_gnu_relro']),
            'pt_gnu_stack_non_executable': target['pt_gnu_stack_non_executable'] and rebuilt['pt_gnu_stack_non_executable'],
            'dt_relr_absent': (not target['dynamic']['dt_relr_present']) and (not rebuilt['dynamic']['dt_relr_present']),
            'pltrel_is_rela': target['dynamic']['dt_pltrel_is_rela'] and rebuilt['dynamic']['dt_pltrel_is_rela'],
        },
        'toolchain_stamps': {
            'matched_exact': sorted(t_comment & r_comment),
            'target_only': sorted(t_comment - r_comment),
            'rebuilt_only': sorted(r_comment - t_comment),
        },
        'dt_needed': {
            'matched': [lib for lib in t_needed if lib in r_needed],
            'missing_in_rebuilt': [lib for lib in t_needed if lib not in r_needed],
            'extra_in_rebuilt': [lib for lib in r_needed if lib not in t_needed],
        },
        'fde_count': {
            'target': target['unwind']['fde_count'],
            'rebuilt': rebuilt['unwind']['fde_count'],
            'gap': target['unwind']['fde_count'] - rebuilt['unwind']['fde_count'],
        },
        'relative_relocations': {
            'target': target['dynamic']['dt_relacount'],
            'rebuilt': rebuilt['dynamic']['dt_relacount'],
            'gap': target['dynamic']['dt_relacount'] - rebuilt['dynamic']['dt_relacount'],
        },
        'init_array_entries': {
            'target': target['dynamic']['init_array_entries'],
            'rebuilt': rebuilt['dynamic']['init_array_entries'],
            'gap': target['dynamic']['init_array_entries'] - rebuilt['dynamic']['init_array_entries'],
        },
        'section_deltas': section_deltas,
    }


def assert_target_invariants(target: dict) -> None:
    if target.get('sha256') != TARGET_SHA256 or target['file_size'] != TARGET_SIZE:
        raise ValueError('Target #115 SHA-256 or file size mismatch')
    if target['e_type'] != 3 or target['e_machine'] != 62:
        raise ValueError('Target #115 must be x86-64 PIE (ET_DYN, EM_X86_64)')
    dyn = target['dynamic']
    if not (dyn['bind_now'] and dyn['pie'] and not dyn['dt_relr_present']):
        raise ValueError('Target #115 dynamic-loader policy invariant failed')
    if not target['pt_gnu_stack_non_executable']:
        raise ValueError('Target #115 PT_GNU_STACK must be non-executable')
    expected_needed = [
        'libstdc++.so.6',
        'libssl.so.3',
        'libcrypto.so.3',
        'libgcc_s.so.1',
        'libm.so.6',
        'libc.so.6',
        'ld-linux-x86-64.so.2',
    ]
    if dyn['dt_needed'] != expected_needed:
        raise ValueError(f"Target #115 DT_NEEDED mismatch: {dyn['dt_needed']}")
    if target['verneed_total_versions'] != 53 or 'GLIBC_2.39' not in target['verneed'].get('libc.so.6', []):
        raise ValueError('Target #115 VERNEED symbol-version floor mismatch')
    if target['relocations']['.rela.dyn']['by_type'].get('R_X86_64_RELATIVE') != 59534:
        raise ValueError('Target #115 R_X86_64_RELATIVE count mismatch')
    if target['unwind']['fde_count'] != 135313:
        raise ValueError('Target #115 .eh_frame_hdr FDE count mismatch')


def assert_rebuilt_invariants(rebuilt: dict) -> None:
    if rebuilt['e_type'] != 3 or rebuilt['e_machine'] != 62:
        raise ValueError('Rebuilt hl-node must be x86-64 PIE')
    dyn = rebuilt['dynamic']
    if not (dyn['bind_now'] and dyn['pie'] and not dyn['dt_relr_present']):
        raise ValueError('Rebuilt hl-node dynamic-loader policy mismatch')
    if not rebuilt['pt_gnu_stack_non_executable'] or not rebuilt['pt_gnu_relro']:
        raise ValueError('Rebuilt hl-node missing PT_GNU_RELRO or non-exec PT_GNU_STACK')
    if 'rustc version 1.95.0 (59807616e 2026-04-14)' not in rebuilt['comment']:
        raise ValueError('Rebuilt hl-node missing exact Rust 1.95.0 (59807616e) stamp')
    if not any('Linker: LLD 22.1.2' in line for line in rebuilt['comment']):
        raise ValueError('Rebuilt hl-node missing exact LLD 22.1.2 linker stamp')


def run_negative_controls(target: dict) -> dict:
    controls = {}

    def expect_fail(name, mutator):
        doc = json.loads(json.dumps(target))
        mutator(doc)
        try:
            assert_target_invariants(doc)
        except ValueError as err:
            controls[name] = str(err)
            return
        raise AssertionError(f'Negative control unexpectedly passed: {name}')

    expect_fail(
        'missing_dt_needed_libssl',
        lambda d: d['dynamic']['dt_needed'].remove('libssl.so.3'),
    )
    expect_fail(
        'missing_bind_now',
        lambda d: d['dynamic'].__setitem__('bind_now', False),
    )
    expect_fail(
        'executable_gnu_stack',
        lambda d: d.__setitem__('pt_gnu_stack_non_executable', False),
    )
    expect_fail(
        'altered_verneed_glibc_floor',
        lambda d: d['verneed']['libc.so.6'].remove('GLIBC_2.39'),
    )
    expect_fail(
        'corrupted_relative_reloc_count',
        lambda d: d['relocations']['.rela.dyn']['by_type'].__setitem__('R_X86_64_RELATIVE', 59533),
    )
    expect_fail(
        'altered_eh_frame_hdr_fde_count',
        lambda d: d['unwind'].__setitem__('fde_count', 135312),
    )
    return controls


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generate', metavar='REBUILT_BIN', help='Generate comparison.json using rebuilt hl-node ELF')
    parser.add_argument('--verify', action='store_true', help='Verify target #115 live against comparison.json')
    parser.add_argument('--verify-rebuilt', metavar='REBUILT_BIN', help='Also verify a rebuilt hl-node ELF binary')
    parser.add_argument('--self-test', action='store_true', help='Verify target #115 + run 6 negative controls')
    parser.add_argument('--cli-version', default='', help='Optional recorded hl-node --version output')
    parser.add_argument('--cargo-test-summary', default='', help='Optional recorded cargo test summary')
    args = parser.parse_args()

    packet_dir = Path(__file__).resolve().parent
    repo_root = packet_dir.parents[2]
    target_path = repo_root / TARGET_REL
    comp_path = packet_dir / 'comparison.json'

    live_target = parse_elf(target_path, compute_sha256=True)
    assert_target_invariants(live_target)

    if args.generate:
        rebuilt_path = Path(args.generate).resolve()
        rebuilt = parse_elf(rebuilt_path, compute_sha256=True)
        assert_rebuilt_invariants(rebuilt)
        doc = {
            'schema_version': 1,
            'issue': 3929,
            'target_115': live_target,
            'rebuilt_hl_node_snapshot': {
                **rebuilt,
                'cli_version': args.cli_version,
                'cargo_test_summary': args.cargo_test_summary,
            },
            'comparison': compare_target_and_rebuilt(live_target, rebuilt),
        }
        comp_path.write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
        print(
            f"Wrote {comp_path}: target #115 ({live_target['unwind']['fde_count']} FDEs, "
            f"{live_target['dynamic']['dt_relacount']} RELATIVE relocs, "
            f"{len(live_target['dynamic']['dt_needed'])} DT_NEEDED) vs rebuilt hl-node "
            f"({rebuilt['unwind']['fde_count']} FDEs, {rebuilt['dynamic']['dt_relacount']} RELATIVE relocs, "
            f"{len(rebuilt['dynamic']['dt_needed'])} DT_NEEDED)"
        )
        return 0

    if args.verify or args.self_test or args.verify_rebuilt:
        committed = load_json(comp_path)
        if committed['target_115'] != live_target:
            raise ValueError('Live target #115 ELF parse differs from committed comparison.json')
        assert_rebuilt_invariants(committed['rebuilt_hl_node_snapshot'])
        if args.verify_rebuilt:
            rebuilt = parse_elf(Path(args.verify_rebuilt).resolve(), compute_sha256=True)
            assert_rebuilt_invariants(rebuilt)
        print(
            f"Verified target #115 ELF ground truth ({live_target['file_size']:,} B, "
            f"{live_target['unwind']['fde_count']:,} FDEs, "
            f"{live_target['dynamic']['dt_relacount']:,} RELATIVE relocs, "
            f"{len(live_target['dynamic']['dt_needed'])} DT_NEEDED / "
            f"{live_target['verneed_total_versions']} VERNEED versions)."
        )
        if args.self_test:
            controls = run_negative_controls(live_target)
            print(f'Negative controls rejected ({len(controls)}/6): {", ".join(sorted(controls))}')
        return 0

    parser.print_help()
    return 2


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, AssertionError) as exc:
        print(f'elf_audit: {exc}', file=sys.stderr)
        raise SystemExit(1)
