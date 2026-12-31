"""Count selected compiled-code comparisons, never infer whole-module coverage."""
import hashlib
import json
import re
from pathlib import Path

from elf_index import sections


def _exact_float(value):
    # float() accepts underscore, surrounding-whitespace and
    # nan/inf spellings ('1_0', ' 1.5 ', 'nan'), so a respelled
    # numeric field reads as a value it does not spell, or as a
    # non-finite value no evidence writer emitted. Evidence
    # numbers are exact ASCII decimal strings; anything else
    # refuses.
    if type(value) is bool:
        raise TypeError('bool is not a numeric field')
    if type(value) is str:
        text = value[1:] if value[:1] in ('+', '-') else value
        mantissa, sep, exponent = text.lower().partition('e')
        digits = mantissa.replace('.', '', 1)
        if (not digits or any(c not in '0123456789' for c in digits)
                or mantissa.count('.') > 1
                or (sep and (not exponent.lstrip('+-')
                             or any(c not in '0123456789'
                                    for c in exponent.lstrip('+-'))))):
            raise ValueError('numeric text is not an exact decimal spelling')
    return float(value)



def require(ok, message):
    # Evidence packets pass matches, row lists and counts as conditions, and
    # measured values as messages, so both keep ordinary Python semantics.
    if type(message) is str:
        try:
            message.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('requirement message must be UTF-8 text') from None
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'Duplicate key in byte evidence')
    return result


def _reject_constant(name):
    raise ValueError('Non-JSON constant in byte evidence: ' + name)


def _finite_float(text):
    value = _exact_float(text)
    require(value == value and value not in (float('inf'), float('-inf')),
            'Non-finite number in byte evidence: ' + text)
    return value


def loads_evidence(raw):
    """Strict byte-evidence JSON: duplicate keys, NaN/Infinity constants and
    overflowing literals such as 1e999 (which float() decodes to inf) are
    refused instead of silently attesting the #115 byte-coverage evidence."""
    return json.loads(raw, object_pairs_hook=unique_object,
                      parse_constant=_reject_constant,
                      parse_float=_finite_float)


# x86-64 psABI GOTPCRELX relaxations: (start relative to the four-byte field,
# source bytes, relaxed target bytes). mov reg,[rip] keeps its ModRM byte at -1.
RELAXATIONS = {'gotpcrelx-mov-lea': (-2, b'\x8b', b'\x8d'), 'gotpcrelx-call': (-2, b'\xff\x15', b'\x67\xe8')}

# x86-64 ELF TLS psABI relaxations (Ulrich Drepper §4.2.4-4.2.5):
# - tlsgd-gd-le / tlsgd-gd-ie: kind 19 (R_X86_64_TLSGD) paired with kind 4 (PLT32) at offset + 8
# - gottpoff-ie-le: kind 22 (R_X86_64_GOTTPOFF) register-preserving mov/add -> mov-imm/lea/add-imm
TLS_RELAXATIONS = ('tlsgd-gd-le', 'tlsgd-gd-ie', 'gottpoff-ie-le')
_TLSGD_SRC_PREFIX = b'\x66\x48\x8d\x3d'
_TLSGD_SRC_CALL = b'\x66\x66\x48\xe8'
_TLSGD_LE_TARGET = b'\x64\x48\x8b\x04\x25\x00\x00\x00\x00\x48\x8d\x80'
_TLSGD_IE_TARGET = b'\x64\x48\x8b\x04\x25\x00\x00\x00\x00\x48\x03\x05'


def relaxation_bytes(source, target, offset, kind, name):
    """Byte positions a named GOTPCRELX or TLS psABI relaxation rewrites, or None if invalid.

    GOTPCRELX:
      mov-lea: kind 41 (no REX) or 42 (REX.W/REX at -3), ModRM at -1 RIP-relative (mod=00, rm=101).
      call: kind 41, ff 15 -> addr32 call (67 e8).
    TLS psABI:
      tlsgd-gd-le / tlsgd-gd-ie: kind 19, exact 16-byte GD sequence at [offset-4..offset+12);
        returns the 8 rewritten instruction bytes outside [offset..offset+4) and paired PLT32 [offset+8..offset+12).
      gottpoff-ie-le: kind 22, exact 3-byte REX+opcode+ModRM register-preserving IE->LE rewrite at [offset-3..offset).
    """
    if type(kind) is not int or type(name) is not str:
        return None
    if name in RELAXATIONS:
        delta, before, after = RELAXATIONS[name]
        start = offset + delta
        if start < 0 or source[start:start + len(before)] != before or target[start:start + len(after)] != after:
            return None
        if name == 'gotpcrelx-mov-lea':
            if kind not in (41, 42) or source[offset - 1] & 0xc7 != 0x05 or target[offset - 1] != source[offset - 1]:
                return None
            if kind == 42 and not (offset >= 3 and 0x40 <= source[offset - 3] <= 0x4f):
                return None
        elif kind != 41:
            return None
        return set(range(start, start + len(before)))
    if name in ('tlsgd-gd-le', 'tlsgd-gd-ie'):
        if kind != 19 or offset < 4 or offset + 12 > len(source):
            return None
        if source[offset - 4:offset] != _TLSGD_SRC_PREFIX or source[offset + 4:offset + 8] != _TLSGD_SRC_CALL:
            return None
        expected_target = _TLSGD_LE_TARGET if name == 'tlsgd-gd-le' else _TLSGD_IE_TARGET
        if target[offset - 4:offset + 8] != expected_target:
            return None
        return set(range(offset - 4, offset)) | set(range(offset + 4, offset + 8))
    if name == 'gottpoff-ie-le':
        if kind != 22 or offset < 3 or offset + 4 > len(source):
            return None
        s3 = source[offset - 3:offset]
        t3 = target[offset - 3:offset]
        if s3[0] not in (0x48, 0x4c) or (s3[2] & 0xc7) != 0x05:
            return None
        reg = (s3[2] >> 3) & 7
        if s3[1] == 0x8b:
            exp_rex = 0x48 if s3[0] == 0x48 else 0x49
            if t3 != bytes((exp_rex, 0xc7, 0xc0 | reg)):
                return None
            return set(range(offset - 3, offset))
        if s3[1] == 0x03:
            exp_lea = bytes((0x48 if s3[0] == 0x48 else 0x4d, 0x8d, 0x80 | (reg << 3) | reg))
            exp_add = bytes((0x48 if s3[0] == 0x48 else 0x49, 0x81, 0xc0 | reg))
            # rm=100 (rsp/r12) lea needs a SIB byte, so no three-byte lea
            # rewrite exists for that register field; only add-imm32 does.
            if t3 != exp_add and not (reg != 4 and t3 == exp_lea):
                return None
            return set(range(offset - 3, offset))
        return None
    return None


# std::panicking::panic_count cleanup: dec qword fs:[base], then mov byte fs:[base+8],0. In between, the caught
# payload (rax, rdx) may be saved by up to two moves: mov reg,rax|rdx or mov [rsp+disp8],rax|rdx.
PANIC_CLEANUP = re.compile(rb'(\x64\x48\xff\x0c\x25)\0{4}((?:[\x48\x49]\x89[\xc0-\xc7\xd0-\xd7]'
                           rb'|\x48\x89[\x44\x54]\x24.){0,2})(\x64\xc6\x04\x25)\0{5}', re.S)


def check_tpoff32(source, target, offset, row):
    """Check local-exec TLS RELA fields without accepting any opcode relaxation."""
    base, addend = row.get('tls_offset'), row['addend']
    require(type(base) is int and -(1 << 31) <= base < 0 and 0 <= addend < -base
            and source[offset:offset + 4] == bytes(4)
            and target[offset:offset + 4] == (base + addend).to_bytes(4, 'little', signed=True),
            'Invalid TPOFF32 displacement')
    if addend in (0, 8) and base < -8:
        for start in (offset - 5,) if not addend else range(offset - 13, offset - 24, -1):
            found = PANIC_CLEANUP.match(source, start) if start >= 0 else None
            if found and (not addend or found.end() == offset + 5):
                dec, save, clear = found.groups()
                require(target[start:found.end()] == dec + base.to_bytes(4, 'little', signed=True)
                        + save + clear + (base+8).to_bytes(4, 'little', signed=True) + b'\0',
                        'Unexpected TPOFF32 panic cleanup')
                return
    # cmp byte ptr fs:[disp32], imm8 or mov rax,fs:[0] followed by lea reg,[rax+disp32].
    thread_pointer = b'\x64\x48\x8b\x04\x25\0\0\0\0'
    prefixes = (b'\x64\x80\x3c\x25', thread_pointer + b'\x48\x8d\x80',
                thread_pointer + b'\x48\x8d\xb8')
    require(any(offset >= len(p) and (p != prefixes[0] or offset + 4 < len(target))
                and source[offset-len(p):offset] == target[offset-len(p):offset] == p
                for p in prefixes), 'Unexpected TPOFF32 instruction')


def compare(source, target, relocations):
    require(len(source) == len(target) and len(target) > 0, 'Unequal/empty comparison extent')
    masks = set()
    plt32_offsets = {
        row['offset'] for row in relocations
        if type(row.get('offset')) is int and row.get('width', 4) == 4 and row.get('kind', row.get('type')) == 4
    }
    for row in relocations:
        offset, width = row['offset'], row.get('width', 4)
        kind = row.get('kind', row.get('type'))
        # PC32, PLT32, GOTPCREL and GOTPCRELX/REX_GOTPCRELX each occupy one four-byte
        # PC-relative field; TPOFF32 (23) is one four-byte local-exec thread-pointer offset
        # (%fs:imm32), with no instruction rewrite; TLSGD (19) and GOTTPOFF (22) are accepted
        # only with an exact named psABI TLS relaxation verified byte-for-byte against both captures.
        require(type(offset) is int and type(width) is int and width == 4
                and kind in (2, 4, 9, 19, 22, 23, 41, 42) and type(row['addend']) is int,
                'Only recorded four-byte PC32/PLT32/GOTPCREL(X)/TPOFF32/TLS-relaxed fields are supported')
        field = set(range(offset, offset + width))
        if kind == 23 and 'tls_offset' in row:
            check_tpoff32(source, target, offset, row)
        if kind in (19, 22):
            require('relaxation' in row and type(row['relaxation']) is str and row['relaxation'] in TLS_RELAXATIONS,
                    'TLSGD/GOTTPOFF sites require a named psABI TLS relaxation')
        if 'relaxation' in row:
            rname = row['relaxation']
            require(type(rname) is str and (
                (kind in (41, 42) and rname in RELAXATIONS)
                or (kind == 19 and rname in ('tlsgd-gd-le', 'tlsgd-gd-ie'))
                or (kind == 22 and rname == 'gottpoff-ie-le')
            ), 'Only named GOTPCRELX or TLS psABI relaxations are supported')
            if kind == 19:
                require((offset + 8) in plt32_offsets, 'TLSGD relaxation requires paired PLT32 relocation at offset + 8')
            rewritten = relaxation_bytes(source, target, offset, kind, rname)
            require(rewritten is not None, 'Relaxation bytes differ from the named psABI rewrite')
            field |= rewritten
        require(0 <= min(field) and offset + width <= len(target) and not masks & field,
                'Overlapping/out-of-bounds relocation field')
        masks |= field
    differences = {i for i, (a, b) in enumerate(zip(source, target)) if a != b}
    require(len(masks) < len(target), 'No comparable non-relocation bytes')
    return {'bytes': len(target), 'raw_equal_bytes': len(target) - len(differences),
            'relocation_bytes': len(masks), 'non_relocation_bytes': len(target) - len(masks),
            'equal_non_relocation_bytes': len(target) - len(masks) - len(differences - masks),
            'raw_equal': not differences, 'relocation_qualified': not (differences - masks),
            'raw_difference_offsets': sorted(differences),
            'non_relocation_difference_offsets': sorted(differences - masks)}


def compare_data(source, target, relocations, dynamic_relocations, address):
    """Compare a file-backed data excerpt and validate every dynamic relocation slot.

    Zero-filled eight-byte R_X86_64_RELATIVE (kind 8) and named R_X86_64_64 (kind 1)
    words are accepted. Relative addends and named symbol+addend pairs are checked
    against the authenticated ELF's .rela.dyn/.dynsym/.dynstr entries; the pinned
    evidence remains responsible for the pointed-to source/target semantics.
    """
    require(len(source) == len(target) and len(target) > 0, 'Unequal/empty data comparison extent')
    masks = set()
    recorded = set()
    has_named_symbol = False
    for row in relocations:
        offset, width = row['offset'], row.get('width', 8)
        kind, addend = row.get('kind', row.get('type')), row['addend']
        require(type(offset) is int and type(width) is int and width == 8
                and type(kind) is int and kind in (1, 8) and type(addend) is int,
                'Only recorded eight-byte R_X86_64_RELATIVE or named R_X86_64_64 data fields are supported')
        field = set(range(offset, offset + width))
        require(0 <= offset and offset + width <= len(target) and not masks & field,
                'Overlapping/out-of-bounds data relocation field')
        if kind == 8:
            require(dynamic_relocations.get(address + offset) == (8, addend),
                    'Data relocation differs from the authenticated .rela.dyn entry')
        else:
            symbol = row.get('symbol')
            require(type(symbol) is str and len(symbol) > 0,
                    'R_X86_64_64 data fields require a non-empty dynamic symbol name')
            require(dynamic_relocations.get(address + offset) == (1, addend, symbol),
                    'Data relocation differs from the authenticated .rela.dyn entry')
            has_named_symbol = True
        require(source[offset:offset + width] == bytes(width)
                and target[offset:offset + width] == bytes(width),
                'Only zero-filled R_X86_64_RELATIVE or named R_X86_64_64 data fields are supported')
        masks |= field
        recorded.add(offset)
    # Probe the window's own offsets: scanning every .rela.dyn slot per window dominated load_coverage.
    expected = {offset for offset in range(len(target)) if address + offset in dynamic_relocations}
    require(recorded == expected, 'Data window must record every dynamic relocation in its extent')
    differences = {i for i, (a, b) in enumerate(zip(source, target)) if a != b}
    require(len(masks) < len(target) or has_named_symbol, 'No comparable non-relocation data bytes')
    return {'bytes': len(target), 'raw_equal_bytes': len(target) - len(differences),
            'relocation_bytes': len(masks), 'non_relocation_bytes': len(target) - len(masks),
            'equal_non_relocation_bytes': len(target) - len(masks) - len(differences - masks),
            'raw_equal': not differences, 'relocation_qualified': not (differences - masks),
            'raw_difference_offsets': sorted(differences),
            'non_relocation_difference_offsets': sorted(differences - masks)}


def summarize(rows):
    return {**{key: sum(r[key] for r in rows) for key in
               ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes',
                'equal_non_relocation_bytes')},
            'windows': len(rows), 'raw_equal_windows': sum(r['raw_equal'] for r in rows),
            'relocation_qualified_windows': sum(r['relocation_qualified'] for r in rows)}


def fraction(numerator, denominator):
    return f'{numerator:,}/{denominator:,} ({100 * numerator / denominator:.2f}%)' if denominator else 'Unmeasured'


def load_registry(root, registry_path='research/byte-windows.json'):
    """Load byte-window code/data records, materializing referenced shard files."""
    root = Path(root).resolve()

    def read_checked(path):
        candidate = (root / path).resolve()
        require(candidate.is_relative_to(root) and candidate.is_file(), 'Missing/external byte evidence')
        return candidate.read_bytes()

    registry = loads_evidence(read_checked(registry_path))
    require(isinstance(registry, dict), 'Byte registry must be a JSON object')
    require(type(registry.get('schema_version')) is int and registry['schema_version'] == 1,
            'Unknown byte registry schema')
    shards = registry.get('shards', [])
    require(isinstance(shards, list) and all(isinstance(s, str) for s in shards),
            'Invalid byte registry shards list')
    require(len(set(shards)) == len(shards), 'Duplicate shard in byte registry')
    inline = registry.get('windows', [])
    inline_data = registry.get('data_windows', [])
    require(isinstance(inline, list), 'Invalid byte registry windows list')
    require(isinstance(inline_data, list), 'Invalid byte registry data-windows list')
    if not shards:
        return registry
    windows, data_windows = [], []
    # One file, one shard: the duplicate check above compares
    # spellings, so "./shard.json" beside "shard.json" (or a
    # symlink/hardlink alias, or the index itself under another
    # spelling) read the same file twice and counted its
    # windows twice in the registry and its denominator. Judge
    # identity by the resolved file, as the writer's
    # seen_paths does.
    seen_files = set()
    index_file = (root / registry_path).resolve()
    if index_file.is_file():
        index_stat = index_file.stat()
        seen_files.add((index_stat.st_dev, index_stat.st_ino))
    for shard_path in shards:
        candidate = (root / shard_path).resolve()
        if candidate.is_file():
            candidate_stat = candidate.stat()
            identity = (candidate_stat.st_dev, candidate_stat.st_ino)
            require(identity not in seen_files,
                    'Duplicate shard file in byte registry: ' + shard_path)
            seen_files.add(identity)
        shard = loads_evidence(read_checked(shard_path))
        require(isinstance(shard, dict), 'Byte shard must be a JSON object: ' + shard_path)
        require(type(shard.get('schema_version')) is int and shard['schema_version'] == 1,
                'Unknown byte shard schema: ' + shard_path)
        # Only the index lists shards: a nested list was silently ignored,
        # so every window in the shards it named stayed outside the
        # registry (and its denominator) with no error. The census and
        # overlap readers of the same files already refuse this.
        require(not shard.get('shards'),
                'Nested shard list in byte shard: ' + shard_path)
        shard_windows = shard.get('windows')
        shard_data = shard.get('data_windows', [])
        require(isinstance(shard_windows, list), 'Invalid byte shard windows: ' + shard_path)
        require(isinstance(shard_data, list), 'Invalid byte shard data-windows: ' + shard_path)
        windows.extend(shard_windows)
        data_windows.extend(shard_data)
    windows.extend(inline)
    data_windows.extend(inline_data)
    materialized = dict(registry)
    materialized['windows'] = windows
    if data_windows:
        materialized['data_windows'] = data_windows
    materialized.pop('shards', None)
    return materialized


def load_coverage(root, registry_path, components):
    """Recompare pinned code and independent data excerpts; count each target VA once."""
    root = Path(root).resolve()
    def read(path):
        candidate = (root / path).resolve()
        require(candidate.is_relative_to(root) and candidate.is_file(), 'Missing/external byte evidence')
        return candidate.read_bytes()
    registry = load_registry(root, registry_path)
    data_registries = [registry]
    data_registry_path = 'research/data-windows.json'
    if Path(registry_path) != Path(data_registry_path) and (root / data_registry_path).is_file():
        data_registries.append(load_registry(root, data_registry_path))
    pinned = dict(registry['evidence_sha256'])
    coverage_targets = dict(registry['targets'])
    data_items = list(registry.get('data_windows', []))
    for data_registry in data_registries[1:]:
        for path, expected in data_registry['evidence_sha256'].items():
            require(path not in pinned or pinned[path] == expected,
                    'Conflicting byte evidence digest: ' + path)
            pinned[path] = expected
        for name, target in data_registry['targets'].items():
            require(name not in coverage_targets or coverage_targets[name] == target,
                    'Conflicting byte coverage target: ' + name)
            coverage_targets[name] = target
        data_items.extend(data_registry.get('data_windows', []))
    # One authenticated immutable snapshot per load, not one full-file hash
    # per window. A later invocation starts fresh and rechecks changed files.
    evidence_data = {}
    def evidence(path):
        if path not in evidence_data:
            data = read(path)
            require(path in pinned and digest(data) == pinned[path], 'Byte evidence digest changed: ' + path)
            evidence_data[path] = data
        return evidence_data[path]
    records = {}
    def record(path, pointer):
        if path not in records:
            records[path] = loads_evidence(evidence(path))
        value = records[path]
        for key in pointer:
            value = value[key]
        return value
    for path in pinned:
        evidence(path)
    component_targets = {c['id']: c['artifact'] for c in components}
    require(len(component_targets) == len(components), 'Duplicate component id')
    manifest_doc = loads_evidence(read('provenance/artifacts.json'))
    require(isinstance(manifest_doc, dict), 'Invalid artifact manifest')
    manifest_files = manifest_doc.get('files')
    require(isinstance(manifest_files, list)
            and all(isinstance(x, dict) and 'path' in x for x in manifest_files),
            'Invalid artifact manifest')
    manifest_paths = [x['path'] for x in manifest_files]
    require(len(set(manifest_paths)) == len(manifest_paths),
            'Duplicate path in artifact manifest')
    manifest = {x['path']: x for x in manifest_files}
    targets, images, code_sections = {}, {}, {}
    section_tables, dynamic_relocations = {}, {}
    for name, target in coverage_targets.items():
        data = read(target['path'])
        expected = manifest[target['path']]
        require(target['sha256'] == expected['sha256'] == digest(data)
                and len(data) == expected['size'], 'Byte coverage target identity differs')
        images[name] = data
        all_sections = sections(data)
        section_tables[name] = all_sections
        code_sections[name] = [s for s in all_sections if s['type'] == 1 and s['flags'] & 4]
        text = [s for s in code_sections[name] if s['name'] == '.text']
        require(len(text) == 1, 'Expected one executable .text section')
        rela = [s for s in all_sections if s['name'] == '.rela.dyn' and s['type'] == 4]
        require(len(rela) == 1 and rela[0]['size'] % 24 == 0,
                'Expected one well-formed .rela.dyn section')
        dynsym = [s for s in all_sections if s['name'] == '.dynsym' and s['type'] == 11]
        dynstr = [s for s in all_sections if s['name'] == '.dynstr' and s['type'] == 3]
        require(len(dynsym) == 1 and dynsym[0]['size'] % 24 == 0 and len(dynstr) == 1,
                'Expected well-formed .dynsym and .dynstr sections')
        ds_off, ds_sz = dynsym[0]['offset'], dynsym[0]['size']
        dynstr_bytes = data[dynstr[0]['offset']:dynstr[0]['offset'] + dynstr[0]['size']]
        dynamic = {}
        for offset in range(rela[0]['offset'], rela[0]['offset'] + rela[0]['size'], 24):
            slot = int.from_bytes(data[offset:offset + 8], 'little')
            info = int.from_bytes(data[offset + 8:offset + 16], 'little')
            addend = int.from_bytes(data[offset + 16:offset + 24], 'little', signed=True)
            require(slot not in dynamic, 'Duplicate dynamic relocation slot')
            r_type = info & 0xffffffff
            if r_type == 1:
                sym_idx = info >> 32
                require(0 < sym_idx * 24 < ds_sz, 'R_X86_64_64 symbol index out of .dynsym bounds')
                st_name = int.from_bytes(data[ds_off + sym_idx * 24:ds_off + sym_idx * 24 + 4], 'little')
                end_name = dynstr_bytes.find(b'\x00', st_name)
                require(0 <= st_name < end_name, 'Unterminated .dynsym symbol name')
                dynamic[slot] = (1, addend, dynstr_bytes[st_name:end_name].decode('ascii'))
            else:
                dynamic[slot] = (r_type, addend)
        dynamic_relocations[name] = dynamic
        executable = [s for s in all_sections if s['flags'] & 2 and s['flags'] & 4 and s['type'] != 8]
        targets[name] = {**target, 'file_bytes': len(data), 'text_bytes': text[0]['size'],
                         'other_executable_bytes': sum(s['size'] for s in executable if s['name'] != '.text'),
                         'allocated_data_bytes': sum(s['size'] for s in all_sections
                                                     if s['flags'] & 2 and not s['flags'] & 4 and s['type'] != 8),
                         'zero_fill_bytes': sum(s['size'] for s in all_sections if s['flags'] & 2 and s['type'] == 8)}
    rows, data_rows, extent_mismatches, seen_ids, intervals = [], [], [], set(), {}
    for item in registry['windows']:
        name, target = item['id'], item['target']
        mode = item.get('comparison_mode', 'offset-aligned')
        require(mode in ('offset-aligned', 'extent-mismatch'), 'Unknown comparison mode')
        require('dependency' not in item or item['dependency'] in
                ('rust-core', 'rust-alloc', 'rust-std', 'compiler-builtins', 'vendored-crates', 'native-libraries', 'zstandard', 'mio', 'socket2'), 'Unknown dependency attribution')
        require(item['evidence'] in pinned, 'Comparison evidence must be hash-pinned')
        require(name not in seen_ids, 'Duplicate comparison id')
        seen_ids.add(name)
        require(item['component'] in component_targets and target in images, 'Unknown byte-window owner/target')
        require(component_targets[item['component']] == target,
                'Byte-window component belongs to another target')
        start, end = item['start'], item['end']
        require(type(start) is int and type(end) is int and 0 <= start < end, 'Invalid window bounds')
        intervals.setdefault(target, []).append((start, end))
        mapped = [s for s in code_sections[target] if s['address'] <= start and end <= s['address'] + s['size']]
        require(len(mapped) == 1, 'Window outside unique executable section')
        section = mapped[0]
        require(section['name'] == '.text', 'Window outside the .text coverage denominator')
        offset = section['offset'] + start - section['address']
        captured = images[target][offset:offset + end - start]
        require(len(captured) == end - start and digest(captured) == item['target_body_sha256'],
                'Target window digest/extent changed')
        source = evidence(item['source']['path'])
        require(item['source'].get('encoding') in ('binary', 'hex'), 'Unknown excerpt encoding')
        if item['source'].get('encoding') == 'hex':
            source = bytes.fromhex(source.decode('ascii'))
        begin = item['source'].get('offset', 0)
        require(type(begin) is int and begin >= 0, 'Invalid source excerpt offset')
        require(mode != 'extent-mismatch' or 'length' in item['source'],
                'Extent mismatch requires explicit source length')
        length = item['source'].get('length', end - start)
        require(type(length) is int and length > 0 and begin + length <= len(source),
                'Invalid source comparison extent')
        source = source[begin:begin + length]
        require(digest(source) == item['source']['body_sha256'], 'Source body digest changed')
        if mode == 'extent-mismatch':
            require(len(source) != len(captured), 'Extent-mismatch mode requires unequal extents')
            require(item.get('relocations') is None, 'Extent mismatch has no shared relocation mask')
            require(not any(key in item for key in
                            ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes',
                             'equal_non_relocation_bytes', 'raw_difference_offsets',
                             'non_relocation_difference_offsets')),
                    'Extent mismatch cannot supply aligned-byte metrics')
            # Preserve both complete authenticated extents without inventing an
            # offset alignment, byte denominator, prefix comparison or padding.
            extent_mismatches.append({**item, 'status': 'unmatched-extent',
                                      'target_bytes': len(captured), 'source_bytes': len(source),
                                      'raw_equal': False, 'relocation_qualified': False,
                                      'aligned_byte_comparison': None})
            continue
        reference = item.get('relocations')
        relocations = record(reference['path'], reference['pointer']) if reference else []
        pointer = reference['pointer'] if reference else []
        if len(pointer) == 3 and pointer[0] == 'records' and pointer[2] == 'relocations':
            # A per-record census pointer must name this window's own record.
            owner = record(reference['path'], pointer[:2])
            require(owner.get('start') == start and owner.get('end') == end
                    and owner.get('source_offset') == item['source'].get('offset', 0)
                    and owner.get('source_body_sha256') == item['source']['body_sha256'],
                    'Relocation record belongs to another window')
        if isinstance(relocations, dict):
            relocations = [relocations]
        rows.append({**item, **compare(source, captured, relocations)})
    for item in data_items:
        name, target = item['id'], item['target']
        require(item.get('comparison_mode', 'offset-aligned') == 'offset-aligned',
                'Data windows require equal extents')
        require('dependency' not in item or item['dependency'] in
                ('rust-core', 'rust-alloc', 'rust-std', 'compiler-builtins', 'vendored-crates', 'native-libraries', 'zstandard', 'mio', 'socket2'), 'Unknown dependency attribution')
        require(item['evidence'] in pinned, 'Comparison evidence must be hash-pinned')
        require(name not in seen_ids, 'Duplicate comparison id')
        seen_ids.add(name)
        require(item['component'] in component_targets and target in images, 'Unknown byte-window owner/target')
        require(component_targets[item['component']] == target,
                'Byte-window component belongs to another target')
        start, size = item['address'], item['size']
        require(type(start) is int and type(size) is int and start >= 0 and size > 0
                and 'start' not in item and 'end' not in item, 'Invalid data-window address/size')
        end = start + size
        intervals.setdefault(target, []).append((start, end))
        section_name = item.get('section')
        require(type(section_name) is str, 'Data window requires a section')
        mapped = [s for s in section_tables[target]
                  if s['name'] == section_name and s['type'] != 8
                  and s['address'] <= start and end <= s['address'] + s['size']]
        require(len(mapped) == 1, 'Data window outside its declared file-backed section')
        section = mapped[0]
        require(not section['flags'] & 4, 'Data window belongs to an executable section')
        offset = section['offset'] + start - section['address']
        captured = images[target][offset:offset + size]
        require(len(captured) == size and digest(captured) == item['target_body_sha256'],
                'Target data-window digest/extent changed')
        source = evidence(item['source']['path'])
        require(item['source'].get('encoding') in ('binary', 'hex'), 'Unknown excerpt encoding')
        if item['source'].get('encoding') == 'hex':
            source = bytes.fromhex(source.decode('ascii'))
        begin = item['source'].get('offset', 0)
        length = item['source'].get('length', size)
        require(type(begin) is int and begin >= 0 and type(length) is int and length == size
                and begin + length <= len(source), 'Invalid source data comparison extent')
        source = source[begin:begin + length]
        require(digest(source) == item['source']['body_sha256'], 'Source body digest changed')
        reference = item.get('relocations')
        relocations = record(reference['path'], reference['pointer']) if reference else []
        if isinstance(relocations, dict):
            relocations = [relocations]
        require(isinstance(relocations, list), 'Invalid data relocation records')
        data_rows.append({**item, 'start': start, 'end': end,
                          **compare_data(source, captured, relocations,
                                         dynamic_relocations[target], start)})
    for target_intervals in intervals.values():
        target_intervals.sort()
        for (_, prev_end), (next_start, _) in zip(target_intervals, target_intervals[1:]):
            require(prev_end <= next_start, 'Overlapping target windows would double count bytes')
    result = {**({'extent_mismatches': extent_mismatches} if extent_mismatches else {}),
        'targets': targets, 'windows': rows, 'components': {
        c['id']: summarize([r for r in rows if r['component'] == c['id'] and r['target'] == c['artifact'] and 'dependency' not in r])
        for c in components}, 'totals': {name: summarize([r for r in rows if r['target'] == name])
                                        for name in targets},
        'dependencies': {name: {dep: summarize([r for r in rows if r['target'] == name and r.get('dependency') == dep])
                               for dep in sorted({r['dependency'] for r in rows if r['target'] == name and 'dependency' in r})}
                         for name in targets}}
    if data_rows:
        result['data_windows'] = data_rows
        result['data_totals'] = {name: summarize([r for r in data_rows if r['target'] == name])
                                 for name in targets}
        result['data_sections'] = {
            name: {section: summarize([r for r in data_rows if r['target'] == name and r['section'] == section])
                   for section in sorted({r['section'] for r in data_rows if r['target'] == name})}
            for name in targets}
    return result
