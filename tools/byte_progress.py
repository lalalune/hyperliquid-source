"""Count selected compiled-code comparisons, never infer whole-module coverage."""
import hashlib
import json
from pathlib import Path

from elf_index import sections


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'Duplicate key in byte evidence')
    return result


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


def check_tpoff32(source, target, offset, row):
    """Check local-exec TLS RELA fields without accepting any opcode relaxation."""
    base, addend = row.get('tls_offset'), row['addend']
    require(type(base) is int and -(1 << 31) <= base < 0 and 0 <= addend < -base
            and source[offset:offset + 4] == bytes(4)
            and target[offset:offset + 4] == (base + addend).to_bytes(4, 'little', signed=True),
            'Invalid TPOFF32 displacement')
    # std::panicking::panic_count cleanup: dec qword fs:[base] followed by
    # mov byte fs:[base+8],0. Some paths save rdx in r12 in between.
    if addend in (0, 8) and base < -8:
        dec, clear = b'\x64\x48\xff\x0c\x25', b'\x64\xc6\x04\x25'
        for save in (b'', b'\x49\x89\xd4'):
            start = offset - 5 - (8 + len(save) if addend else 0)
            end = start + 18 + len(save)
            if start >= 0 and source[start:end] == dec + bytes(4) + save + clear + bytes(5):
                require(target[start:end] == dec + base.to_bytes(4, 'little', signed=True)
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


def summarize(rows):
    return {**{key: sum(r[key] for r in rows) for key in
               ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes',
                'equal_non_relocation_bytes')},
            'windows': len(rows), 'raw_equal_windows': sum(r['raw_equal'] for r in rows),
            'relocation_qualified_windows': sum(r['relocation_qualified'] for r in rows)}


def fraction(numerator, denominator):
    return f'{numerator:,}/{denominator:,} ({100 * numerator / denominator:.2f}%)' if denominator else 'Unmeasured'


def load_registry(root, registry_path='research/byte-windows.json'):
    """Load byte-windows registry, materializing any referenced shard files."""
    root = Path(root).resolve()

    def read_checked(path):
        candidate = (root / path).resolve()
        require(candidate.is_relative_to(root) and candidate.is_file(), 'Missing/external byte evidence')
        return candidate.read_bytes()

    registry = json.loads(read_checked(registry_path), object_pairs_hook=unique_object)
    require(type(registry.get('schema_version')) is int and registry['schema_version'] == 1,
            'Unknown byte registry schema')
    shards = registry.get('shards', [])
    require(isinstance(shards, list) and all(isinstance(s, str) for s in shards),
            'Invalid byte registry shards list')
    require(len(set(shards)) == len(shards), 'Duplicate shard in byte registry')
    inline = registry.get('windows', [])
    require(isinstance(inline, list), 'Invalid byte registry windows list')
    if not shards:
        return registry
    windows = []
    for shard_path in shards:
        shard = json.loads(read_checked(shard_path), object_pairs_hook=unique_object)
        require(type(shard.get('schema_version')) is int and shard['schema_version'] == 1,
                'Unknown byte shard schema: ' + shard_path)
        shard_windows = shard.get('windows')
        require(isinstance(shard_windows, list), 'Invalid byte shard windows: ' + shard_path)
        windows.extend(shard_windows)
    windows.extend(inline)
    materialized = dict(registry)
    materialized['windows'] = windows
    materialized.pop('shards', None)
    return materialized


def load_coverage(root, registry_path, components):
    """Recompare pinned source excerpts with authenticated captures; count each VA once."""
    root = Path(root).resolve()
    def read(path):
        candidate = (root / path).resolve()
        require(candidate.is_relative_to(root) and candidate.is_file(), 'Missing/external byte evidence')
        return candidate.read_bytes()
    registry = load_registry(root, registry_path)
    pinned = registry['evidence_sha256']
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
            records[path] = json.loads(evidence(path), object_pairs_hook=unique_object)
        value = records[path]
        for key in pointer:
            value = value[key]
        return value
    for path in pinned:
        evidence(path)
    component_targets = {c['id']: c['artifact'] for c in components}
    require(len(component_targets) == len(components), 'Duplicate component id')
    manifest_files = json.loads(read('provenance/artifacts.json'),
                                object_pairs_hook=unique_object)['files']
    require(isinstance(manifest_files, list)
            and all(isinstance(x, dict) and 'path' in x for x in manifest_files),
            'Invalid artifact manifest')
    manifest_paths = [x['path'] for x in manifest_files]
    require(len(set(manifest_paths)) == len(manifest_paths),
            'Duplicate path in artifact manifest')
    manifest = {x['path']: x for x in manifest_files}
    targets, images, code_sections = {}, {}, {}
    for name, target in registry['targets'].items():
        data = read(target['path'])
        expected = manifest[target['path']]
        require(target['sha256'] == expected['sha256'] == digest(data)
                and len(data) == expected['size'], 'Byte coverage target identity differs')
        images[name] = data
        code_sections[name] = [s for s in sections(data) if s['type'] == 1 and s['flags'] & 4]
        text = [s for s in code_sections[name] if s['name'] == '.text']
        require(len(text) == 1, 'Expected one executable .text section')
        all_sections = sections(data)
        executable = [s for s in all_sections if s['flags'] & 2 and s['flags'] & 4 and s['type'] != 8]
        targets[name] = {**target, 'file_bytes': len(data), 'text_bytes': text[0]['size'],
                         'other_executable_bytes': sum(s['size'] for s in executable if s['name'] != '.text'),
                         'allocated_data_bytes': sum(s['size'] for s in all_sections
                                                     if s['flags'] & 2 and not s['flags'] & 4 and s['type'] != 8),
                         'zero_fill_bytes': sum(s['size'] for s in all_sections if s['flags'] & 2 and s['type'] == 8)}
    rows, extent_mismatches, seen_ids, intervals = [], [], set(), {}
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
            # A census can share a single compiled model across several target extents.
            if 'model' in owner and 'source_offset' not in owner and 'source_body_sha256' not in owner:
                models = record(reference['path'], []).get('models')
                index = owner['model']
                require(isinstance(models, list) and type(index) is int and 0 <= index < len(models),
                        'Invalid relocation model index')
                model = models[index]
                require(isinstance(model, dict) and model.get('length') == length
                        and model.get('relocations') == relocations
                        and owner.get('target_sha256') == item['target_body_sha256'],
                        'Relocation model differs from window')
                owner = dict(owner, source_offset=model.get('offset'), source_body_sha256=model.get('body_sha256'))
            require(owner.get('start') == start and owner.get('end') == end
                    and owner.get('source_offset') == item['source'].get('offset', 0)
                    and owner.get('source_body_sha256') == item['source']['body_sha256'],
                    'Relocation record belongs to another window')
        if isinstance(relocations, dict):
            relocations = [relocations]
        rows.append({**item, **compare(source, captured, relocations)})
    for target_intervals in intervals.values():
        target_intervals.sort()
        for (_, prev_end), (next_start, _) in zip(target_intervals, target_intervals[1:]):
            require(prev_end <= next_start, 'Overlapping target windows would double count bytes')
    return {**({'extent_mismatches': extent_mismatches} if extent_mismatches else {}),
        'targets': targets, 'windows': rows, 'components': {
        c['id']: summarize([r for r in rows if r['component'] == c['id'] and r['target'] == c['artifact'] and 'dependency' not in r])
        for c in components}, 'totals': {name: summarize([r for r in rows if r['target'] == name])
                                        for name in targets},
        'dependencies': {name: {dep: summarize([r for r in rows if r['target'] == name and r.get('dependency') == dep])
                               for dep in sorted({r['dependency'] for r in rows if r['target'] == name and 'dependency' in r})}
                         for name in targets}}
