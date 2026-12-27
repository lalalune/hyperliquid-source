"""RE-001 #3906. Follow Debug formatter calls, literal references and vtables in node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize
from foundation_lsda_call_site import walk_eh_frame

WORK = ROOT / 'research/work-items'
WAVE2 = WORK / 'RE-002-node115-thinlto-wave2-census'
ROOTS = ('Window', 'Length', 'ErrorStack', 'Utf8Error')
# The 296-byte Window and Length functions even have the same compiler
# bytes. Resolve each object symbol before comparing its call targets.
TYPES = {159: 'i32', 419: 'u32', 205: 'Vec<Error>', 9: '&Error',
         421: 'usize', 346: 'Option<u8>', 304: 'u8'}
OTHERS = {'12pad_integral': 'pad_integral', '11DebugStruct5field': 'field',
          '9DebugList5entry': 'entry', '7Display3fmt': 'Display',
          'Write9write_str': 'write_str', 'Write10write_char': 'write_char',
          'Write9write_fmt': 'write_fmt', 'openssl..error..Error$u20$as$u20$core..fmt..Debug': 'Error'}


def extract_frame(obj, sc):
    """The compiler emits zR CIEs and one PC32 per FDE for this family."""
    data = obj.data['.eh_frame']
    rels = list(obj.operands('.eh_frame'))
    pos, = [p for p, _, _, (_, section, _) in rels if section == sc]
    start = pos - 8
    length, backref, initial, size = struct.unpack_from('<IIII', data, start)
    cie = start + 4 - backref
    clen, = struct.unpack_from('<I', data, cie)
    require(initial == 0 and size == len(obj.data[sc]), 'compiler FDE range')
    require(0 <= cie < start and cie+clen+4 <= start and start+length+4 <= len(data),
            'compiler frame bounds')
    fields = [(p, kind, add, section, value) for p, kind, add, (_, section, value) in rels
              if cie <= p < cie+clen+4 or start <= p < start+length+4]
    require(fields == [(pos, 2, 0, sc, 0)], 'compiler FDE or CIE field')
    return dict(cie=data[cie:cie+clen+4].hex(), fde=data[start:start+length+4].hex())


def check_frame(tag, a, template, frame, cie, base):
    raw = bytearray.fromhex(template['fde'])
    fv = base + frame['record_offset']
    cv = base + frame['cie_record_offset']
    require(frame['entry'] == a and frame['range'] == template['size'] and not frame['lsda'],
            'linked frame range')
    require(cie['augmentation'] == 'zR' and cie['record_bytes_hex'] == template['cie'], 'linked CIE')
    struct.pack_into('<Ii', raw, 4, fv + 4 - cv, a - (fv + 8))
    # Two compiler sections have four more trailing DW_CFA_nop bytes
    # than the linked record. Preserve and report those exact differences.
    placed = raw.hex()
    padding = 4 if tag in ('Length', 'Utf8Error') else 0
    if padding:
        require(raw[-4:] == bytes(4), 'unexpected CFI padding')
        del raw[-4:]
        struct.pack_into('<I', raw, 0, len(raw) - 4)
    require(raw.hex() == frame['record_bytes_hex'], f'{tag} CFI at {a:#x}')
    return dict(fde_va=fv, cie_va=cv, placed_fde=placed, target_fde=raw.hex(),
                extra_compiler_nops=padding)


def compiler(directory):
    Build = runpy.run_path(str(WORK / 'RE-001-node115-foundation-map-call-bindings/verify.py'))['Build']
    defined, functions, methods, sizes = {}, {}, {}, {}
    for path in sorted(directory.glob('formatter-*.rcgu.o')):
        local = '.formatter.' in path.name
        if not local and '.core.' not in path.name and '.openssl.' not in path.name:
            continue
        obj = Build(path.read_bytes())
        for sym, raw in zip(obj.symbols, struct.iter_unpack('<IBBHQQ', obj.data['.symtab']), strict=True):
            name, sec, off = sym
            if not sec:
                continue
            if raw[-1]:
                sizes[obj, name, sec] = raw[-1]
            if raw[1] >> 4:
                defined[name] = obj, sec, off, raw[-1]
            if raw[1] & 15 != 2 or off or not sec.startswith('.text.'):
                continue
            code = obj.data[sec]
            n = len(code)
            if not local or 'Debug' not in name or n not in (*TYPES, 296, 221):
                continue
            require(raw[-1] == n, 'formatter FUNC size')
            if n in TYPES:
                tag = TYPES[n]
            else:
                _, _, _, (_, literal, _) = next(obj.operands(sec))
                tag = obj.data[literal].decode('ascii')
                require(tag in ROOTS, 'formatter name')
            require(tag not in functions, 'duplicate method ' + tag)
            functions[tag] = obj, sec
            methods[name] = methods[sec] = tag
    require(set(functions) == set(ROOTS) | set(TYPES.values()), 'incomplete debug build')

    def role(symbol):
        if symbol in methods:
            return methods[symbol]
        label, = [k for substr, k in OTHERS.items() if substr in symbol]
        if label not in functions:
            o, sc, value, size = defined[symbol]
            require(value == 0 and len(o.data[sc]) == size, 'helper extent')
            functions[label] = o, sc
        return label

    def resolve(obj, ref):
        name, sec, off = ref
        if not sec:
            return defined[name]
        return obj, sec, off, sizes.get((obj, name, sec), 0)

    def describe(obj, kind, ref):
        name, _, _ = ref
        if kind in (4, 9):
            return dict(method=role(name), symbol=name)
        require(kind == 2, 'expected a PC32 data operand')
        o, sc, start, length = resolve(obj, ref)
        block = o.data[sc]
        if sc.startswith('.rodata'):
            # Local constants may share one section. Keep the STT_OBJECT
            # extent, including its offset within the constant pool.
            length = length or len(block)-start
            require(length and start+length <= len(block), 'literal bounds')
            return dict(literal=block[start:start+length].hex())
        require(sc.startswith('.data.rel.ro') and start == 0 and len(block) in (32, 48),
                'debug table')
        pointers, symbols = [], []
        for pos, k, add, (method, _, value) in o.operands(sc):
            require((pos, k, add, value) == (24+8*len(pointers), 1, 0, 0), 'table relocation')
            pointers.append(role(method))
            symbols.append(method)
        require(block[24:] == bytes(8*len(pointers)), 'table extent')
        return dict(header=block[:24].hex(), pointers=pointers, symbols=symbols)

    result, data = {}, bytearray()
    for tag in (*ROOTS, *TYPES.values(), *OTHERS.values()):
        o, sc = functions[tag]
        b = o.data[sc]
        fields = []
        for pos, k, add, ref in o.operands(sc):
            field = dict(offset=pos, kind=k, addend=add)
            require(k in (2, 4, 9) and add == -4 and b[pos:pos+4] == bytes(4),
                    'compiler PC-relative field')
            if tag in ROOTS or tag in TYPES.values():
                field.update(describe(o, k, ref))
            fields.append(field)
        result[tag] = dict(section=sc, size=len(b), offset=len(data), sha256=digest(b), fields=fields,
                           **extract_frame(o, sc))
        data.extend(b)
    return result, bytes(data)


def read(im, a, n):
    offset = im.offset(a)
    return im.blob[offset:offset+n]


def archive_variant(im, templates):
    # The separate native_tls CGU in the existing Wave 2 study inlines
    # list entry formatting. Do not credit this as another fresh build.
    a = 0x475b740
    doc = json.loads((WAVE2 / 'census.json').read_bytes())
    require(doc['target']['sha256'] == SHA256, 'archive target')
    row, = [r for r in doc['records'] if r['start'] == a]
    require('native_tls' in row['cgu'] and im.exact_fde(a) == (a, a+512) and row['end'] == a+512
            and row['target_body_sha256'] == digest(read(im, a, 512)), 'archived list')
    off = row['source_offset']
    data = (WAVE2 / 'bodies.bin').read_bytes()[off:off+512]
    require(digest(data) == row['source_body_sha256'] ==
            '920a9c5043c107d67aa8e97c6c4d2fbd0939f8c118979dbdf1277d7132d007e6',
            'archived compiler body')
    pad, = [r for r in templates['Window']['fields'] if 'header' in r]
    expected = [b'[', None, b'\n', pad, None, b']', b',\n', None, pad, b', ', b',\n']
    fields = []
    for r, meaning in zip(row['relocations'], expected, strict=True):
        require(r['kind'] == (9 if meaning is None else 2) and r['addend'] == -4,
                'archived RELA')
        if meaning is None:
            fields.append(dict(r, method='Error'))
        elif isinstance(meaning, bytes):
            fields.append(dict(r, literal=meaning.hex()))
        else:
            fields.append(dict(r, header=pad['header'], pointers=pad['pointers']))
    return data, fields


def roots(im, templates, compiled):
    # Pick the name from the referenced bytes, not the relocation-normalized
    # hash. Window and Length are indistinguishable under that hash.
    found = {}
    text = im.named['.text']
    for a in im.starts:
        n = im.fde_ends[a] - a
        if n not in (221, 296):
            continue
        if not text['address'] <= a <= text['address'] + text['size'] - n:
            continue
        target = read(im, a, n)
        for tag in ROOTS:
            t = templates[tag]
            off = t['offset']
            if t['size'] != n or not compare(compiled[off:off+n], target, t['fields'])['relocation_qualified']:
                continue
            field = t['fields'][0]
            p = field['offset']
            name = bytes.fromhex(field['literal'])
            require(name == tag.encode(), 'compiler literal')
            va = a + p + struct.unpack_from('<i', target, p)[0] - field['addend']
            ro = im.named['.rodata']
            if ro['address'] <= va <= ro['address'] + ro['size'] - len(name) and read(im, va, len(name)) == name:
                require(a not in found, 'ambiguous root')
                found[a] = tag
    require({k: list(found.values()).count(k) for k in ROOTS}
            == dict(Window=4, Length=2, Utf8Error=6, ErrorStack=3), 'root census')
    return found


def measure(im, templates, compiled):
    for template in templates.values():
        for f in template['fields']:
            if 'method' in f:
                targets = [(f['method'], f['symbol'])]
            else:
                targets = zip(f.get('pointers', []), f.get('symbols', []), strict=True)
            for tag, symbol in targets:
                require(templates[tag]['section'] in (symbol, '.text.' + symbol),
                        'compiler symbol binding')
    found = roots(im, templates, compiled)
    alternate, alternate_fields = archive_variant(im, templates)
    rels = im.relative()
    seen = {}

    def visit(a, tag):
        if a in seen:
            require(seen[a]['role'] == tag, 'changed role')
            return
        if tag == 'inline list':
            code, fields, off = alternate, alternate_fields, None
        else:
            template = templates[tag]
            off = template['offset']
            code = compiled[off:off+template['size']]
            require(len(code) == template['size'] and digest(code) == template['sha256'], 'source')
            fields = template['fields']
        n = len(code)
        require(im.exact_fde(a) == (a, a+n), f'{tag} extent at {a:#x}')
        target = read(im, a, n)
        result = compare(code, target, fields)
        require(result['relocation_qualified'], f'{tag} code at {a:#x}')
        edges = []
        record = dict(start=a, end=a+n, role=tag, source_offset=off, source_body_sha256=digest(code),
                      target_body_sha256=digest(target), comparison=result, edges=edges)
        seen[a] = record
        if tag in OTHERS.values():
            return  # Leaf bodies compared, their own relocation targets remain open.
        for field in fields:
            pos = field['offset']
            va = a + pos + struct.unpack_from('<i', target, pos)[0] - field['addend']
            entry = dict(offset=pos, address=va)
            edges.append(entry)
            if 'method' in field:
                role = field['method']
                dst = va
                if field['kind'] == 9:
                    got = im.named['.got']
                    require(got['address'] <= va <= got['address'] + got['size'] - 8
                            and va in rels, 'GOT relocation')
                    dst = rels[va]
                if role == 'Vec<Error>' and dst == 0x475b740:
                    role = 'inline list'
                entry.update(callee=dst, method=role)
                visit(dst, role)
            elif 'literal' in field:
                expected = bytes.fromhex(field['literal'])
                ro = im.named['.rodata']
                require(ro['address'] <= va <= ro['address'] + ro['size'] - len(expected)
                        and read(im, va, len(expected)) == expected, f'{tag} literal +{pos}')
                entry.update(literal=expected.hex())
            else:
                section = im.named['.data.rel.ro']
                size = 24 + 8*len(field['pointers'])
                require(section['address'] <= va <= section['address'] + section['size'] - size
                        and read(im, va, 24).hex() == field['header'], 'vtable header')
                methods = []
                for k, role in enumerate(field['pointers']):
                    require(va+24+8*k in rels, 'vtable relocation')
                    dst = rels[va+24+8*k]
                    methods.append(dict(method=role, callee=dst))
                    visit(dst, role)
                entry.update(vtable=methods)

    for a, tag in found.items():
        visit(a, tag)
    records = [seen[k] for k in sorted(seen)]
    section = im.named['.eh_frame']
    base = section['address']
    cies, fdes = walk_eh_frame(read(im, base, section['size']), base)
    for frame in fdes:
        a = frame['entry']
        if a in seen and seen[a]['source_offset'] is not None:
            record = seen[a]
            tag = record['role']
            require('unwind' not in record, 'duplicate frame')
            record['unwind'] = check_frame(tag, a, templates[tag], frame,
                                           cies[frame['cie_record_offset']], base)
    require(all(('unwind' in r) == (r['source_offset'] is not None) for r in records),
            'incomplete unwind comparison')
    tops = summarize([seen[k]['comparison'] for k in found])
    children = summarize([r['comparison'] for r in records if r['start'] not in found])
    print('Formatters', tops)
    print('Additional helpers including the archived list', children)
    return dict(target_sha256=SHA256, roots=tops, helpers=children, functions=records)


EXPECTED_OFFLINE_LOG_EXACT = ['e94a3377b70e8b9f5f67ed0ca860b633ea3879a3', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', 'Python 3.14.10', '4.1.1', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'Fresh build first', '    Finished `release` profile [optimized] target(s) in 3m 51s', 'Node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', "Formatters {'bytes': 3990, 'raw_equal_bytes': 3527, 'relocation_bytes': 480, 'non_relocation_bytes': 3510, 'equal_non_relocation_bytes': 3510, 'windows': 15, 'raw_equal_windows': 0, 'relocation_qualified_windows': 15}", "Additional helpers including the archived list {'bytes': 12578, 'raw_equal_bytes': 11625, 'relocation_bytes': 1016, 'non_relocation_bytes': 11562, 'equal_non_relocation_bytes': 11562, 'windows': 37, 'raw_equal_windows': 0, 'relocation_qualified_windows': 37}", 'Fresh build second', '    Finished `release` profile [optimized] target(s) in 57.64s', 'Node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', "Formatters {'bytes': 3990, 'raw_equal_bytes': 3527, 'relocation_bytes': 480, 'non_relocation_bytes': 3510, 'equal_non_relocation_bytes': 3510, 'windows': 15, 'raw_equal_windows': 0, 'relocation_qualified_windows': 15}", "Additional helpers including the archived list {'bytes': 12578, 'raw_equal_bytes': 11625, 'relocation_bytes': 1016, 'non_relocation_bytes': 11562, 'equal_non_relocation_bytes': 11562, 'windows': 37, 'raw_equal_windows': 0, 'relocation_qualified_windows': 37}", 'Fresh build third', '    Finished `release` profile [optimized] target(s) in 2m 08s', 'Node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', "Formatters {'bytes': 3990, 'raw_equal_bytes': 3527, 'relocation_bytes': 480, 'non_relocation_bytes': 3510, 'equal_non_relocation_bytes': 3510, 'windows': 15, 'raw_equal_windows': 0, 'relocation_qualified_windows': 15}", "Additional helpers including the archived list {'bytes': 12578, 'raw_equal_bytes': 11625, 'relocation_bytes': 1016, 'non_relocation_bytes': 11562, 'equal_non_relocation_bytes': 11562, 'windows': 37, 'raw_equal_windows': 0, 'relocation_qualified_windows': 37}", 'Archive replay', 'Node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', "Formatters {'bytes': 3990, 'raw_equal_bytes': 3527, 'relocation_bytes': 480, 'non_relocation_bytes': 3510, 'equal_non_relocation_bytes': 3510, 'windows': 15, 'raw_equal_windows': 0, 'relocation_qualified_windows': 15}", "Additional helpers including the archived list {'bytes': 12578, 'raw_equal_bytes': 11625, 'relocation_bytes': 1016, 'non_relocation_bytes': 11562, 'equal_non_relocation_bytes': 11562, 'windows': 37, 'raw_equal_windows': 0, 'relocation_qualified_windows': 37}", '817f4e6a6a56e303feb0ed0112c1f25bd9bcc30f24656dded83c74e826fd68b3  research/work-items/RE-001-node115-debug-formatter-bindings/templates.json', 'e93a5332e0c6bd0ec6632da39532c8868d0c6df0cc286ffa82c83ee1260b6cfe  research/work-items/RE-001-node115-debug-formatter-bindings/compiler.bin', '4f961ae0f599470d49d3dac792cf207bbcf36918285376121409d470a05f4867  research/work-items/RE-001-node115-debug-formatter-bindings/bindings.json', '......                                                                   [100%]', '6 passed in 1.13s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--objects', type=Path)
    p.add_argument('--save', action='store_true')
    args = p.parse_args()
    if args.save and not args.objects:
        p.error('saving requires compiler objects')
    if args.objects:
        templates, compiled = compiler(args.objects)
    else:
        templates = json.loads((HERE / 'templates.json').read_bytes())
        compiled = (HERE / 'compiler.bin').read_bytes()
    print('Node #115', SHA256)
    report = measure(load_image(), templates, compiled)
    for file, data in [('compiler.bin', compiled), ('templates.json', templates), ('bindings.json', report)]:
        if not isinstance(data, bytes):
            data = (json.dumps(data, indent=2) + '\n').encode()
        if args.save:
            (HERE / file).write_bytes(data)
        else:
            require((HERE / file).read_bytes() == data, file + ' changed')


if __name__ == '__main__':
    main()
