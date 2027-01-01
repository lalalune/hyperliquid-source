"""RE-002 #3929. Two independent translations for std TLS symbols in #115."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import compare, require
from fde_extents import eh_frame_records, sections

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WITNESSES = {0x5c82fd0: '4mpmc7contextNtB2_7Context3new', 0x5c9b500: '22try_set_output_capture',
             0x5c9ee90: '15run_spawn_hooks', 0x5c9b059: '12default_hook',
             0x5ca0d20: '10linux_like8register'}
NAMES = ('5DUMMY', '5DTORS', '14OUTPUT_CAPTURE', '11SPAWN_HOOKS',
         '17LOCAL_PANIC_COUNT', '4KEYS', '7CONTEXT', '7CURRENT', '2id2ID')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def key(symbol):
    label, = (v for v in NAMES if v in symbol)
    return label


def extract(folder):
    from elftools.elf.elffile import ELFFile
    image = ELFFile(io.BytesIO((folder/'probe').read_bytes()))
    obj, = folder.glob('*.std-*.o')
    raw = obj.read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    symbols = elf.get_section_by_name('.symtab')
    tls = {}
    for symbol in symbols.iter_symbols():
        if symbol['st_info']['type'] != 'STT_TLS':
            continue
        section = elf.get_section(symbol['st_shndx'])
        linked, = image.get_section_by_name('.symtab').get_symbol_by_name(symbol.name)
        name = image.get_section(linked['st_shndx']).name
        require(section.name.startswith(name+'.') and symbol['st_size'] == linked['st_size']
                == section.data_size and symbol['st_value'] == 0, 'TLS symbol')
        tls[key(symbol.name)] = dict(symbol=symbol.name, section=name, offset=linked['st_value'],
                                     size=symbol['st_size'], align=section['sh_addralign'])
    witnesses = {}
    for a, end in WITNESSES.items():
        sym, = [s for s in symbols.iter_symbols()
                if s.name.endswith(end) and s['st_info']['type'] == 'STT_FUNC']
        sec = elf.get_section(sym['st_shndx'])
        require(sym['st_value'] == 0 and sym['st_size'] == sec.data_size, 'function extent')
        fields = []
        for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
            k = r['r_info_type']
            item = dict(offset=r['r_offset'], kind=k, addend=r['r_addend'])
            if k in (22, 23):
                item['tls'] = key(symbols.get_symbol(r['r_info_sym']).name)
            if k == 22:
                item['relaxation'] = 'gottpoff-ie-le'
            fields.append(item)
        witnesses[hex(a)] = dict(symbol=sym.name, source=sec.data().hex(), fields=fields)
    return dict(object_sha256=sha(raw), tls=tls, witnesses=witnesses,
                tdata=image.get_section_by_name('.tdata').data().hex())


def translate(tls, refs, init, target, total):
    """Infer uniform placement independently for each TLS section."""
    require(set(tls) == set(NAMES), 'TLS inventory')
    positions = {}
    for section in ('.tdata', '.tbss'):
        rows = {k: v for k, v in tls.items() if v['section'] == section}
        shifts = {tp-v['offset'] for k, v in rows.items() for tp in refs.get(k, [])}
        require(len(shifts) == 1, 'inconsistent placement')
        shift, = shifts
        lo, hi = (0, len(target)) if section == '.tdata' else (len(target), total)
        prev = lo
        for label, item in sorted(rows.items(), key=lambda pair: pair[1]['offset']):
            p = total+shift+item['offset']
            require(prev <= p and p % item['align'] == 0 and p+item['size'] <= hi, 'slot layout')
            positions[label] = p-total
            prev = p+item['size']
        if section == '.tdata':
            start = total+shift
            require(start >= 0 and target[start:start+len(init)] == init, 'initializer')
    return positions


def replay(src):
    node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(sha(node) == SHA, 'node digest')
    s = {sec['name']: sec for sec in sections(node)}
    td, tb = s['.tdata'], s['.tbss']
    require(td['address']+td['size'] == tb['address'] and (td['size'], tb['size']) == (2848, 1632),
            'TLS bounds')
    target = node[td['offset']:td['offset']+td['size']]
    ends = {r['start']: r['end'] for r in eh_frame_records(node)[1]}

    def body(a):
        p = a-s['.text']['address']+s['.text']['offset']
        return node[p:p+ends[a]-a]

    refs, comparisons = {}, {}
    for a, suffix in WITNESSES.items():
        w = src['witnesses'][hex(a)]
        require(w['symbol'].endswith(suffix), 'wrong witness')
        native = body(a)
        m = compare(bytes.fromhex(w['source']), native, w['fields'])
        require(m['relocation_qualified'], 'witness code')
        comparisons[hex(a)] = m
        for r in w['fields']:
            if r['kind'] not in (22, 23):
                continue
            tp, = struct.unpack_from('<i', native, r['offset'])
            if r['kind'] == 23:
                tp -= r['addend']
            else:
                require(r['addend'] == -4, 'IE addend')
            refs.setdefault(r['tls'], []).append(tp)
    require(set(refs) == set(NAMES)-{'4KEYS', '7CONTEXT'}, 'offset anchors')
    positions = translate(src['tls'], refs, bytes.fromhex(src['tdata']), target, 4480)
    init = bytes.fromhex(src['tdata'])
    matches = {str(n): [p for p in range(0, len(target), 8) if target.startswith(init[n:], p)]
               for n in (0, 8)}
    require(matches == {'0': [40], '8': [0, 48]}, 'initializer candidates')
    # Check the two left-out predictions against previously measured code.
    for a in (0x1879450, 0x1d92440):
        b = body(a)
        require(len(b) == 60 and b[:3] == b'\x48\xc7\xc1' and b[40:43] == b'\x48\x8d\xbf' and
                all(struct.unpack_from('<i', b, p)[0] == positions['4KEYS'] for p in (3, 43)),
                'RandomState reference')
    old = HERE.parent/'RE-002-node115-rust-tls-runtime-census'
    blob = (old/'bodies.bin').read_bytes()
    channels = {}
    for r in json.loads((old/'census.json').read_bytes())['records']:
        if 'mpmc' not in r['symbol'] or 'Channel' not in r['symbol']:
            continue
        fields = [t['offset'] for t in r['relocations'] if t['kind'] == 22]
        if not fields:
            continue
        native = body(r['start'])
        p = r['source_offset']
        code = blob[p:p+len(native)]
        require(sha(code) == r['source_body_sha256'] and sha(native) == r['target_body_sha256']
                and compare(code, native, r['relocations'])['relocation_qualified'], 'channel body')
        offsets = [struct.unpack_from('<i', native, p)[0] for p in fields]
        channels[hex(r['start'])] = list(map(list, zip(fields, offsets)))
    hits = sum(tp == positions['7CONTEXT'] for rows in channels.values() for _, tp in rows)
    dummy = sum(tp == positions['5DUMMY'] for rows in channels.values() for _, tp in rows)
    require(hits == 21 and dummy == 5 and hits+dummy == sum(map(len, channels.values())),
            'channel references')
    return dict(target_sha256=SHA, positions=positions, anchors=refs, channels=channels,
                metrics=comparisons, initializer_matches=matches)


if __name__ == '__main__':
    path = HERE/'records.json'
    if len(sys.argv) > 1:
        first, second = [Path(p) for p in sys.argv[1:] if p != '--write']
        source = extract(first)
        require(first.resolve() != second.resolve() and source == extract(second), 'probe drift')
        if '--write' in sys.argv:
            path.write_text(json.dumps(dict(source=source, result=replay(source)), indent=2, sort_keys=True)+'\n')
        require(source == json.loads(path.read_bytes())['source'], 'source drift')
    saved = json.loads(path.read_bytes())
    result = replay(saved['source'])
    require(result == saved['result'], 'target drift')
    print(HERE.name, SHA, result['positions'])
    print('channel FDEs', len(result['channels']), 'named fields', sum(map(len, result['anchors'].values())))
