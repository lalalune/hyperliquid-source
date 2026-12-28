"""RE-009 #3910. Static placement and exception records for ArchiveIndex::transaction."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-archive-index-read'))
import match as prior
from byte_windows_io import replace_windows

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x2698760
ID = 'node115-fp-storage-index-read-2698760'
READER = 'elf-rmp-message-readers-1a17fb0'
CALLEE = '_ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner'
DIRECT = {**prior.DIRECT, CALLEE: READER}
sha = prior.sha


def require(ok, message):
    if not ok:
        raise ValueError(message)


def word(b, p):
    return struct.unpack_from('<i', b, p)[0]


def one(items):
    value, = items
    return value


def frame(x, a):
    return x[a:a + 4 + word(x, a)]


def extract(deps):
    from elftools.elf.elffile import ELFFile
    name, body, rels = prior.object_body(deps)
    visitor = one(r['symbol'] for r in rels if r['symbol'].startswith(CALLEE))
    out = {}
    for path in Path(deps).glob('*.rcgu.o'):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for s in elf.iter_sections():
                if s.name == '.text.' + visitor:
                    out['visitor_size'] = len(s.data())
                    out['visitor_sha256'] = sha(s.data())
                if s.name.startswith('.text.') and prior.PAT in s.name and s.name != name:
                    out['number_size'] = len(s.data())
                    out['number_sha256'] = sha(s.data())
                if s.name != name:
                    continue
                eh = elf.get_section_by_name('.eh_frame').data()
                ls = '.gcc_except_table' + name[5:]
                out['lsda'] = elf.get_section_by_name(ls).data().hex()
                rs = elf.get_section_by_name('.rela.eh_frame')
                syms = elf.get_section(rs['sh_link'])
                refs = {}
                for r in rs.iter_relocations():
                    sym = syms.get_symbol(r['r_info_sym'])
                    label = sym.name or elf.get_section(sym['st_shndx']).name
                    refs[r['r_offset']] = (label, r['r_info_type'], r['r_addend'])
                a = one(k for k, v in refs.items() if v == (name, 2, 0)) - 8
                c = a + 4 - word(eh, a + 4)
                require(refs[a+17] == (ls, 2, 0), 'LSDA relocation')
                require(refs[c+19] == ('DW.ref.rust_eh_personality', 2, 0), 'personality')
                out.update(fde=frame(eh, a).hex(), cie=frame(eh, c).hex())
    return dict(out, body_sha256=sha(body), relocations=rels)


def stable(meta):
    # rustc crate disambiguators and anonymous labels change with build paths.
    meta = json.loads(json.dumps(meta))
    for r in meta['relocations']:
        r['symbol'] = re.sub(r'17h[0-9a-f]{16}E$', '', r['symbol'])
        r['symbol'] = re.sub(r'^\.Lanon\.[0-9a-f]{32}\.', '.Lanon.', r['symbol'])
    return meta


def addresses(data, secs):
    def read(name):
        s = secs[name]
        return data[s['offset']:s['offset'] + s['size']]

    strings, symbols = read('.dynstr'), read('.dynsym')
    dynamic = {}
    for section in ('.rela.dyn', '.rela.plt'):
        for address, info, add in struct.iter_unpack('<QQq', read(section)):
            kind = info & 0xffffffff
            if kind == 8:
                dynamic[address] = ('relative', add)
            elif kind in (6, 7):
                n = word(symbols, (info >> 32) * 24)
                dynamic[address] = ('glob' if kind == 6 else 'jump',
                                    strings[n:strings.index(0, n)].decode())
    jump = one(a for a, v in dynamic.items() if v == ('jump', '_Unwind_Resume'))
    plt = read('.plt')
    base = secs['.plt']['address']
    stub = one(base+i for i in range(0, len(plt), 16)
               if plt[i:i+2] == b'\xff\x25' and base+i+6+word(plt, i+2) == jump)
    return dynamic, stub


def place(body, rels, windows, dynamic, stub, witness, template):
    # No target function bytes or target operand records are inputs here.
    placed = bytearray(body)
    bindings = []
    last = 0
    for r in rels:
        off, kind, sym = r['offset'], r['type'], r['symbol']
        require(last <= off <= len(body)-4 and body[off:off+4] == bytes(4)
                and r['addend'] == -4, 'invalid relocation')
        last = off + 4
        if kind == 9:
            wid = prior.GOT.get(sym)
            key = ('relative', windows[wid]['start']) if wid else ('glob', sym)
            addr = one(a for a, v in dynamic.items() if v == key)
            how = 'GOT ' + (wid or sym)
        elif kind == 4 and sym == '_Unwind_Resume':
            addr, how = stub, 'PLT _Unwind_Resume'
        elif kind == 2 and 'rodata_hex' in r:
            require(bytes.fromhex(r['rodata_hex']) == template, 'diagnostic template')
            addr, how = witness, 'decoder template via 0x2698679'
        else:
            require(kind in (2, 4), 'relocation type')
            how = one(w for p, w in DIRECT.items() if sym.startswith(p))
            addr = windows[how]['start']
        struct.pack_into('<i', placed, off, addr + r['addend'] - START - off)
        bindings.append(dict(offset=off, destination=hex(addr), basis=how))
    return bytes(placed), bindings


def compare(meta, windows):
    data = Path(prior.TARGET).read_bytes()
    require(sha(data) == SHA, 'node digest')
    sections, entries = prior.unwind_index(data)
    secs = {s['name']: s for s in sections}
    def read(a, n):
        return prior.vread(data, secs, a, n)

    caller = 0x2a26ad5
    transfer = read(caller, 5)
    require(transfer[0] == 0xe8 and caller+5+word(transfer, 1) == START, 'tx hash caller')
    dynamic, stub = addresses(data, secs)
    reader = windows[READER]
    model = json.loads((ROOT / reader['evidence']).read_text(encoding="utf-8"))['models'][reader['relocations']['pointer'][1]]
    require('EvmTxLookup' in model['role'] and 'any_inner' in model['role'], 'visitor type')
    w = windows['node115-fp-storage-errors-26985d0']
    sibling = read(w['start'], w['end'] - w['start'])
    require(w['end'] <= START and sha(sibling) == w['target_body_sha256'], 'sibling')
    lea = one(i for i in range(len(sibling)) if sibling[i:i+3] == b'\x48\x8d\x35')
    witness = w['start'] + lea + 7 + word(sibling, lea + 3)
    body = Path(prior.BIN).read_bytes()
    require(sha(body) == meta['body_sha256'] and len(meta['relocations']) == 35, 'input')
    placed, bindings = place(body, meta['relocations'], windows, dynamic, stub,
                             witness, read(witness, 6))
    a = one(e['fde'] for e in entries if e['start'] == START)
    fde = read(a, 4 + word(read(a, 4), 0))
    c = a + 4 - word(fde, 4)
    cie = read(c, 4 + word(read(c, 4), 0))
    personality = c + 19 + word(cie, 19)
    require(dynamic[personality] == ('relative', windows['node115-std-5cad7b0']['start']),
            'rust_eh_personality')
    ls = a + 17 + word(fde, 17)
    object_cie, object_fde, lsda = (bytes.fromhex(meta[k]) for k in ('cie','fde','lsda'))
    require(cie[:19] + bytes(4) + cie[23:] == object_cie and cie[9:14] == b'zPLR\0'
            and cie[18] == 0x9b and cie[23:25] == b'\x1b\x1b', 'CIE')
    require(fde[:4] + fde[12:17] + fde[21:] ==
            object_fde[:4] + object_fde[12:17] + object_fde[21:], 'FDE instructions')
    require(a + 8 + word(fde, 8) == START and word(fde, 12) == len(body) == 950, 'extent')
    require(len(lsda) == 80 and read(ls, 80) == lsda, 'LSDA')
    for other, size in ((0x2698b20, 1041), (reader['start'], reader['end']-reader['start'])):
        ptr = one(e['fde'] for e in entries if e['start'] == other)
        header = read(ptr, 16)
        require(ptr+8+word(header, 8) == other and word(header, 12) == size, 'control FDE')
    target = read(START, len(body))
    require(placed == target, 'placed bytes')
    require(read(START-1, len(body)) != placed != read(START+1, len(body)), 'shift')
    for field in [0, len(body)-1] + [r['offset'] for r in bindings]:
        bad = bytearray(placed)
        bad[field] ^= 1
        require(bad != target, 'corruption')
    require(placed[:-1] != target and read(ls+1, 80) != lsda, 'boundary')
    result = dict(node_sha256=SHA, start=START, end=START+len(body),
                  caller=hex(caller), call_hex=transfer.hex(), raw_before=sum(x==y for x,y in zip(body,target)), raw_after=len(body),
                  placed_sha256=sha(placed), bindings=bindings, fde=hex(a), cie=hex(c),
                  personality_slot=hex(personality), lsda=hex(ls), visitor=model['role'],
                  visitor_target_bytes=reader['end']-reader['start'])
    return placed, result


def register(w, placed):
    pins = json.loads((ROOT/'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
    paths = {}
    for name in ('placed.bin', 'comparison.json', 'object.json'):
        path = HERE / name
        paths[name] = str(path.relative_to(ROOT))
        pins[paths[name]] = sha(path.read_bytes())
    if w['evidence'] == paths['comparison.json']:
        w = w['prior_candidate']
    require(w['source']['path'] == str(Path(prior.BIN).relative_to(ROOT)), 'changed candidate')
    new = dict(w, prior_candidate=w, evidence=paths['comparison.json'],
               source=dict(path=paths['placed.bin'], encoding='binary', offset=0,
                           length=len(placed), body_sha256=sha(placed)),
               boundary_basis='Complete #115 FDE, rustc 1.95.0 archive lookup with 35 object '
                              'relocations placed from registered helpers, ELF and sibling template')
    del new['relocations']
    replace_windows(ROOT, {ID: new}, pins)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects')
    parser.add_argument('--generate', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    def record(name, content):
        path = HERE / name
        if args.generate:
            path.write_bytes(content)
        require(path.read_bytes() == content, name)
    def encoded(obj):
        return (json.dumps(obj, indent=2) + '\n').encode()
    if args.generate:
        require(args.objects, 'need objects')
        record('object.json', encoded(extract(args.objects)))
    meta = json.loads((HERE / 'object.json').read_text(encoding="utf-8"))
    if args.objects and not args.generate:
        require(stable(extract(args.objects)) == stable(meta), 'rebuild')
    registry = prior.load_registry(ROOT)
    windows = {w['id']: w for w in registry['windows'] if w['target'] == 'node115'}
    placed, result = compare(meta, windows)
    record('placed.bin', placed)
    record('comparison.json', encoded(result))
    if args.register:
        register(windows[ID], placed)
    print('RE-009 #115', SHA)
    print('0x2698760..0x2698b16', result['raw_before'], '-> 950/950 raw, 35 placements')
    print('CIE',result['cie'],'FDE',result['fde'],'LSDA',result['lsda'],'80/80')
    print('any_inner',meta['visitor_size'],'vs',result['visitor_target_bytes'],
          'number lookup',meta['number_size'],'vs 1041')
    print('PASS shifts, truncation, first/last byte, 35 field mutations, LSDA shift')
