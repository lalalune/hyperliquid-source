"""Check the two connector layouts, follow both TLS vtables and the boxed HTTP future."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, digest, frames, inspect, read, relocations, slots

HERE = Path(__file__).resolve().parent
CS = Cs(CS_ARCH_X86, CS_MODE_64)
with open('artifacts/node/115/hl-node', 'rb') as fp:
    elf = ELFFile(fp)
    dyn = elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
               for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 6}

CASES = {
    0x16d7df0: (0x16c1090, 0x16c1154, 0x640a6b8, 0x640e908, 0x640a620),
    0x294f1a0: (0x2cebae0, 0x2cebba3, 0x6440e00, 0x6446298, 0x6440d68),
    0x15d0660: (0x15ce880, 0x15ce944, 0x6401018, 0x63ff730, 0x6400f80),
}


def xref(a):
    start, site, *_ = CASES[a]
    body = read(start, frames[start]['end']-start, '.text')
    ins, = [i for i in CS.disasm(body, start) if i.address == site]
    assert ins.mnemonic == 'call' and ins.bytes[0] == 0xe8
    assert site + 5 + struct.unpack('<i', ins.bytes[1:])[0] == a
    return dict(frame=frames[start], site=site, instruction=ins.bytes.hex())


def section(objs, local, k):
    sec = local.get_section_by_name(k)
    if sec:
        return local, sec
    (obj, sym), = [(o, s) for o in objs
                   for s in o.get_section_by_name('.symtab').get_symbol_by_name(k) or []
                   if s['st_shndx'] != 'SHN_UNDEF']
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
    return obj, sec


def follow(row, objs, funcs, root):
    a = row['start']
    row['xref'] = xref(a)
    row['helpers'] = children = {}
    pc = [r for r in row['relocations'] if r['kind'] == 2]
    assert len(pc) == 5
    literal, error, *tables = pc
    assert all(r['addend'] == -4 for r in pc)
    assert section(objs, root, literal['symbol'])[1].data() == b'https'
    assert read(int(literal['destination'], 16), 5) == b'https'
    assert read(int(error['destination'], 16), 24) == struct.pack('<QQQ', 0, 0, 1)

    def child(obj, name, addr):
        pairs = funcs[name.removeprefix('.text.')]
        if name.startswith('.text.') or len(pairs) > 1:
            pairs = [(o, s) for o, s in pairs if o is obj]
        pair, = pairs
        _, rec = inspect(*pair, addr)
        assert children.setdefault(hex(addr), rec) == rec
        return bool(rec.get('relocation_qualified'))

    for r in row['relocations']:
        if r['kind'] == 9:
            dest = int(r['destination'], 16)
            if r['symbol'] in ('SSL_CTX_up_ref', 'memcpy'):
                assert imports[dest] == r['symbol']
                r['import'] = imports[dest]
            else:
                assert slots[dest] in frames
        if r['kind'] == 4 and r['symbol'] != '_Unwind_Resume' and 'trim_matches' not in r['symbol']:
            child(root, r['symbol'], int(r['destination'], 16))
    for r, base, size in zip(tables, CASES[a][2:], (24, 3744, 296), strict=True):
        assert int(r['destination'], 16) == base
        o, sec = section(objs, root, r['symbol'])
        assert sec.data() == struct.pack('<4Q', 0, size, 8, 0)
        assert read(base+8, 16) == sec.data()[8:24]
        assert read(base+8, 16) != struct.pack('<QQ', size ^ 1, 8)
        refs = list(relocations(o, sec.name))
        assert [(v['offset'], v['kind'], v['addend']) for v in refs] == [(0, 1, 0), (24, 1, 0)]
        r.update(size=size, alignment=8, methods=refs)
        for v in refs:
            dest = slots[base + v['offset']]
            v.update(va=hex(dest), qualified=child(o, v['symbol'], dest))
    return [[v['qualified'] for v in r['methods']] for r in tables]


def measure(mode, n, rep):
    d = Path('work/i26call-'+mode)
    assert (d/'Cargo.lock').read_bytes() == (HERE/'probe.lock').read_bytes()
    with ExitStack() as stack:
        paths = sorted((d/f'{rep}-{n}').glob('*.rcgu.o'))
        assert len(paths) == n
        objs = [ELFFile(stack.enter_context(p.open('rb'))) for p in paths]
        funcs = defaultdict(list)
        for obj in objs:
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    funcs[sym.name].append((obj, sym))
        entries = [pair for k, pairs in funcs.items() if k.startswith('_ZN107_$LT$hyper_tls')
                   and '4call17h' in k for pair in pairs]
        if not entries:
            assert mode == 'stock' and n == 4
            entries = [pair for k, pairs in funcs.items() if 'hl_poll_forkroot5start17h' in k
                       for pair in pairs]
        (obj, sym), = entries
        a = 0x16d7df0 if n == 4 else 0x294f1a0
        body, row = inspect(obj, sym, a)
        row.update(mode=mode, units=n, http_sha256=digest(
            (d/'hyper-fork/src/client/connect/http.rs').read_bytes()))
        if mode == 'override':
            assert row['relocation_qualified'] and len(row['lsda']) == 176
            assert follow(row, objs, funcs, obj) == [[True, True], [False, False], [True, n == 4]]
            if n == 16:
                _, twin = inspect(obj, sym, 0x15d0660)
                assert twin['relocation_qualified']
                assert follow(twin, objs, funcs, obj) == [[False, True], [False, False], [False, False]]
                row['held'] = twin
        else:
            assert not row.get('relocation_qualified')
            inner = [r for r in row['relocations'] if r['kind'] == 2][-2]
            raw = section(objs, obj, inner['symbol'])[1].data()
            row['http_size'] = 3392 if mode == 'stock' else 3704
            assert raw == struct.pack('<4Q', 0, row['http_size'], 8, 0)
            if mode == 'shared' and n == 4:
                assert len(body) == 1223 and len(row['non_relocation_difference_offsets']) == 223
        return body, row


def emit(name, data):
    if sys.argv[1:] == ['--write']:
        (HERE/name).write_bytes(data)
    else:
        assert sys.argv[1:] == [] and (HERE/name).read_bytes() == data


print('Linux x86-64 node #115', SHA)
records = []
for mode in ('override', 'stock', 'shared'):
    blob = bytearray()
    for n in (4, 16):
        body, row = measure(mode, n, 'a')
        assert (body, row) == measure(mode, n, 'b')
        row['source_offset'] = len(blob)
        blob.extend(body)
        records.append(row)
        print(mode, n, hex(row['start']), len(body), row.get('raw_equal_bytes'),
              row.get('non_relocation_bytes'), len(row['relocations']),
              len(row.get('non_relocation_difference_offsets', [])) if 'raw_equal_bytes' in row else None,
              row['source_body_sha256'])
        for va, h in row.get('helpers', {}).items():
            print('  ', va, h['source_length'], h['end']-h['start'], h.get('relocation_qualified', False))
    emit(mode+'.bin', blob)
doc = dict(target_sha256=SHA, lock=digest((HERE/'probe.lock').read_bytes()), records=records)
emit('records.json', (json.dumps(doc, sort_keys=True, separators=(',', ':'))+'\n').encode())
