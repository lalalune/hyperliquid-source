"""RE-002 #3929. Resolve std panic counters from two disjoint caller FDEs."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import compare, require
from fde_extents import eh_frame_records, sections

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLERS = {0x5c9b059: '12default_hook', 0x5c9b316: '15panic_with_hook'}
LEAVES = {0x5c9f140: '17is_zero_slow_path', 0x5c9f150: '8increase'}
NAMES = {**CALLERS, **LEAVES}
GOT, GLOBAL = 0x64dfe90, 0x6500090


def sha(b):
    return hashlib.sha256(b).hexdigest()


def extract(obj):
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(obj))
    symbols = elf.get_section_by_name('.symtab')
    rows = {}
    for a, suffix in NAMES.items():
        sym, = [s for s in symbols.iter_symbols()
                if s.name.endswith(suffix) and s['st_info']['type'] == 'STT_FUNC']
        sec = elf.get_section(sym['st_shndx'])
        require(sym['st_value'] == 0 and sym['st_size'] == sec.data_size, 'section extent')
        fields = []
        for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
            dest = symbols.get_symbol(r['r_info_sym'])
            fields.append(dict(offset=r['r_offset'], kind=r['r_info_type'],
                               addend=r['r_addend'], symbol=dest.name or elf.get_section(
                                   dest['st_shndx']).name))
        rows[hex(a)] = dict(symbol=sym.name, source=sec.data().hex(), relocations=fields)
    return rows


def link(obj, folder, layout):
    from elftools.elf.elffile import ELFFile
    lld = Path(subprocess.check_output(
        ['rustc', '+1.95.0', '--print', 'target-libdir'], text=True).strip()).parent/'bin/rust-lld'
    script, part, image = (folder/name for name in ('layout.ld', 'part.o', 'link.elf'))
    script.write_text(layout, encoding="utf-8")
    subprocess.run(['objcopy', '--only-section=.text.*panic_count17is_zero_slow_path',
                    '--only-section=.text.*panic_count8increase',
                    '--only-section=.bss.*GLOBAL_PANIC_COUNT*',
                    '--only-section=.tbss.*LOCAL_PANIC_COUNT*', obj, part], check=True)
    subprocess.run([lld, '-flavor', 'gnu', '-m', 'elf_x86_64', '-T', script,
                    '--gc-sections', '--entry=0x5c9f140', '-o', image, part], check=True)
    elf = ELFFile(io.BytesIO(image.read_bytes()))
    tbss = elf.get_section_by_name('.tbss')
    require((tbss['sh_addr'], tbss['sh_size']) == (0x63f36c0, 1632), 'TLS layout')
    got = elf.get_section_by_name('.got')
    require(struct.unpack('<Q', got.data()) == (GLOBAL,), 'linked global')
    symtab = elf.get_section_by_name('.symtab')
    result = b''
    for a, suffix in LEAVES.items():
        sym, = [s for s in symtab.iter_symbols() if s.name.endswith(suffix)]
        section = elf.get_section(sym['st_shndx'])
        require(sym['st_value'] == a, 'linked VA')
        off = a-section['sh_addr']
        result += section.data()[off:off+sym['st_size']]
    return result


def build(obj):
    layout = (HERE/'layout.ld').read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        folder = Path(tmp)
        bodies = link(obj, folder, layout)
        controls = {}
        for label, script in {
            'tls_plus_8': layout.replace('512;', '520;').replace('1104;', '1096;'),
            'got_plus_8': layout.replace('0x64dfe90', '0x64dfe98')
        }.items():
            changed = link(obj, folder, script)
            controls[label] = [i for i, pair in enumerate(zip(bodies, changed, strict=True))
                               if pair[0] != pair[1]]
        require(controls == {'tls_plus_8': [5, 33, 45, 54], 'got_plus_8': [17]}, 'controls')
    return dict(target_sha256=SHA, object_sha256=sha(obj.read_bytes()), controls=controls,
                functions=extract(obj.read_bytes())), bodies


def field(record, offset, kind, addend, name):
    r, = [r for r in record['relocations'] if r['offset'] == offset]
    require((r['kind'], r['addend']) == (kind, addend) and name in r['symbol'],
            'wrong symbol or relocation')


def predict(records):
    """Independently apply just the five recorded fields at the caller-derived layout."""
    prediction = bytearray()
    for a in LEAVES:
        row = records['functions'][hex(a)]
        body = bytearray.fromhex(row['source'])
        fields = [(5, 23, 0)] if a == 0x5c9f140 else [
            (3, 9, -4), (19, 23, 8), (31, 23, 0), (40, 23, 8)]
        require(len(fields) == len(row['relocations']), 'field count')
        for p, k, addend in fields:
            field(row, p, k, addend, 'GLOBAL_PANIC_COUNT' if k == 9 else 'LOCAL_PANIC_COUNT')
            require(body[p:p+4] == bytes(4), 'nonzero RELA field')
            value = (GOT-a-p if k == 9 else -1120) + addend
            struct.pack_into('<i', body, p, value)
        prediction.extend(body)
    return bytes(prediction)


def verify(records, bodies):
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(sha(data) == records['target_sha256'] == SHA, 'target')
    secs = {s['name']: s for s in sections(data)}
    fdes = {f['start']: f['end'] for f in eh_frame_records(data)[1]}
    text, rela, tbss = (secs[name] for name in ('.text', '.rela.dyn', '.tbss'))
    require((tbss['address'], tbss['size']) == (0x63f36c0, 1632), 'native TLS')
    relative = {p: d for p, k, d in struct.iter_unpack(
        '<QQq', data[rela['offset']:rela['offset']+rela['size']]) if k == 8}
    require(relative[GOT] == GLOBAL, 'GOT target')
    native = {}
    metrics = {}
    for a, suffix in NAMES.items():
        record = records['functions'][hex(a)]
        require(record['symbol'].endswith(suffix), 'wrong function')
        off = text['offset']+a-text['address']
        native[a] = data[off:off+fdes[a]-a]
        m = compare(bytes.fromhex(record['source']), native[a], record['relocations'])
        require(m['relocation_qualified'], 'object comparison')
        metrics[hex(a)] = m
    for a, local, delta, call, leaf in [(0x5c9b059, 0x21, 0, 0x12f, 0x5c9f140),
                                  (0x5c9b316, 0xd5, 8, 0x2d, 0x5c9f150)]:
        row = records['functions'][hex(a)]
        field(row, local, 23, delta, 'LOCAL_PANIC_COUNT')
        require(struct.unpack_from('<i', native[a], local)[0]-delta == -1120, 'TLS offset')
        field(row, call, 9, -4, LEAVES[leaf])
        slot = a+call+4+struct.unpack_from('<i', native[a], call)[0]
        require(native[a][call-2:call] == b'\xff\x15' and relative[slot] == leaf, 'caller')
    field(records['functions']['0x5c9b059'], 0xac, 9, -4, 'GLOBAL_PANIC_COUNT')
    require(0x5c9b059+0xb0+struct.unpack_from('<i', native[0x5c9b059], 0xac)[0] == GOT,
            'global slot')
    require(bodies == predict(records), 'link prediction')
    require(bodies == b''.join(native[a] for a in LEAVES), 'raw linked bytes')
    return metrics


if __name__ == '__main__':
    report, linked = HERE/'records.json', HERE/'linked.bin'
    if len(sys.argv) > 1:
        inputs = [Path(p) for p in sys.argv[1:] if p != '--write']
        require(len(inputs) == 2 and inputs[0].resolve() != inputs[1].resolve(), 'two objects')
        result, bodies = build(inputs[0])
        require((result, bodies) == build(inputs[1]), 'build drift')
        result['metrics'] = verify(result, bodies)
        print('two matching builds', result['object_sha256'], result['controls'])
        if '--write' in sys.argv:
            report.write_text(json.dumps(result, indent=2)+'\n', encoding="utf-8")
            linked.write_bytes(bodies)
        require(result == json.loads(report.read_bytes()) and linked.read_bytes() == bodies,
                'rebuild drift')
    saved = json.loads(report.read_bytes())
    require(verify(saved, linked.read_bytes()) == saved['metrics'], 'replay drift')
    print(HERE.name, SHA)
    for a in LEAVES:
        m = saved['metrics'][hex(a)]
        print(hex(a), 'raw before', m['raw_equal_bytes'], 'raw after', m['bytes'])
