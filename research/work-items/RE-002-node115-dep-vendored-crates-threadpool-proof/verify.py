"""Static worker unwind comparison. Run from project root."""
import base64
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import tarfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
BASE = 0x5cd6460
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def require(test, message):
    if not test:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inputs(tmp):
    archive = HERE.parent / 'RE-012-blst-threadpool-115/source-archive.json.gz'
    with gzip.open(archive) as stream:
        src, = [base64.b64decode(x['base64']) for x in json.load(stream, object_pairs_hook=_strict_object_pairs_262_2234)['files']
                if x['path'] == 'lib-1.8.1.rs']
    require(sha(src) == 'ca973733471524ebca5c1c975f8a10a0c2394008b90e24db2fe37b0be7943b20', 'source')
    (tmp / 'lib.rs').write_bytes(src)
    (tmp / 'main.rs').write_bytes((HERE / 'probe.rs').read_bytes())
    for name, digest in [
        ('num_cpus-1.17.0', '91df4bbde75afed763b708b7eee1e8e7651e02d97f6d5dd763e89367e957b23b'),
        ('libc-0.2.191', '65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a')
    ]:
        path = Path('work') / (name + '.crate')
        if not path.exists():
            path = next((Path.home() / '.cargo/registry/cache').glob('*/' + path.name))
        require(sha(path.read_bytes()) == digest, name)
        with tarfile.open(path) as tar:
            tar.extractall(tmp, filter='data')


def relocations(obj, section):
    rel = obj.get_section_by_name('.rela' + section)
    symbols = obj.get_section(rel['sh_link'])
    for row in rel.iter_relocations():
        symbol = symbols.get_symbol(row['r_info_sym'])
        name = symbol.name or obj.get_section(symbol['st_shndx']).name
        yield [row['r_offset'], row['r_info_type'], name, row['r_addend']]


def extract(tmp):
    candidates = []
    for path in tmp.glob('probe.threadpool.*.o'):
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            for s in obj.iter_sections():
                if s.name.startswith('.gcc_except_table.') and 'short_backtrace' in s.name:
                    text = '.text.' + s.name[len('.gcc_except_table.'):]
                    refs = list(relocations(obj, '.eh_frame'))
                    r, = [a for a in refs if a[2] == text]
                    start = r[0] - 8
                    data = obj.get_section_by_name('.eh_frame').data()[start:]
                    size = int.from_bytes(data[:4], 'little') + 4
                    candidates.append(dict(code=obj.get_section_by_name(text).data().hex(),
                                           rela=list(relocations(obj, text)), lsda=s.data().hex(),
                                           frame=data[:size].hex(), frame_start=start,
                                           refs=[a for a in refs if start <= a[0] < start + size]))
    result, = candidates
    print(json.dumps(result, indent=1))


def table(data):
    require(data[:2] == b'\xff\x9b' and data[3] == 1, 'LSDA encoding')
    cursor = 5

    def number():
        nonlocal cursor
        value = shift = 0
        while True:
            b = data[cursor]
            cursor += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7

    rows = []
    while cursor < 5 + data[4]:
        rows.append(tuple(number() for _ in range(4)))
    require(cursor == 5 + data[4], 'call-site length')
    return rows


def verify():
    node = Path('artifacts/node/115/hl-node')
    with node.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        require(digest == NODE, 'node')
        elf = ELFFile(stream)

        def read(section, va, n):
            sec = elf.get_section_by_name(section)
            pos = va - sec['sh_addr']
            require(0 <= pos <= sec['sh_size'] - n, section)
            stream.seek(sec['sh_offset'] + pos)
            return stream.read(n)

        frame_va = 0x13d1054
        frame = read('.eh_frame', frame_va, 80)

        def ptr(i):
            return frame_va + i + int.from_bytes(frame[i:i+4], 'little', signed=True)

        cie = frame_va + 4 - int.from_bytes(frame[4:8], 'little')
        header = read('.eh_frame', cie, 32)
        require(header[8:19] == bytes.fromhex('017a504c5200017810079b')
                and header[23:25] == b'\x1b\x1b', 'zPLR')
        require(ptr(8) == BASE and int.from_bytes(frame[12:16], 'little') == 600
                and frame[16] == 4, 'worker FDE')
        code = read('.text', BASE, 600)
        lsda = read('.gcc_except_table', ptr(17), 60)
        require(read('.rodata', 4518612, 30) == b'z_vendor/threadpool/src/lib.rs', 'path')
        writers = [(t,a) for off,t,a in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
                   if off == 0x64c50a0]
        require(writers == [(8,0x44f2b7)], 'location relocation')
        length,line,col = struct.unpack('<QII', read('.data.rel.ro', 0x64c50a8, 16))
        require((length,line,col) == (59,756,26) and
                read('.rodata', writers[0][1], length).endswith(b'z_vendor/threadpool/src/lib.rs'),
                'worker location')
        msg = read('.rodata', 0x94c30b, 41)
        require(msg == b'Worker thread unable to lock job_receiver', 'diagnostic')
        print('receiver expect', line, col, msg.decode())
        sentinel = read('.text', 0x5cd6a20, 79)
    print('node', digest, 'FDE', hex(frame_va), 'CIE', hex(cie), 'LSDA', hex(ptr(17)))
    obj = json.loads((HERE / 'object.json').read_text(), object_pairs_hook=_strict_object_pairs_262_2234)
    raw = bytes.fromhex(obj['code'])
    source = bytes.fromhex(obj['frame'])
    refs = obj['refs']
    require([(o-obj['frame_start'], t, a) for o,t,_,a in refs] == [(8,2,0),(17,2,0)]
            and refs[1][2] == '.gcc_except_table.' + refs[0][2].removeprefix('.text.'), 'frame refs')
    require(len(source) == len(frame) and source[:4] == frame[:4] and source[12:17] == frame[12:17]
            and source[21:] == frame[21:], 'frame CFI')
    print('FDE raw differing bytes', sum(a != b for a,b in zip(source,frame)), 'CFI exact', len(frame)-21)
    expected = bytes.fromhex(obj['lsda'])
    require(lsda == expected, 'LSDA mismatch')
    print('LSDA exact', len(lsda), lsda.hex())
    registry = {}
    for kind in ['rust-std','rust-core-01','rust-core-02','vendored-crates-01']:
        path = Path('research/byte-windows/dep-' + kind + '.json')
        for row in json.loads(path.read_text(), object_pairs_hook=_strict_object_pairs_262_2234)['windows']:
            if BASE - 0x3000 <= row['start'] < BASE + 0x2000:
                registry[row['start']] = row
    require(sha(code) == registry[BASE]['target_body_sha256']
            and sha(sentinel) == registry[0x5cd6a20]['target_body_sha256'], 'registry')
    fields = set()
    for off, typ, name, addend in obj['rela']:
        require(typ in (2,4,9) and addend == -4, 'relocation')
        fields.update(range(off, off+4))
        dest = BASE + off + 4 + int.from_bytes(code[off:off+4], 'little', signed=True)
        if typ == 4 and dest in registry:
            label = registry[dest]['label']
            require(name.removeprefix('.text.').split('17h')[0] in label, 'helper identity')
        if off in (0x1e2,0x1f0):
            require(dest == {0x1e2:0x94c30b,0x1f0:0x64c50a0}[off], 'diagnostic xref')
        print(hex(off), typ, hex(dest), registry.get(dest, {}).get('id', '-'))
    require(len(raw) == len(code), 'length')
    diff = {i for i in range(len(raw)) if raw[i] != code[i]}
    require(not diff - fields, 'non-relocation drift')
    print('worker', sha(code), 'raw differences', len(diff), 'fields', len(fields), 'outside', len(diff-fields))
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = {i.address:i for i in md.disasm(code, BASE)}
    require(sum(i.size for i in ins.values()) == len(code), 'decode')
    rows = table(lsda)
    for lo,n,pad,action in rows:
        require(not pad or BASE+pad in ins, 'landing pad')
        calls = [hex(pc) for pc,i in ins.items() if i.mnemonic == 'call' and lo <= pc-BASE < lo+n]
        print(hex(BASE+lo), n, hex(BASE+pad) if pad else '-', action, *calls)

    def cleanup(data):
        for pc, chain in [(x,[0x5cd6960,0x5cd6a20]) for x in (0x5cd64f0,0x5cd650a,0x5cd652a)] + [
                (0x5cd657d,[0x5cd6a20]), (0x5cd665e,[0x5cd69c0,0x5cd6a20])]:
            pad, = [p for lo,n,p,a in table(data) if lo <= pc-BASE < lo+n and a == 0]
            ip = BASE + pad
            for _ in range(12):
                inst = ins[ip]
                if inst.mnemonic == 'call':
                    require(int(inst.op_str,16) == chain.pop(0), 'wrong cleanup')
                    if not chain:
                        break
                ip = int(inst.op_str,16) if inst.mnemonic == 'jmp' else ip + inst.size
            require(not chain, 'cleanup incomplete')

    cleanup(lsda)
    edges = [(i.mnemonic,i.op_str) for i in md.disasm(sentinel,0x5cd6a20)]
    require(('call','0x5cd6040') in edges and ('jmp','0x5cd5ea0') in edges, 'respawn')
    corrupt = bytearray(lsda)
    corrupt[15:17] = lsda[8:10]
    try:
        cleanup(corrupt)
    except ValueError as e:
        require(str(e) == 'wrong cleanup', 'unexpected rejection')
        print('rejected job landing pad redirected to receiver cleanup')
    else:
        raise ValueError('control accepted')


if __name__ == '__main__':
    if len(sys.argv) == 1:
        verify()
    elif sys.argv[1] == 'inputs':
        inputs(Path(sys.argv[2]))
    elif sys.argv[1] == 'extract':
        extract(Path(sys.argv[2]))
