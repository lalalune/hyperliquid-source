"""Offline source replay. Run from the repository root. No target execution."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SRC = Path('src/node115-l1-block-number-precompile/vendor/bytes-1.11.1')
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLEE = 0x161b860
CASES = [(0x179b750, 0xcd014c, 29, 'direct'),
         (0x17a2320, 0xcd0a78, 29, 'direct'),
         (0x17aab40, 0xcd186c, 32, 'indirect')]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def packet(path):
    return json.loads((HERE.parent / ('RE-002-' + path)).read_text())


def provenance():
    raw = NODE.read_bytes()
    assert digest(raw) == SHA
    inv = packet('node115-vendor-inventory/inventory.json')
    prov = packet('build-provenance/provenance-115.json')
    [item] = [x for x in inv['vendored'] if x['directory'] == 'bytes']
    [fact] = [x for x in prov['facts'] if x['key'] == 'crate.z_vendor_dir'
              and x['value']['dir'] == 'bytes']
    assert item['version_in_path'] is fact['value']['version_in_path'] is None
    paths = re.findall(rb'z_vendor/bytes/([a-z_./]+rs)', raw)
    assert sorted(p.decode() for p in paths) == item['source_files']
    assert len(paths) == fact['evidence']['occurrences'] == 7
    assert raw.index(b'z_vendor/bytes/') == int(fact['evidence']['file_offset'], 16)
    assert b'z_forks/bytes/' not in raw
    print('node', SHA, 'paths', len(paths), 'first', fact['evidence']['file_offset'])
    linked = packet('node115-bytes-block-link/linked-comparison.json')
    manifest = (SRC / '.cargo-checksum.json').read_bytes()
    assert digest(manifest) == 'c216ba38019b29b07235fab09f9ad74dfa85d458a75dafbb50f3ad00e7061d6f'
    checks = json.loads(manifest)
    assert linked['archives']['bytes'] == ['1.11.1', checks['package']]
    for name, expected in checks['files'].items():
        assert digest((SRC / name).read_bytes()) == expected
    print('bytes 1.11.1', checks['package'], 'verified files', len(checks['files']))
    [record] = [r for r in linked['records'] if r['start'] == CALLEE]
    assert 'BytesRef' in record['builds'][0]['symbol']
    return record


def build(tmp, symbol):
    rust = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes']
    print(subprocess.check_output(rust[:2] + ['-V'], text=True).strip())
    lib = tmp / 'libbytes.rlib'
    subprocess.run(rust + ['--crate-type=rlib', '--crate-name=bytes', '--cfg',
                           'feature="std"', SRC / 'src/lib.rs', '-o', lib], check=True)
    probe = rust + ['--extern', f'bytes={lib}', HERE / 'probe.rs']
    plain = tmp / 'plain.o'
    subprocess.run(probe + ['--crate-type=lib', '--emit=obj', '-o', plain], check=True)
    with plain.open('rb') as stream:
        elf = ELFFile(stream)
        sizes = [elf.get_section_by_name('.text.' + k).data_size for k in ('direct', 'indirect')]
        assert sizes == [6, 9]
        print('non-LTO sizes', sizes, 'neither matches')
    subprocess.run(probe + ['--crate-type=cdylib', '-Clto=thin', '-Csave-temps',
                            '-o', tmp / 'libprobe.so'], check=True)
    [obj] = tmp.glob('libprobe.probe.*.rcgu.o')
    result = {}
    with obj.open('rb') as stream:
        elf = ELFFile(stream)
        for kind in ('direct', 'indirect'):
            section = '.text.' + kind
            body = elf.get_section_by_name(section).data()
            rela = elf.get_section_by_name('.rela' + section)
            [r] = rela.iter_relocations()
            name = elf.get_section(rela['sh_link']).get_symbol(r['r_info_sym']).name
            assert re.fullmatch(re.escape(symbol) + r'17h[0-9a-f]{16}E', name)
            assert (r['r_info_type'], r['r_addend']) == (9, -4)
            pos = r['r_offset']
            assert body[pos-2:pos+4] == bytes.fromhex('ff1500000000')
            result[kind] = body, pos, r['r_addend']
            print(kind, 'GOTPCREL', pos, 'addend -4', digest(body))
    return result


def check_fde(eh, addr, start, size):
    offset = addr - 0xca6ed8
    length, back, delta, span = struct.unpack_from('<IIiI', eh, offset)
    assert addr + 4 - back == 0xca6ed8 and length >= 12
    assert (addr + 8 + delta, span) == (start, size)


def compare(source, observed):
    if source != observed:
        raise ValueError('linked body differs')


def verify(elf, record, objects):
    eh = elf.get_section_by_name('.eh_frame')
    assert eh['sh_addr'] == 0xca6ed8
    frames = eh.data()
    assert frames[8:17] == bytes.fromhex('017a5200017810011b')  # zR, pcrel sdata4
    text = elf.get_section_by_name('.text')
    code = text.data()

    def read(addr, size):
        i = addr - text['sh_addr']
        assert 0 <= i <= len(code) - size
        return code[i:i+size]

    check_fde(frames, record['fde'], CALLEE, 440)
    assert digest(read(CALLEE, 440)) == record['sha256']
    got = elf.get_section_by_name('.got')
    [slot] = [a for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
              if t == 8 and v == CALLEE and got['sh_addr'] <= a < got['sh_addr'] + got.data_size]
    print(f'BytesRef {CALLEE:#x} size 440 sha256', record['sha256'], f'RELATIVE slot {slot:#x}')
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    for addr, fde, size, kind in CASES:
        check_fde(frames, fde, addr, size)
        raw, pos, addend = objects[kind]
        assert len(raw) == size
        linked = bytearray(raw)
        struct.pack_into('<i', linked, pos, slot + addend - (addr + pos))
        target = read(addr, size)
        compare(linked, target)
        ins = list(decoder.disasm(target, addr))
        assert [i.mnemonic for i in ins] == ['sub'] + ['mov'] * (kind == 'indirect') + [
            'movups', 'movups', 'lea', 'call', 'add', 'ret']
        call = ins[-3]
        assert ins[-1].address + 1 == addr + size
        assert call.address + 2 == addr + pos and call.size == 6
        assert call.address + call.size + call.operands[0].mem.disp == slot
        print(f'{addr:#x} FDE {fde:#x} call {call.address:#x} {kind} {size}/{size}',
              digest(linked), linked.hex())
        for index, mask in [(ins[-6].address - addr + 3, 8), (pos, 8)]:
            bad = bytearray(target)
            bad[index] ^= mask
            try:
                compare(linked, bad)
            except ValueError:
                continue
            raise AssertionError('accepted corrupted target')
    print('90/90 exact, no masks, rejected 3 load displacement and 3 call mutations')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('enable Python assertions')
    record = provenance()
    with tempfile.TemporaryDirectory(dir='work') as tmp, NODE.open('rb') as stream:
        verify(ELFFile(stream), record, build(Path(tmp), record['builds'][0]['symbol']))
