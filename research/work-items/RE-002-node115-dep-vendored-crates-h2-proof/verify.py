"""RE-002 #3929, static h2 HPACK binding on node 115. Run at repo root."""
import csv
import json
import re
import struct
import subprocess
import tarfile
import tempfile
from hashlib import sha256
from pathlib import Path

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
H2 = 'h2-0.3.26'
BYTES = 'bytes-1.11.1'
PINS = {
    H2: '81fe527a889e1532da5c525686d96d4c2e74cdd345badf8dfef9f6b39dd5f5e8',
    BYTES: '1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33',
}
ENC, DEC = 0x487490, 0x4884a0
PAIRS = [(0x177be90, 0x177c16c, 0x179d5b0, DEC),
         (0x17acf90, 0x17acfd1, 0x179d760, ENC)]


def digest(data):
    return sha256(data).hexdigest()


def build(tmp):
    for name, pin in PINS.items():
        archive, = Path.home().glob(f'.cargo/registry/cache/*/{name}.crate')
        assert digest(archive.read_bytes()) == pin
        print(name, pin)
        with tarfile.open(archive) as tar:
            tar.extractall(tmp, filter='data')
    src = tmp / H2 / 'src/hpack'
    decoder = (src / 'decoder.rs').read_text()
    enums = decoder[decoder.index('pub enum DecoderError'):decoder.index('enum Representation')]
    (tmp / 'probe.rs').write_text('pub mod hpack {\n' + enums + '}\n'
                                  f'#[path="{H2}/src/hpack/huffman/mod.rs"] pub mod huffman;\n')
    flags = ['rustc', '+1.95.0', '-O', '-Coverflow-checks=yes']
    subprocess.run(flags + ['--crate-type=rlib', '--edition=2021', '--crate-name=bytes',
                            '--cfg', 'feature="std"', BYTES + '/src/lib.rs'], cwd=tmp, check=True)
    subprocess.run(flags + ['--crate-type=lib', '--edition=2018', '--extern',
                            'bytes=libbytes.rlib', '--emit=obj', 'probe.rs'], cwd=tmp, check=True)
    with (tmp / 'probe.o').open('rb') as obj:
        sections = list(ELFFile(obj).iter_sections())
        tables = {}
        for va, size in [(ENC, 257*16), (DEC, 4096*16)]:
            section, = [s for s in sections if s.name.startswith('.rodata.') and s.data_size == size]
            tables[va] = section.data()
        for s in sections:
            if s.name.startswith('.text.'):
                print('probe text', s.name.split('huffman')[-1][:7], s.data_size, digest(s.data()))
    return tables, {
        'h2': (src / 'huffman/mod.rs').read_text().splitlines(),
        'bytes': (tmp / BYTES / 'src/bytes_mut.rs').read_text().splitlines(),
    }


def validate_machine(enc, dec):
    # Infer the target's state numbering from prefixes reachable from state zero.
    codes = {format(code, f'0{n}b'): i for i, (n, code) in
             enumerate(struct.iter_unpack('<QQ', enc))}
    assert len(codes) == 257 and codes['1'*30] == 256
    prefixes = {s[:i] for s in codes for i in range(len(s))}
    assert prefixes.isdisjoint(codes) and len(prefixes) == 256
    states = {0: ''}
    pending = [0]
    emitted = errors = 0
    while pending:
        state = pending.pop()
        for nibble in range(16):
            nxt, byte, flags = struct.unpack_from('<QBB', dec, state*256 + nibble*16)
            prefix = states[state]
            symbol = None
            for bit in f'{nibble:04b}':
                prefix += bit
                if prefix in codes:
                    assert symbol is None
                    symbol, prefix = codes[prefix], ''
                    if symbol == 256:
                        break
            if symbol == 256:
                assert flags & 4
                errors += 1
                continue
            assert prefix in prefixes and nxt < 256
            if nxt not in states:
                states[nxt] = prefix
                pending.append(nxt)
            assert states[nxt] == prefix
            assert flags & 6 == (2 if symbol is not None else 0)
            if symbol is not None:
                assert byte == symbol, 'emitted octet'
                emitted += 1
            assert (nxt == 0 or bool(flags & 1)) == (prefix in ['1'*i for i in range(8)])
    assert set(states.values()) == prefixes
    print('DFA states', len(states), 'edges', len(states)*16, 'emit', emitted, 'EOS errors', errors)


def inventory(data):
    root = Path('research/work-items')
    inv = json.loads((root / 'RE-002-node115-vendor-inventory/inventory.json').read_text())
    h2, = [v for v in inv['vendored'] if v['directory'] == 'h2']
    paths = sorted(set(re.findall(rb'z_vendor/h2/(src/[\w/]+\.rs)', data)))
    assert [p.decode() for p in paths] == h2['source_files'] and inv['target']['sha256'] == TARGET
    facts = json.loads((root / 'RE-002-build-provenance/provenance-115.json').read_text())['facts']
    fact, = [f for f in facts if f['key'] == 'crate.z_vendor_dir' and f['value']['dir'] == 'h2']
    assert fact['value']['version_in_path'] is h2['version_in_path'] is None
    key = b'z_vendor/h2/'
    assert data.index(key) == int(fact['evidence']['file_offset'], 16)
    assert data.count(key) == fact['evidence']['occurrences']
    print('h2 paths', len(paths), 'occurrences', data.count(key), 'first', hex(data.index(key)),
          'z_forks/h2/', data.count(b'z_forks/h2/'))


def cfg(body, va):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(body, va)}
    assert sum(i.size for i in ins.values()) == len(body)
    pending, reached = [va], {}
    while pending:
        pc = pending.pop()
        if pc in reached:
            continue
        i = reached[pc] = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == X86_OP_IMM
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ('ret', 'jmp', 'ud2') and pc+i.size < va+len(body):
            pending.append(pc+i.size)
    print(hex(va), len(body), digest(body), 'reachable/decoded', len(reached), len(ins))
    return reached


def bindings(elf, data, lines):
    with open('work/index/node-115-fde.tsv') as stream:
        frames = {int(r['start_va'], 16): r for r in csv.DictReader(stream, delimiter='\t')}
    windows = {w['start']: w for w in json.loads(
        Path('research/catalogue/byte-coverage.json').read_text())['windows']}
    reloc = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 8}
    text = elf.get_section_by_name('.text')
    relro = elf.get_section_by_name('.data.rel.ro')

    def frame(va):
        r = frames[va]
        pos = int(r['fde_va'], 16)
        # #115 .eh_frame uses signed PC-relative 32-bit initial locations.
        cie, delta, size = struct.unpack_from('<IiI', data, pos+4)
        assert pos+4-cie == int(r['cie_va'], 16)
        assert pos+8+delta == va and va+size == int(r['end_va'], 16)
        assert text['sh_addr'] <= va < va+size <= text['sh_addr']+text.data_size
        off = va-text['sh_addr']+text['sh_offset']
        body = data[off:off+size]
        if va in windows:
            assert digest(body) == windows[va]['target_body_sha256']
        return body

    prior = Path('research/work-items/RE-002-node115-thinlto-external-slots-link')
    records = json.loads((prior / 'linked-comparison.json').read_text())['records']
    compiled = (prior / 'linked-code.bin').read_bytes()
    coords = set()
    for caller, site, fn, table in PAIRS:
        call = cfg(frame(caller), caller)[site]
        assert call.mnemonic == 'call' and call.operands[0].type == X86_OP_IMM
        assert call.operands[0].imm == fn
        print(hex(site), call.bytes.hex(), '->', hex(fn))
        record, = [r for r in records if r['start'] == fn]
        body = frame(fn)
        start = record['source_offset']
        old = compiled[start:start+len(body)]
        assert digest(old) == record['source_body_sha256']
        diff = [i for i, (a, b) in enumerate(zip(old, body)) if a != b]
        assert len(diff) == windows[fn]['bytes'] - windows[fn]['raw_equal_bytes']
        assert windows[fn]['non_relocation_difference_offsets'] == []
        slots = {r['offset']: r for r in record['relocations']}
        assert len(slots) == 10 and diff == [j for k in sorted(slots) for j in range(k, k+4)]
        offsets = []
        refs = 0
        for pc, i in sorted(cfg(frame(fn), fn).items()):
            for op in i.operands:
                if op.type != X86_OP_MEM or op.mem.base != X86_REG_RIP:
                    continue
                dest = pc+i.size+op.mem.disp
                assert i.disp_size == 4
                offsets.extend(range(pc-fn+i.disp_offset, pc-fn+i.disp_offset+4))
                field = pc-fn+i.disp_offset
                status = 'equal'
                if field in slots:
                    r = slots[field]
                    assert (r['width'], r['addend']) == (4, -4)
                    assert r['kind'] == (2 if i.mnemonic == 'lea' else 9)
                    status = 'PC32' if r['kind'] == 2 else 'GOTPCREL'
                if dest == table:
                    assert i.mnemonic == 'lea'
                    refs += 1
                    desc = 'table'
                elif i.mnemonic == 'lea':
                    off = dest-relro['sh_addr']+relro['sh_offset']
                    length, row, col = struct.unpack_from('<QII', data, off+8)
                    path = data[reloc[dest]:reloc[dest]+length].decode()
                    desc = f'{path}:{row}:{col}'
                    if '/h2/' in path:
                        assert path.endswith('/z_vendor/h2/src/hpack/huffman/mod.rs')
                        coords.add((row, col))
                        crate = 'h2'
                    else:
                        assert path.endswith('/z_vendor/bytes/src/bytes_mut.rs')
                        crate = 'bytes'
                    desc += ' ' + lines[crate][row-1][col-1:].strip()
                else:
                    target = reloc[dest]
                    desc = f'RELATIVE -> {target:#x} FDE size {len(frame(target))}'
                print(hex(pc), i.bytes.hex(), hex(dest), status, desc)
        assert refs == (3 if table == DEC else 2)
        assert set(diff) <= set(offsets)
        print('raw differences', len(diff), 'other RIP bytes', sorted(set(offsets)-set(diff)))
        print(windows[fn]['id'], 'displacement bytes', len(offsets))
    assert coords == {(50, 25), (50, 17), (79, 35)}


def main():
    if not __debug__:
        raise RuntimeError('requires assertions')
    print('RE-002 #3929 Linux x86-64 node #115')
    with open('artifacts/node/115/hl-node', 'rb') as stream:
        data = stream.read()
        assert digest(data) == TARGET
        print(TARGET)
        elf = ELFFile(stream)
        ro = elf.get_section_by_name('.rodata')
        assert ro['sh_offset'] == ro['sh_addr']
        inventory(data)
        with tempfile.TemporaryDirectory(dir='work') as tmp:
            tables, lines = build(Path(tmp))
        for va, blob in tables.items():
            assert ro['sh_addr'] <= va < va+len(blob) <= ro['sh_addr']+ro.data_size
            assert data[va:va+len(blob)] == blob
            print('raw equal', hex(va), len(blob), digest(blob))
        enc, dec = data[ENC:DEC], data[DEC:DEC+65536]
        validate_machine(enc, dec)
        bad = bytearray(dec)
        offset = next(i for i in range(0, len(bad), 16) if bad[i+9] & 2) + 8
        bad[offset] ^= 1
        try:
            validate_machine(enc, bad)
        except AssertionError as exc:
            assert str(exc) == 'emitted octet'
            print('rejected decoder bit flip at', hex(DEC+offset), exc)
        else:
            raise RuntimeError('accepted corrupt transition')
        bindings(elf, data, lines)


if __name__ == '__main__':
    main()
