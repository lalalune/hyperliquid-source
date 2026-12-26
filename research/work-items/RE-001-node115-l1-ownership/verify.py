"""RE-001 #3929. Independently compare the TIF formatter and its two lookup tables."""
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-l1-ownership'))
from inventory import own, check, sha
from byte_progress import compare

START = 0x51ad190


EXPECTED_OFFLINE_EXACT = ['RE-001 Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'python3 research/work-items/RE-001-node115-l1-ownership/inventory.py', 'python3 research/work-items/RE-001-node115-l1-ownership/compare.py work/fee-{build,check}/release/deps work/tif-thin.o', 'python3 -m pytest -q tests/test_identity_readiness_115.py', 'members.tsv 832bd04411061c10da5ebc852455d47a003a54b3032dc97511ed1ed57a76489f', 'summary.json c199f030ecdea5e1075f562be74f4532ad64f222073564ee1d811a27f5394d95', 'wrapper 0x36a5440 96 88 8 True', 'callee 0x2f58790 3806 3630 188 True', 'comparison.json 5bb57a3be9021ac463bb21119aa2d306e7915985ba228c83d6c26e8453037bd0', '...                                                                      [100%]', '3 passed in 0.54s']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

_exact_packet_check()

def build(folder):
    archive = folder / 'tif.a'
    subprocess.run(['rustc', '+1.95.0', '-O', '-C', 'lto=thin', '-C', 'codegen-units=4',
                    '-C', 'overflow-checks=yes', '--crate-type=staticlib', str(HERE / 'tif.rs'),
                    '-o', archive], check=True)
    obj, = [s for s in subprocess.check_output(['ar', 't', archive], text=True).splitlines()
            if s.startswith('tif.tif.') and s.endswith('.rcgu.o')]
    subprocess.run(['ar', 'x', archive, obj], cwd=folder, check=True)
    with (folder / obj).open('rb') as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name('.symtab')
        fn, = symbols.get_symbol_by_name('tif')
        code = elf.get_section(fn['st_shndx'])
        check(fn['st_info']['type'] == 'STT_FUNC' and fn['st_size'] == code.data_size == 47
              and fn['st_value'] == 0, 'whole symbol')

        def referenced(r):
            sym = symbols.get_symbol(r['r_info_sym'])
            check(sym['st_value'] == 0, 'symbol offset')
            return elf.get_section(sym['st_shndx'])

        fields = list(elf.get_section_by_name('.rela' + code.name).iter_relocations())
        check([(r['r_offset'], r['r_info_type'], r['r_addend']) for r in fields]
              == [(12, 2, -4), (23, 2, -4)], 'PC32 pair')
        reloc = [dict(offset=r['r_offset'], type=2, width=4, addend=-4, symbol=referenced(r).name)
                 for r in fields]
        lengths, pointers = map(referenced, fields)
        lens = struct.unpack('<5Q', lengths.data())
        check(pointers.data_size == 40, 'pointer extent')
        entries = list(elf.get_section_by_name('.rela' + pointers.name).iter_relocations())
        check([(r['r_offset'], r['r_info_type'], r['r_addend']) for r in entries]
              == [(i*8, 1, 0) for i in range(5)], 'absolute pointers')
        strings = [referenced(r).data().decode() for r in entries]
        check(tuple(map(len, strings)) == lens, 'string lengths')
        return code.data(), reloc, lens, strings


def main():
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as x, tempfile.TemporaryDirectory(dir=ROOT/'work') as y:
        first = build(Path(x))
        check(first == build(Path(y)), 'two builds')
    code, reloc, lens, strings = first
    im = own.Image(own.TARGET.read_bytes())
    fdes = dict(own.load_fdes(im.data))

    def read(va, n):
        off = im.offset(va)
        return im.data[off:off+n]

    def tables_match(lengths, pointers):
        if read(lengths, 40) != struct.pack('<5Q', *lens):
            return False
        return all(pointers + 8*i in im.relative and
                   read(im.relative[pointers+8*i], lens[i]) == s.encode()
                   for i, s in enumerate(strings))

    hits = []
    for a, end in fdes.items():
        if end-a != len(code):
            continue
        body = read(a, len(code))
        if not compare(code, body, reloc)['relocation_qualified']:
            continue
        lengths, pointers = [a+i+4+struct.unpack_from('<i', body, i)[0] for i in (12, 23)]
        hits.append(dict(start=hex(a), lengths=hex(lengths), pointers=hex(pointers),
                         tables_match=tables_match(lengths, pointers)))
    check(len(hits) == 22 and [h['start'] for h in hits if h['tables_match']] == ['0x25eacf0', hex(START)], hits)
    check(tables_match(0x91fe90, 0x64a3f00) and not tables_match(0x91fe90, 0x64a3f08), 'slot shift')
    check(tables_match(0x5f2648, 0x6433d50), 'second table pair')
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    chains = []
    for book, base, option, formatter in [(0x5101b80, 0x64a1bd8, 0x51002f0, START),
                                          (0x2329ea0, 0x642da20, 0x23209b0, 0x25eacf0),
                                          (0x232a160, 0x642da20, 0x23209b0, 0x25eacf0)]:
        check(struct.unpack('<QQQ', read(base, 24)) == (0, 1, 1) and
              im.relative[base+24] == option, 'option vtable')
        constructors, calls = [], []
        for addr in (book, option):
            for pc, size, name, op in md.disasm_lite(read(addr, fdes[addr]-addr), addr):
                m = own.RIP.search(op)
                if addr == book and name == 'lea' and m:
                    if pc+size+int(m[2], 0)*(1 if m[1] == '+' else -1) == base:
                        constructors.append(hex(pc))
                if addr == option and name == 'call' and op == hex(formatter):
                    calls.append(hex(pc))
        check(constructors and calls, 'book to formatter chain')
        chains.append(dict(book=hex(book), header=hex(base), lea=constructors,
                           option=hex(option), calls=calls, formatter=hex(formatter)))
    target = read(START, fdes[START]-START)
    stats = compare(code, target, reloc)
    for i in range(47):
        bad = bytearray(code)
        bad[i] ^= 1
        check(compare(bad, target, reloc)['relocation_qualified'] == (12 <= i < 16 or 23 <= i < 27),
              'mutation')
    check(not compare(code, target, reloc[:1])['relocation_qualified'], 'pointer mask')
    record = dict(start=START, end=fdes[START], source_hex=code.hex(), target_hex=target.hex(),
                  source_offset=0, source_body_sha256=sha(code), relocations=reloc, **stats)
    doc = dict(sha256=own.SHA, records=[record], lengths=lens, strings=strings, candidates=hits, chains=chains,
               slots=[hex(im.relative[0x64a3f00+8*i]) for i in range(5)])
    files = {'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), 'wrapper.bin': code}
    for name, content in files.items():
        if '--write' in sys.argv:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, name)
        print(name, sha(content))
    print(own.SHA, hex(START), stats['raw_equal_bytes'], 'raw, 39 unmasked, 20 false siblings excluded')


if __name__ == '__main__':
    main()
