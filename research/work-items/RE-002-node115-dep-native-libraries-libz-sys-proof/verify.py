"""Offline GCC/LLD unwind replay for the native zlib span of node 115."""
import csv
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import pack, unpack_from
import subprocess
import sys
import tarfile
import tempfile

import capstone
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CRATE = '8b70e7a7df205e92a1a4cd9aaae7898dac0aa555503cc0a649494d0d60e7651d'
LINK = 'e1b1299e9303b06903c621a09bf8d5e0857beef3eeb9d1dcedc1d5494bdecd58'
UNITS = 'adler32 crc32 deflate inffast inflate inftrees trees zutil'.split()


def check(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return sha256(b).hexdigest()


def build(tmp, crate, report):
    check(digest(crate) == CRATE, 'crate digest')
    with tarfile.open(fileobj=BytesIO(crate)) as tar:
        tar.extractall(tmp, filter='data')
    src = Path('libz-sys-1.1.22/src/zlib')
    gcc = ['gcc', '-O3', '-ffunction-sections', '-fdata-sections', '-fPIC',
           '-m64', '-DSTDC', '-D_LARGEFILE64_SOURCE', '-D_POSIX_SOURCE',
           '-fvisibility=hidden', '-DZ_SOLO', '-c']
    subprocess.run(gcc + [src / (u+'.c') for u in UNITS], cwd=tmp, check=True)
    subprocess.run(['ar', 'crs', 'libz.a', *(u+'.o' for u in UNITS)], cwd=tmp, check=True)
    root = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True)
    lld = Path(root.strip()) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
    roots = report['roots']
    subprocess.run([lld, '-flavor', 'gnu', '--gc-sections', '--emit-relocs',
                    '--eh-frame-hdr', '--unresolved-symbols=ignore-all', '-e', roots[0],
                    *('-u'+n for n in roots[1:]), '-Ttext='+hex(report['text_base']),
                    '-o', 'probe', 'libz.a'], cwd=tmp, check=True)
    print('gcc', subprocess.check_output(['gcc', '-dumpfullversion'], text=True).strip(),
          subprocess.check_output([lld, '-flavor', 'gnu', '--version'], text=True).split(" (")[0].strip())
    return ELFFile(BytesIO((tmp/'probe').read_bytes()))


def delta(a, b):
    check(len(a) == len(b), 'extent')
    return sum(x != y for x, y in zip(a, b))


def source_record(tmp, r):
    obj = ELFFile(BytesIO((tmp / r['member'].split('-')[-1]).read_bytes()))
    name = '.text.' + r['symbol']
    body = obj.get_section_by_name(name).data()
    check(digest(body) == r['unlinked_sha256'], name)
    rels = obj.get_section_by_name('.rela.eh_frame')
    syms = obj.get_section(rels['sh_link'])
    rel, = [x for x in rels.iter_relocations()
            if obj.get_section(syms.get_symbol(x['r_info_sym'])['st_shndx']).name == name]
    check((rel['r_info_type'], rel['r_addend']) == (2, 0), 'PC32 +0')
    off = rel['r_offset'] - 8
    data = obj.get_section_by_name('.eh_frame').data()
    size = unpack_from('<I', data, off)[0] + 4
    check(unpack_from('<II', data, off+4) == (off+4, 0), 'input CIE and placeholder')
    return data[off:off+size], off+8


def edge(probe, frames, text, base):
    syms = probe.get_section_by_name('.symtab')
    caller, = syms.get_symbol_by_name('inflate')
    helper, = syms.get_symbol_by_name('inflate_fast')
    rel, = [x for x in probe.get_section_by_name('.rela.text').iter_relocations()
            if syms.get_symbol(x['r_info_sym']).name == 'inflate_fast']
    check((rel['r_info_type'], rel['r_addend']) == (4, -4), 'PLT32')
    start = caller['st_value']
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(text[start-base:start-base+caller['st_size']], start))
    site = rel['r_offset']-1
    i, = [i for i, op in enumerate(ins) if op.address == site]
    call = ins[i]
    check(call.mnemonic == 'call' and call.operands[0].imm == helper['st_value']
          and ins[i+1].address == site+5, 'call and return edge')
    fde, = [f for f in frames if f['initial_location'] == start]
    row = [x for x in fde.get_decoded().table if x['pc'] <= site+5][-1]
    regs = [16, 15, 14, 13, 12, 6, 3]
    check((row['cfa'].reg, row['cfa'].offset) == (7, 160)
          and all((row[k].type, row[k].arg) == ('OFFSET', -8*j)
                  for j, k in enumerate(regs, 1)), 'caller unwind rules')
    source = probe.get_section_by_name('.text').data()[site-base:site-base+5]
    check(source == call.bytes, 'linked helper displacement')
    print(f'inflate {site:#x} {call.bytes.hex()} PLT32 -4 inflate_fast {helper["st_value"]:#x}'
          f' resume {site+5:#x} CFA=rsp+160 rip,r15,r14,r13,r12,rbp,rbx=CFA-8..-56')


def verify(tmp, crate):
    prior = Path(__file__).resolve().parent.with_name('RE-002-node115-zlib-source-link')
    raw = (prior/'linked-comparison.json').read_bytes()
    check(digest(raw) == LINK, 'prior report')
    report = json.loads(raw)
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    check(digest(binary) == NODE, 'node digest')
    print('node', NODE, 'crate', CRATE)
    target = ELFFile(BytesIO(binary))
    probe = build(tmp, crate, report)
    base = report['text_base']
    ts = target.get_section_by_name('.text')
    pos = ts['sh_offset'] + base - ts['sh_addr']
    text = binary[pos:pos+report['byte_count']]
    check(digest(text) == report['text_sha256'], 'prior linked text')
    eh, hdr = (target.get_section_by_name(n) for n in ('.eh_frame', '.eh_frame_hdr'))
    h, cie = hdr['sh_addr'], eh['sh_addr']
    table, data = hdr.data(), eh.data()
    with open('work/index/node-115-fde.tsv') as f:
        index = {int(x['start_va'], 16): x for x in csv.DictReader(f, delimiter='\t')
                 if 0x6300bb0 <= int(x['start_va'], 16) < 0x630c580}
    peer = index[0x6300bb0]
    prev = int(peer['fde_va'], 16)
    slot = 12 + 8*int(peer['unwind_index'])
    check(table[:4] == bytes.fromhex('011b033b') and
          unpack_from('<ii', table, slot) == (0x6300bb0-h, prev-h), 'preceding header')
    length, back, pc, span = unpack_from('<IIiI', data, prev-cie)
    check(prev+8+pc == 0x6300bb0 and prev+8+pc+span <= base and prev+4-back == cie,
          'preceding function')
    first = prev+4+length
    sec = probe.get_section_by_name('.eh_frame')
    buf = sec.data()
    ph = probe.get_section_by_name('.eh_frame_hdr')
    frames = [x for x in CallFrameInfo(BytesIO(buf), len(buf), sec['sh_addr'],
              probe.get_dwarf_info().structs, for_eh_frame=True).get_entries() if isinstance(x, FDE)]
    check(len(frames) == 35 and buf[:frames[0].offset] == data[:frames[0].offset], 'CIE')
    placed = entries = objects = b''
    print('symbol pc fde object_PC32+0_offset placed_frame_hex')
    for j, (f, r) in enumerate(zip(frames, report['records'], strict=True)):
        name = r['symbol']
        sym, = probe.get_section_by_name('.symtab').get_symbol_by_name(name)
        addr, size = sym['st_value'], sym['st_size']
        check((addr, size) == (r['start'], r['length']) ==
              (f['initial_location'], f['address_range']), name)
        raw, offset = source_record(tmp, r)
        objects += raw
        linked = buf[f.offset:f.offset+len(raw)]
        check(linked[:4]+linked[12:] == raw[:4]+raw[12:], 'CFI payload')
        at = first+len(placed)
        check((at, addr+size) == tuple(int(index[addr][k], 16) for k in ('fde_va','end_va')), 'index')
        record = raw[:4]+pack('<Ii', at+4-cie, addr-at-8)+raw[12:]
        placed += record
        entries += pack('<ii', addr-h, at-h)
        check(unpack_from('<ii', ph.data(), 12+j*8) ==
              (addr-ph['sh_addr'], sec['sh_addr']+f.offset-ph['sh_addr']), 'probe lookup')
        print(name, hex(addr), hex(at), hex(offset), record.hex())
    actual = data[first-cie:first-cie+len(placed)]
    lookup = table[slot+8:slot+8+len(entries)]
    def compare(frame_bytes, header_bytes):
        check(not delta(placed, frame_bytes), 'saved-register')
        check(not delta(entries, header_bytes), 'lookup-fde')

    compare(actual, lookup)
    print(f'frames {first:#x} bytes={len(actual)} object_diff={delta(objects,actual)}'
          f' probe_diff={delta(buf[frames[0].offset:-4],actual)} placed_diff=0', digest(placed))
    print(f'lookup {h+slot+8:#x} bytes={len(entries)} probe_diff={delta(ph.data()[12:],lookup)}'
          ' placed_diff=0', digest(entries))
    edge(probe, frames, text, base)
    check(actual[20:22] == bytes.fromhex('8f02'), 'DW_CFA_offset r15, 2')
    for label, observed, pos in [('saved-register', actual, 21), ('lookup-fde', lookup, 4)]:
        bad = bytearray(observed)
        bad[pos] ^= 1
        try:
            if label == 'saved-register':
                compare(bad, lookup)
            else:
                compare(actual, bad)
        except ValueError as error:
            check(str(error) == label, 'unexpected rejection')
        else:
            raise ValueError('accepted corrupt '+label)
        print(label, 'one-bit corruption rejected at', hex(pos))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        verify(Path(tmp), Path(sys.argv[1]).read_bytes())
