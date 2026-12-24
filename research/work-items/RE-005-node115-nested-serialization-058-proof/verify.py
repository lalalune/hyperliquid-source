"""RE-005 #3907. Offline placement of the packed calendar size caller."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

PACKETS = Path(__file__).resolve().parents[1]
ROOT = PACKETS.parents[1]
SCALARS = PACKETS / 'RE-005-node115-bincode-fork-cross-cgu-reloc-placements'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLER = 0x4eca960
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def frame(elf, va, size):
    # These five FDEs use signed PC-relative initial_location and 32-bit range.
    hdr = elf.get_section_by_name('.eh_frame_hdr')
    data = hdr.data()
    check(data[:4] == bytes.fromhex('011b033b'), 'header encodings')
    base = hdr['sh_addr']
    lo, hi = 0, struct.unpack_from('<I', data, 8)[0]
    while lo < hi:
        mid = (lo + hi) // 2
        delta, ptr = struct.unpack_from('<ii', data, 12 + 8 * mid)
        if base + delta == va:
            break
        if base + delta < va:
            lo = mid + 1
        else:
            hi = mid
    else:
        raise ValueError('missing header entry')
    eh = elf.get_section_by_name('.eh_frame')
    addr = base + ptr
    pos = addr - eh['sh_addr']
    n, back, offset, length = struct.unpack_from('<IIiI', eh.data(), pos)
    check(n >= 12 and addr + 4 - back == 0xca6ed8, 'FDE/CIE')
    check((addr + 8 + offset, length) == (va, size), 'FDE extent')
    print(f'fde={addr:#x} start={va:#x} bytes={length}')


def calls(code, va):
    ins = list(MD.disasm(code, va))
    check(ins[-1].address + ins[-1].size == va + len(code), 'decode')
    starts = {i.address for i in ins}
    out = []
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts,
                  'branch boundary')
        if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM:
            out.append((i.address, i.operands[0].imm))
    return out


def locate(text, base, data):
    check(text.count(data) == 1, 'helper uniqueness')
    return base + text.index(data)


def anchors(elf, text, base):
    doc = json.loads((SCALARS / 'linked-comparison.json').read_text())
    check(doc['target']['sha256'] == SHA, 'scalar target')
    bundle = (SCALARS / 'linked-code.bin').read_bytes()
    result = {}
    # By-value writer specializations, excluding the &mut (QNt) variants.
    for role, token, size in [('compact', '17varint_encode_u64Nt', 180),
                              ('word32', '11EncoderImplNt', 119)]:
        row, = (w for w in doc['windows'] if token in w['symbol']
                and '10SizeWriter' in w['symbol'] and w['bytes'] == size)
        off = row['linked_offset']
        body = bundle[off:off+size]
        check(row['raw_equal'] and digest(body) == row['linked_sha256'], role)
        v = locate(text, base, body)
        frame(elf, v, size)
        print(role, row['symbol'], digest(body))
        result[role] = v
        try:
            locate(text, base, bytes([body[0] ^ 1]) + body[1:])
        except ValueError as err:
            check(str(err) == 'helper uniqueness', 'control reason')
            print(role, 'corrupt helper rejected')
        else:
            raise ValueError('corrupt helper accepted')
    for v, size, counts in [(0x5967f70, 302, [8, 0]), (0x5967290, 542, [2, 2])]:
        frame(elf, v, size)
        edges = calls(text[v-base:v-base+size], v)
        check([sum(d == x for _, d in edges) for x in result.values()] == counts,
              'peer xrefs')
        print('peer', ' '.join(f'{s:#x}->{d:#x}' for s,d in edges if d in result.values()))
    return result


def relocations(obj, symbol):
    sec = obj.get_section(symbol['st_shndx'])
    rela = obj.get_section_by_name('.rela' + sec.name)
    syms = obj.get_section(rela['sh_link'])
    return [(r['r_offset'], r['r_info_type'], r['r_addend'],
             syms.get_symbol(r['r_info_sym'])) for r in rela.iter_relocations()]


def compile_caller(tmp, destinations):
    source = tmp / 'write.rs'
    writer = PACKETS / 'RE-008-node115-consensus-signing-bindings/write.rs'
    adapter = PACKETS / 'RE-008-i3926-signing-admit-timer-115/packed_time_alt.rs'
    calendar = ROOT / 'src/node115-certificate-caller/src/packed_time.rs'
    source.write_bytes(writer.read_bytes() + b'\n' + adapter.read_bytes())
    (tmp / 'packed_time.rs').write_bytes(calendar.read_bytes())
    print('source hashes', digest(source.read_bytes()), digest(calendar.read_bytes()))
    obj = tmp / 'time.o'
    run('rustc', '+1.95.0', '--target=x86_64-unknown-linux-gnu', '--edition=2021',
        '-Copt-level=3', '-Coverflow-checks=yes', '--crate-name=cs_bincode_enc',
        '-Ccodegen-units=1', '-Cllvm-args=-inline-cold-callsite-threshold=90',
        '--crate-type=rlib', '-Crelocation-model=pie', '-Clto=off', '--emit=obj',
        '-o', obj, source)
    with obj.open('rb') as stream:
        unit = ELFFile(stream)
        wrapper, = (s for s in unit.get_section_by_name('.symtab').iter_symbols()
                    if 'time290_size' in s.name and s['st_info']['type'] == 'STT_FUNC')
        (off, kind, add, sym), = relocations(unit, wrapper)
        check((off, kind, add) == (1, 4, -4) and 'civil_encode_alt' in sym.name,
              'size wrapper')
        section = unit.get_section(sym['st_shndx'])
        raw = section.data()
        print('wrapper', wrapper.name, 'PLT32 +1 -4', sym.name)
        print('unlinked', raw.hex())
        fields = sorted(relocations(unit, sym))
        check(len(fields) == 2 and len(raw) == 290, 'caller shape')
        bindings = []
        for (off, typ, add, helper), role in zip(fields, destinations):
            check(typ == 4 and add == -4 and role in helper.name and
                  raw[off-1:off+4] == b'\xe8\0\0\0\0', 'PLT32 call')
            print('R_X86_64_PLT32', off, add, helper.name, hex(destinations[role]))
            bindings.append((helper.name, destinations[role]))
        return raw, section.name, bindings


def link(tmp, section, bindings):
    script = tmp / 'place.ld'
    script.write_text(''.join(f'{name} = {va:#x};\n' for name, va in bindings) +
                      f'SECTIONS {{ .text {CALLER:#x} : {{ *({section}) }} /DISCARD/ : {{ *(*) }} }}')
    run('ld', '-T', script, tmp / 'time.o', '-o', tmp / 'linked')
    with (tmp / 'linked').open('rb') as stream:
        code = ELFFile(stream).get_section_by_name('.text')
        check(code['sh_addr'] == CALLER, 'link base')
        return code.data()


def main():
    path = ROOT / 'artifacts/node/115/hl-node'
    check(digest(path.read_bytes()) == SHA, 'node digest')
    print(SHA, run('rustc', '+1.95.0', '-V'), run('ld', '-v'), 'capstone', cs.__version__)
    with path.open('rb') as stream, tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        elf = ELFFile(stream)
        sec = elf.get_section_by_name('.text')
        text, base = sec.data(), sec['sh_addr']
        dest = anchors(elf, text, base)
        tmp = Path(d)
        raw, section, bindings = compile_caller(tmp, dest)
        linked = link(tmp, section, bindings)
        print('linked', linked.hex())
        frame(elf, CALLER, len(raw))
        target = text[CALLER-base:CALLER-base+len(raw)]
        diff = [i for i, (a,b) in enumerate(zip(raw,target)) if a != b]
        check(diff == [187,188,189,216,217,218], 'raw differences')
        check(linked == target, 'link comparison')
        edges = calls(target, CALLER)
        check([d for _,d in edges] == list(dest.values()), 'caller edges')
        print('diff', diff, 'linked 290/290', digest(linked))
        for i, (name, _) in enumerate(bindings):
            wrong = bindings.copy()
            wrong[i] = (name, bindings[1-i][1])
            mutant = link(tmp, section, wrong)
            changes = [j for j,(a,b) in enumerate(zip(mutant,target)) if a != b]
            check(changes and all(1 <= j + CALLER - edges[i][0] <= 4 for j in changes),
                  'redirect control')
            print(hex(edges[i][0]), 'wrong helper rejected', changes)


if __name__ == '__main__':
    main()
