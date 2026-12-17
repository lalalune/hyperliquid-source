"""Offline RE-002 comparison. Run from repository root with a crate cache argument."""
import hashlib
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
CACHE = Path(sys.argv[1])
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PINS = {
    'percent-encoding-2.3.2': '9b4f627cb1b25917193a259e49bdad08f671f8d9708acfd5fe0a8c1455d87220',
    'url-2.5.4': '32f8b686cadd1473f4bd0117a5d28d36b1ade384ea9b5069a1c40aefed7fda60',
    'form_urlencoded-1.2.1': 'e13624c2627564efccf4934284bdd98cbaa14e79b0b5a141218e507b3a823456',
    'form_urlencoded-1.2.2': 'cb4cb245038516f5f85277875cdaa4f7d2c9a0fa0468de06ed190163b1581fcf',
}
RUST = ['rustc', '+1.95.0', '--edition=2018', '--cfg', 'feature="alloc"',
        '--cfg', 'feature="std"', '-Copt-level=3', '-Ccodegen-units=1']
SITES = [
    (0x17094b0, 0xcc91ec, 0x47e73f, 0x640c210, [(0x17480e0, 0x17491f6)]),
    (0x27400b0, 0xd515b8, 0x5f6649, 0x643a948,
     [(0x2ae7fd0, 0x2ae8a30), (0x2cb37d0, 0x2cb4240)]),
]
MESSAGE = b'url::form_urlencoded::Serializer finished'
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def source(name, file='lib.rs'):
    path = CACHE / (name + '.crate')
    require(sha(path.read_bytes()) == PINS[name], name)
    with tarfile.open(path) as archive:
        return archive.extractfile(name + '/src/' + file).read()


def compile_pair(tmp, name):
    lib = source(name)
    require(lib.splitlines()[360].index(b'expect(') == 9 and MESSAGE in lib.splitlines()[360]
            and lib.splitlines()[223].index(b'panic!') == 12, 'form coordinates')
    (tmp / 'joint.rs').write_bytes(lib + (HERE / 'probe.rs').read_bytes())
    subprocess.run(RUST + ['--crate-type=bin', '--emit=obj', 'joint.rs', '--extern',
                            'percent_encoding=libpercent_encoding.rlib'], cwd=tmp, check=True)
    with (tmp / 'joint.o').open('rb') as obj:
        elf = ELFFile(obj)
        body = elf.get_section_by_name('.text.pair').data()
        rel = elf.get_section_by_name('.rela.text.pair')
        syms = elf.get_section(rel['sh_link'])
        records = []
        for r in rel.iter_relocations():
            sym = syms.get_symbol(r['r_info_sym'])
            label = sym.name or elf.get_section(sym['st_shndx']).name
            records.append((r['r_offset'], r['r_info_type'], r['r_addend'], label))
        helper = next(s for s in elf.iter_sections() if s.name.startswith('.text.')
                      and '14append_encoded' in s.name)
        print(name, 'pair', len(body), sha(body), 'append_encoded', helper.data_size)
        require(len(body) == 299 and len(records) == 9, 'object shape')
        for record, (offset, kind, tag) in zip(records, [
                (127, 4, '14append_encoded'), (182, 4, '14append_encoded'),
                (207, 2, '.rodata.'), (214, 2, '.data.rel.ro.'), (225, 9, 'expect_failed'),
                (232, 2, '.data.rel.ro.'), (238, 9, 'unwrap_failed'),
                (254, 4, 'do_reserve_and_handle'), (281, 4, 'do_reserve_and_handle')]):
            require(record[:3] == (offset, kind, -4) and tag in record[3], str(record))
        return body, [r[0] for r in records]


def compare(raw, target, start, offsets, bindings):
    linked = bytearray(raw)
    for offset, addr in zip(offsets, bindings, strict=True):
        struct.pack_into('<i', linked, offset, addr - (start + offset + 4))
    require(linked == target, 'linked mismatch')


def check_cfg(body, start):
    ins = {i.address: i for i in MD.disasm(body, start)}
    require(sum(i.size for i in ins.values()) == len(body), 'decode')
    pending, seen = [start], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.mnemonic.startswith('j'):
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret') and pc-start not in (0xdf, 0xec):
            pending.append(pc + i.size)
    require(seen == set(ins), 'unreached instructions')
    return len(seen)


def main():
    node = Path('artifacts/node/115/hl-node').read_bytes()
    require(sha(node) == SHA, 'node digest')
    print('RE-002 #115', SHA)
    print(subprocess.check_output(RUST[:2] + ['-V'], text=True).strip())
    require(source('url-2.5.4').splitlines()[3167].index(b'unwrap()') == 31, 'URL coordinate')
    with tempfile.TemporaryDirectory(dir='work') as d:
        tmp = Path(d)
        (tmp / 'ascii_set.rs').write_bytes(source('percent-encoding-2.3.2', 'ascii_set.rs'))
        (tmp / 'percent_encoding.rs').write_bytes(source('percent-encoding-2.3.2'))
        subprocess.run(RUST + ['--crate-type=rlib', 'percent_encoding.rs'], cwd=tmp, check=True)
        raw, offsets = compile_pair(tmp, 'form_urlencoded-1.2.1')
        require((raw, offsets) == compile_pair(tmp, 'form_urlencoded-1.2.2'), 'version difference')
    print('object rel32 offsets', offsets)
    rela = {v: a for v, t, a in struct.iter_unpack('<QQq', node[0x6be8:0x16a8b0]) if t == 8}
    require({v for v, a in rela.items() if a == 0x43cd88} ==
            {0x640c210, 0x643a948, 0x64c7ed8}, "path relocations")
    require(struct.unpack_from("<QII", node, 0x64c7ed8-8192+8) == (64, 224, 13), "suffix")
    require(sha(node[0x176fca0:0x176feb0]) ==
            "b6a7fca1b1041b9a18e7c812804a9482b5bbe50ca1db4ff57634852fead7f241", "helper")
    print("form locations 361:10 x2, 224:13 x1, registered encoder 528 bytes")
    for slot, addr in [(0x64df770, 0x1680bd0), (0x64df830, 0x1680c10)]:
        require(rela[slot] == addr, 'panic slot')
    for start, fde, msg, loc, callers in SITES:
        _, back, delta, size = struct.unpack_from('<IIiI', node, fde)
        cie = fde + 4 - back
        require(cie == 0xca6ed8 and node[cie+8:cie+17] == b'\x01zR\0\x01\x78\x10\x01\x1b'
                and fde + 8 + delta == start and size == len(raw), 'pcrel sdata4 FDE')
        body = node[start-4096:start-4096+size]
        require(node[msg:msg+len(MESSAGE)] == MESSAGE, 'message')
        for at, crate, line, col in [(loc, 'form_urlencoded', 361, 10),
                                     (0x64c76a8, 'url', 3168, 32)]:
            path = f'/home/ubuntu/hl/code_Mainnet/z_vendor/{crate}/src/lib.rs'.encode()
            require(node[rela[at]:rela[at]+len(path)] == path and
                    struct.unpack_from('<QII', node, at-8192+8) == (len(path), line, col), crate)
        bindings = [0x1770ca0]*2 + [msg, loc, 0x64df770, 0x64c76a8, 0x64df830] + [0x1770f30]*2
        compare(raw, body, start, offsets, bindings)
        print(hex(start), sha(body), check_cfg(body, start), 'instructions, 299/299 bound')
        print('bindings', *map(hex, bindings))
        for entry, call in callers:
            i = next(i for i in MD.disasm(node[entry-4096:call-4096+5], entry) if i.address == call)
            require(i.mnemonic == 'call' and i.operands[0].imm == start, 'caller')
            print(hex(entry), hex(call), 'calls', hex(start))
        for off in (0x66, offsets[0]):
            bad = bytearray(body)
            bad[off] ^= 1
            try:
                compare(raw, bad, start, offsets, bindings)
            except ValueError as exc:
                print('rejected XOR 1 at', hex(start+off), exc)
            else:
                raise AssertionError('accepted corruption')


if __name__ == '__main__':
    main()
