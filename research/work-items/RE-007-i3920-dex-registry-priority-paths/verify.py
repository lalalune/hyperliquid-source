"""RE-007 #3920. Priority row CFG comparison only. Unequal extents stay unmatched."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# FDE -> state offset, collector, selector, vector length offset in selector.
CASES = {0x543f7c0: (0x7c0, 0x5ba3380, 0x5b03ae0, 0x3ad0),
         0x54413e0: (0x1330, 0x5b8b260, 0x5b03a10, 0x4640)}
# Object field, target field, source symbol fragment, linked destination.
FIELDS = [
    (0x6b, 0x6b, 'support..Failure', 0x44e0810),
    (0x76, 0x76, '6select', None),
    (0x85, 0x85, '4best', 0x50eaf10),
    (0xe4, 0x127, 'support..Error', 0x5630000),
    (0x162, 0x15c, 'support..Error', 0x5630000),
    (0x176, 0x17c, '.rodata', 0x7d3212),
    (0x17d, 0x183, '.data.rel.ro', 0x648c5f8),
    (0x184, 0x18a, '.data.rel.ro', 0x648b990),
    (0x192, 0x198, 'unwrap_failed', 0x64df6a0),
    (0x1a4, 0x1aa, '_Unwind_Resume', 0x63f0a50),
    (0x1af, 0x1b5, 'support..Failure', 0x44e0810),
    (0x1b7, 0x1bd, '_Unwind_Resume', 0x63f0a50),
    (0x1bd, 0x1c3, 'panic_in_cleanup', 0x64df4c0),
]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def digest(b):
    return hashlib.sha256(b).hexdigest()


def decode(body):
    instructions = {i.address: i for i in MD.disasm(body, 0)}
    assert sum(i.size for i in instructions.values()) == len(body)
    return instructions


def relative(data, offset):
    return offset + 4 + struct.unpack_from('<i', data, offset)[0]


def check_data(elf, relas, node):
    """Check all three object constants and the data pointer relocations."""
    def read(name, va, length):
        section = node.get_section_by_name(name)
        off = va - section['sh_addr']
        assert 0 <= off <= section['sh_size'] - length
        node.stream.seek(section['sh_offset'] + off)
        return node.stream.read(length)

    def pointers(section):
        syms = elf.get_section_by_name('.symtab')
        for r in elf.get_section_by_name('.rela' + section).iter_relocations():
            assert r['r_info_type'] == 1 and r['r_addend'] == 0
            sym = syms.get_symbol(r['r_info_sym'])
            yield r['r_offset'], elf.get_section(sym['st_shndx']).name

    literal, vtable, loc = [r[3] for r in relas[5:8]]
    assert elf.get_section_by_name(literal).data() == read('.rodata', 0x7d3212, 43)
    assert elf.get_section_by_name(vtable).data() == read('.data.rel.ro', 0x648c5f8, 32)
    assert struct.unpack('<4Q', read('.data.rel.ro', 0x648c5f8, 32)) == (0, 112, 16, 0)
    drop, fmt = pointers(vtable)
    assert drop == (0, relas[0][3]) and fmt[0] == 24 and 'Failure$u20$as$u20$core..fmt..Debug' in fmt[1]
    assert elf.get_section_by_name(loc).data() == read('.data.rel.ro', 0x648b990, 24)
    assert struct.unpack('<QQII', read('.data.rel.ro', 0x648b990, 24)) == (0, 37, 11, 29)
    (off, path), = pointers(loc)
    assert off == 0 and elf.get_section_by_name(path).data()[:37] == read('.rodata', 0x434c18, 37)


def build(node):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-q', '--', '-Csave-temps']
    built = {}
    with tempfile.TemporaryDirectory() as out:
        print(' '.join(cmd))
        subprocess.run(cmd, check=True, cwd=HERE, env=dict(os.environ, CARGO_TARGET_DIR=out))
        for obj in Path(out, 'release/deps').glob('dex_priority-*.rcgu.o'):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            table = elf.get_section_by_name('.symtab')
            for sym in table.iter_symbols():
                if not sym.name.startswith('_ZN12dex_priority4next17h'):
                    continue
                section = elf.get_section(sym['st_shndx'])
                body = section.data()
                assert sym['st_info']['type'] == 'STT_FUNC'
                assert sym['st_value'] == 0 and sym['st_size'] == len(body) == 449
                prefix = struct.unpack_from('<I', body, 0x53)[0] - 16
                relas = []
                for r in elf.get_section_by_name('.rela' + section.name).iter_relocations():
                    ref = table.get_symbol(r['r_info_sym'])
                    name = ref.name or elf.get_section(ref['st_shndx']).name
                    relas.append((r['r_offset'], r['r_info_type'], r['r_addend'], name))
                selector = elf.get_section_by_name(relas[1][3]).data()
                assert decode(selector)[0x20].op_str == f'rsi, qword ptr [rcx + {prefix+0x3310:#x}]'
                check_data(elf, relas, node)
                assert prefix not in built
                built[prefix] = body, relas
    assert set(built) == {0x7c0, 0x1330}
    return built


def paths(body, refs):
    """Expand ordinary branches. Keep instructions in path order and calls opaque."""
    ins = decode(body)
    traces = []
    visited = set()

    def walk(pc, steps, pending=False):
        while True:
            assert len(steps) < 150
            i = ins[pc]
            visited.add(pc)
            pc += i.size
            if (i.mnemonic, i.op_str) == ('mov', 'bp, 0x196'):
                assert not pending
                pending = True
                continue
            if pending:
                if i.mnemonic == 'cmp' and i.op_str == 'word ptr [r14], 0x1a2':
                    steps += ('bp=0x196',)
                    pending = False
                else:
                    # Only commute the tag across the independent wire-ID calculation.
                    assert i.mnemonic in ('cmp', 'ja', 'jbe', 'mov', 'add', 'jmp')
                    assert 'bp' not in i.op_str and '[' not in i.op_str
            if i.mnemonic == 'jmp':
                pc = i.operands[0].imm
                continue
            if i.mnemonic.startswith('j'):
                yes, no = i.operands[0].imm, pc
                op = i.mnemonic
                if op == 'jbe':
                    op, yes, no = 'ja', no, yes
                walk(yes, steps + (op + '+',), pending)
                walk(no, steps + (op + '-',), pending)
                return
            if pc - 4 in refs:
                token = i.bytes[:-4].hex() + '@' + hex(refs[pc-4])
            else:
                token = i.bytes.hex()
            steps += (token,)
            if i.mnemonic in ('ret', 'ud2'):
                assert not pending
                traces.append(steps)
                return

    walk(0, ())
    assert visited == {pc for pc in ins if pc < (0x198 if len(body) == 449 else 0x19e)}
    return traces


def compare(start, src, relas, target, selector):
    sr, tr = {}, {}
    assert len(relas) == len(FIELDS)
    for (off, kind, add, symbol), (a, b, frag, addr) in zip(relas, FIELDS):
        assert off == a and frag in symbol and add == -4
        assert kind == (2 if frag.startswith('.') else 9 if frag in ('unwrap_failed','panic_in_cleanup') else 4)
        assert src[a:a+4] == bytes(4)
        dest = addr or selector
        assert start + relative(target, b) == dest
        sr[a] = tr[b] = dest
    left, right = paths(src, sr), paths(target, tr)
    assert left == right
    # Cleanup instructions are outside ordinary paths. Compare the suffix linearly,
    # including both resume edges and the cleanup-termination call.
    def cleanup(body, off, refs):
        return [(i.bytes[:-4].hex(), refs[pc+i.size-4]) if i.mnemonic == 'call'
                else (i.bytes.hex(), None)
                for pc, i in decode(body).items() if pc >= off]

    assert cleanup(src, 0x198, sr) == cleanup(target, 0x19e, tr)
    return len(left), digest(json.dumps(left, sort_keys=True).encode())


def main():
    if not __debug__:
        raise RuntimeError('Assertions required')
    binary = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    assert digest(binary) == SHA
    print(HERE.name, SHA, capstone.__version__, elftools.__version__)
    fdes = {f['start']: f['end'] for f in fde_extents.eh_frame_records(binary)[1]}
    elf = ELFFile(io.BytesIO(binary))
    text = elf.get_section_by_name('.text')
    delta = text['sh_addr'] - text['sh_offset']

    def code(start):
        return binary[start-delta:fdes[start]-delta]

    addends = {a: v for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()) if t == 8}
    assert addends[0x648b990] == 0x434c18
    for slot, callee in [(0x648c5f8, 0x44e0810), (0x648c610, 0x46ef6d0),
                         (0x64df6a0, 0x1680c30), (0x64df4c0, 0x1680cab)]:
        assert addends[slot] == callee and callee in fdes
    assert {0x5630000, 0x50eaf10} <= fdes.keys()
    plt = elf.get_section_by_name('.plt')
    off = 0x63f0a50 - plt['sh_addr']
    assert plt.data()[off:off+2] == b'\xff\x25'
    assert relative(plt.data(), off+2) + plt['sh_addr'] == 0x64ee178
    slot, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset'] == 0x64ee178]
    assert elf.get_section_by_name('.dynsym').get_symbol(slot['r_info_sym']).name == '_Unwind_Resume'
    print(subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
    built = build(elf)
    assert built == build(elf)
    print('Identical functions and relocation lists from two clean builds')
    for start, (prefix, caller, selector, length) in CASES.items():
        target = code(start)
        assert len(target) == 455
        calls = [pc for pc,i in decode(code(caller)).items()
                 if i.mnemonic == 'call' and i.bytes[0] == 0xe8 and relative(code(caller), pc+1) == start-caller]
        print(hex(start), [hex(caller+x) for x in calls])
        assert calls == [0x22, 0xd6]
        assert len(code(selector)) == 198
        assert decode(code(selector))[0x20].op_str == f'r14, qword ptr [rsi + {length:#x}]'
        src, relas = built[prefix]
        count, signature = compare(start, src, relas, target, selector)
        assert count == 13
        print('UNMATCHED source', len(src), digest(src), 'target', len(target), digest(target))
        print('RELA', [(hex(a), hex(b), hex(addr or selector)) for a, b, _, addr in FIELDS])
        print(count, 'normal paths agree', signature, '13 pinned fields', hex(selector))
        # A switched selector, each other destination, size guard and limit bit must fail.
        for off in [b for _, b, _, _ in FIELDS] + [0x2c, 0xf0]:
            altered = bytearray(target)
            altered[off] ^= 1
            if off == 0x76:
                twin = 0x5b03ae0 if selector == 0x5b03a10 else 0x5b03a10
                struct.pack_into('<i', altered, off, twin - (start + off + 4))
            try:
                compare(start, src, relas, bytes(altered), selector)
            except AssertionError:
                continue
            raise AssertionError(f'accepted corrupt offset {off:#x}')
        print('15/15 mutations rejected')


if __name__ == '__main__':
    main()
