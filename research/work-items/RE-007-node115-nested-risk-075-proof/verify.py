"""Static comparison of the position-sensitive order predicate, node #115."""
import hashlib
import os
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 0x2427bc0
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
# offset, ELF type, Rust symbol fragment, node referent (after GOT), FDE length
FIELDS = [
    (0x59, 4, 'get_index_of', 0x26f5c10, 244),
    (0xd0, 9, 'reader8user_szi', 0x44895f0, 253),
    (0xf5, 9, 'grow_one', 0x43bbcd0, 100),
    (0x119, 2, 'anon.', 0x644ac08, 0),
    (0x125, 9, 'panic_bounds_check', 0x1680cbf, 61),
]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


class Image:
    def __init__(self, stream):
        self.elf = ELFFile(stream)
        self.sections = [s for s in self.elf.iter_sections() if s['sh_flags'] & 2]
        self.relative = {v: dest for v, kind, dest in struct.iter_unpack(
            '<QQq', self.elf.get_section_by_name('.rela.dyn').data()) if kind == 8}

    def at(self, va, n):
        for s in self.sections:
            i = va - s['sh_addr']
            if 0 <= i and i + n <= s.data_size and s['sh_type'] != 'SHT_NOBITS':
                self.elf.stream.seek(s['sh_offset'] + i)
                return self.elf.stream.read(n)
        raise ValueError('unmapped address')

    def location(self, va):
        length, line, col = struct.unpack('<QII', self.at(va + 8, 16))
        path = self.at(self.relative[va], length)
        require(path.endswith(b'/src/map.rs') and b'indexmap' in path, 'location path')
        return line, col

    def body(self, va, size):
        hdr = self.elf.get_section_by_name('.eh_frame_hdr')
        data = hdr.data()
        require(data[:4] == bytes([1, 27, 3, 59]), 'unwind encoding')
        count, = struct.unpack_from('<I', data, 8)
        base = hdr['sh_addr']
        entry, = [base + ptr for start, ptr in struct.iter_unpack(
            '<ii', data[12:12 + count * 8]) if base + start == va]
        length, cie, delta, extent = struct.unpack('<IIiI', self.at(entry, 16))
        require(length >= 12 and cie and entry + 8 + delta == va and extent == size,
                'FDE extent')
        return self.at(va, size)


def cfg(body, base):
    ins = {i.address: i for i in MD.disasm(body, base)}
    require(sum(i.size for i in ins.values()) == len(body), 'decode')
    seen, todo = {}, [base]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        i = seen[pc] = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM, 'indirect jump')
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret', 'ud2') and pc + i.size < base + len(body):
            todo.append(pc + i.size)
    return seen


def extract(out):
    matches = []
    for obj in out.glob('deps/probe-*risk_split*.o'):
        with obj.open('rb') as stream:
            elf = ELFFile(stream)
            for s in elf.iter_sections():
                if s.name.startswith('.text.') and '8call_mut17' in s.name:
                    rel = elf.get_section_by_name('.rela' + s.name)
                    sym = elf.get_section(rel['sh_link'])
                    rows = sorted((r['r_offset'], r['r_info_type'], r['r_addend'],
                                   sym.get_symbol(r['r_info_sym']).name)
                                  for r in rel.iter_relocations())
                    if any('reader8user_szi' in name for _, _, _, name in rows):
                        matches.append((s.data(), rows))
    result, = matches
    return result


def compare(src, rows, target, node, probe, verbose=False):
    require(len(src) == len(target) == 297 and len(rows) == 5, 'extent/count')
    ins = cfg(target, BASE)
    require(sum(i.size for i in ins.values()) == 297, 'unreachable bytes')
    mask = set()
    for (off, kind, add, name), (pos, typ, token, dest, size) in zip(rows, FIELDS):
        require((off, kind, add) == (pos, typ, -4) and token in name, 'relocation')
        mask.update(range(off, off + 4))
        i, = [i for i in ins.values() if i.address + i.size == BASE + off + 4]
        require(i.mnemonic == ('lea' if typ == 2 else 'call'), 'field instruction')
        if typ == 4:
            require(i.imm_size == 4, 'direct operand')
            addr = i.operands[0].imm
        else:
            require(i.disp_size == 4 and i.operands[-1].mem.base == cs.x86.X86_REG_RIP,
                    'RIP operand')
            addr = i.address + i.size + i.disp
        require((node.relative[addr] if typ == 9 else addr) == dest, 'referent')
        if verbose:
            sym, = probe.elf.get_section_by_name('.symtab').get_symbol_by_name(name)
            va, n = sym['st_value'], sym['st_size']
            print(f'+{off:03x} type={typ} add={add} {token} operand={addr:#x} dest={dest:#x}')
            if size:
                body = node.body(dest, size)
                equal = sum(x == y for x, y in zip(body, probe.at(va, n)))
                print(f'  helper node={size} probe={n} raw_equal_prefix_aligned={equal}')
            else:
                require(node.location(dest) == (762, 26) and probe.location(va) == (716, 26),
                        "bounds metadata")
                print('  indexmap/src/map.rs line,col node', node.location(dest),
                      'probe', probe.location(va))
    diff = [j for j in range(297) if src[j] != target[j]]
    require(set(diff) <= mask, 'non-relocation difference')
    if verbose:
        print('compiler hex', src.hex())
        print('raw equal', 297-len(diff), '/ 297, outside fields 277/277, differing offsets',
              ' '.join(f'{j:x}' for j in diff))


def run(out):
    version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    require('host: x86_64-unknown-linux-gnu' in version, 'host')
    print(version.splitlines()[0], 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    subprocess.run(['cargo', '+1.95.0', 'build', '--quiet', '--offline', '--locked',
                    '--release', '-j2', '--target-dir', out], cwd=HERE, check=True,
                   env=dict(os.environ, RUSTFLAGS='-C save-temps'))
    src, rows = extract(out / 'release')
    with NODE.open('rb') as stream, (out / 'release/probe').open('rb') as rebuilt:
        digest = hashlib.sha256(stream.read()).hexdigest()
        require(digest == SHA, 'target')
        print('node115', digest)
        node, probe = Image(stream), Image(rebuilt)
        outer = cfg(node.body(0x2346ea0, 1158), 0x2346ea0)
        calls = sorted(i.address for i in outer.values() if i.mnemonic == 'call'
                       and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == BASE)
        require(calls == [0x2346efb, 0x2346f3f], 'incoming edges')
        print('incoming', *map(hex, calls), 'predicate', hex(BASE))
        body = node.body(BASE, 297)
        compare(src, rows, body, node, probe, True)
        bad = bytearray(src)
        bad[0xd8] ^= 1  # setg -> setle
        wrong = list(rows)
        wrong[1] = (*rows[1][:3], rows[2][3])
        for label, data, reloc, reason in [
                ('signed condition', bad, rows, 'non-relocation difference'),
                ('reader replaced by grow_one', src, wrong, 'relocation')]:
            try:
                compare(data, reloc, body, node, probe)
            except ValueError as exc:
                require(str(exc) == reason, 'wrong rejection')
                print('rejected', label, '-', exc)
            else:
                raise ValueError('accepted corrupt input')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        run(Path(tmp))
