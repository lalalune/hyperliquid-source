"""MIT. Run from repository root. No linking or execution of either ELF."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RSP

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA = 0x3efb050
END = 0x3f0dfaf
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
if not __debug__:
    raise RuntimeError('requires assertions')


def dump(ins):
    print(f'{ins.address:08x} {ins.bytes.hex():24} {ins.mnemonic} {ins.op_str}'.rstrip())


def target():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == SHA

        def read(pos, size):
            f.seek(pos)
            return f.read(size)

        # .eh_frame PC-relative sdata4 start and length, prior owner packet CIE.
        pos = 0x1271c44
        fde = read(pos, 16)
        length, delta, pc, size = struct.unpack('<IIiI', fde)
        assert length == 104 and pos + 4 - delta == 0x103d604
        assert pos + 8 + pc == VA and size == END - VA
        body = read(VA - 0x1000, size)
        print('RE-010 #3919 node115', SHA, 'Capstone', cs.__version__)
        print('FDE header', fde.hex(), hex(VA), hex(END), size, hashlib.sha256(body).hexdigest())
        # .rela.dyn, .dynsym[7], .dynstr
        got, info, addend = struct.unpack('<QQq', read(0x1639b0, 24))
        assert (info, addend) == ((7 << 32) | 6, 0)
        name, = struct.unpack('<I', read(0x340 + 7 * 24, 4))
        assert read(0x3af0 + name, 7) == b'memcpy\0'
        print('GLOB_DAT memcpy', hex(got))
        rows = {i.address: i for i in decoder.disasm(body, VA)}
        assert len(rows) == 15374 and sum(i.size for i in rows.values()) == size
        for addr, text in [(0x3f03266, b'staking'), (0x3f0ad39, b'hyper_evm')]:
            i = rows[addr]
            ptr = addr + i.size + i.disp
            assert i.mnemonic == 'lea' and 'rip' in i.op_str and read(ptr, len(text)) == text
            print(hex(addr), hex(ptr), text)
        for addr in [0x3f0ae51, 0x3f0bf32]:
            i = rows[addr]
            assert 'rip' in i.op_str and addr + i.size + i.disp == got
        for lo, hi in [(VA, 0x3efb0b4), (0x3efd51c, 0x3efd62a), (0x3f03258, 0x3f03281),
                       (0x3f0ad2b, 0x3f0ad54), (0x3f0ae3c, 0x3f0ae57),
                       (0x3f0bf23, 0x3f0bf39), (0x3f0c165, 0x3f0c17b),
                       (0x3f0c4f2, 0x3f0c504), (0x3f0d2cf, 0x3f0d33a)]:
            for a, i in rows.items():
                if lo <= a < hi:
                    dump(i)
        return rows


def placement(rows):
    small, large = 0x940, 0x14f8
    lo, hi = 0x938, 0x25e0
    assert large - small == 3000 and hi - large == 4328
    refs = [i for i in rows.values() for op in i.operands
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP]
    assert any(i.disp == lo - 8 and 'qword ptr' in i.op_str for i in refs)
    assert any(i.disp == hi and i.mnemonic == 'movaps' for i in refs)
    for i in refs:
        if i.disp in (lo - 8, hi):
            dump(i)
    window = [i for i in refs if lo <= i.disp < hi]
    assert all(i.disp_size == 4 and i.disp >= small and
               all(not op.mem.index for op in i.operands if op.type == X86_OP_MEM)
               for i in window)
    aligned = [i for i in window if i.mnemonic == 'movaps']
    assert len(aligned) == 21 and all(i.disp % 16 == 0 and i.disp < large for i in aligned)
    # Enumerate both orders, retaining both widths and the outside neighbors.
    layouts = [(s, l) for s in range(lo, hi - 3000 + 1, 8) if s % 16 == 0
               for l in range(lo, hi - 4328 + 1, 8) if s + 3000 <= l or l + 4328 <= s]
    print('possible (small,large)', [(hex(s), hex(l)) for s, l in layouts])
    assert sorted(layouts) == [(small, large), (0x1a20, lo)]
    print('tight reversal at 0x940 puts small at', hex(small + 4328),
          'misaligned sites', sum((i.disp + 4328) % 16 != 0 for i in aligned))
    for start, stop, alt, count in [(small, large, 0x1a20, 470), (large, hi, lo, 678)]:
        group = [i for i in window if start <= i.disp < stop]
        changes = [sum(a != b for a, b in zip(struct.pack('<i', i.disp),
                                               struct.pack('<i', i.disp + alt - start)))
                   for i in group]
        print(hex(start), '->', hex(alt), 'disp32 sites', len(group), 'predicted bytes', sum(changes))
        assert len(group) == count and set(changes) == {2}


def section(obj):
    # ELF64 little-endian relocatable object emitted by rustc.
    shoff, = struct.unpack_from('<Q', obj, 40)
    stride, count, names = struct.unpack_from('<HHH', obj, 58)

    def data(index):
        pos, length = struct.unpack_from('<QQ', obj, shoff + stride * index + 24)
        return obj[pos:pos + length]

    strings = data(names)
    for idx in range(count):
        name, = struct.unpack_from('<I', obj, shoff + stride * idx)
        if strings[name:].split(b'\0', 1)[0] == b'.text.snapshot':
            return data(idx)
    raise ValueError('missing snapshot')


def moves(seq, bases, bias):
    result = []
    for i in seq:
        if i.mnemonic not in ('movaps', 'movups'):
            continue
        store = i.operands[0].type == X86_OP_MEM
        mem = i.operands[0 if store else 1].mem
        assert not mem.index and i.operands[0].size == i.operands[1].size == 16
        base = i.reg_name(mem.base)
        lane = mem.disp - (bias if base == 'rsp' else 0)
        result.append((i.mnemonic, store, bases[base], lane,
                       i.reg_name(i.operands[1 if store else 0].reg)))
    return result


def compare(rows):
    def block(lo, hi):
        return moves([i for a, i in rows.items() if lo <= a < hi],
                     {'rax': 'external', 'rsp': 'scratch'}, 0x940)

    before = block(0x3efd555, 0x3efd5a8)
    after = block(0x3efd5cf, 0x3efd62a)
    cold = block(0x3f0d2df, 0x3f0d33a)
    assert len(before) == len(after) == 14 and cold == after
    rust = ['rustup', 'run', '1.95.0', 'rustc']
    print(subprocess.check_output(rust + ['-V'], text=True).strip())
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / 'probe.o'
        for mode in ('shared', 'exclusive'):
            cmd = rust + ['--crate-type=lib', '-O', '--emit=obj', '--target',
                          'x86_64-unknown-linux-gnu', '--cfg', mode, 'tail.rs']
            print(' '.join(cmd), '-o <temporary object>')
            subprocess.run(cmd + ['-o', out], cwd=HERE, check=True)
            body = section(out.read_bytes())
            print(mode, len(body), hashlib.sha256(body).hexdigest())
            code = list(decoder.disasm(body, 0))
            assert sum(i.size for i in code) == len(body)
            for i in code:
                dump(i)
            call, = [j for j, i in enumerate(code) if i.mnemonic == 'call']
            bases = dict(rsi='external', rbx='external', r14='external', rsp='scratch')
            if mode == 'exclusive':
                bases = dict(rsi='external', rsp='scratch')
            pre_bases = bases
            pre = moves(code[:call], pre_bases, 0)
            if mode == 'exclusive':
                bases = dict(rbx='external', rsp='scratch')
            post = moves(code[call + 1:], bases, 0)
            print(mode, 'moves', len(pre), len(post), 'phase equality', pre == before,
                  post == after, post == cold)
            if mode == 'shared':
                assert not pre and len(post) == 14 and post != after
            else:
                assert pre == before and post == after == cold
                damaged = bytearray(body)
                site = next(i for i in code if i.mnemonic == 'movaps')
                damaged[site.address + site.disp_offset] ^= 16
                changed = list(decoder.disasm(bytes(damaged), 0))
                assert len(changed) == len(code) and moves(changed[:call], pre_bases, 0) != before
                print('one-lane displacement corruption rejected')


if __name__ == '__main__':
    reader = target()
    placement(reader)
    compare(reader)
