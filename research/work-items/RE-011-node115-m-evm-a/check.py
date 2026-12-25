"""Static transfer equations for the two-mask post-put branch only."""
import hashlib
import itertools
import sys
from collections import Counter
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
MAX = (1 << 64) - 1
rows = [
    # name, caller site, store, extent, native mode reload and saved delta,
    # object mode reload, state, delta and batch stack offsets
    ('account', 0x3c29062, 0x3d49a60, 1925, 0x3d49fec, 96, 0x4bb, 120, 24, 16),
    ('code', 0x3c28d10, 0x3d48af0, 1916, 0x3d49068, 32, 0x49f, 112, 16, 8),
    ('slot', 0x3c28a6b, 0x3d49270, 2021, 0x3d4988b, 200, 0x54a, 232, 16, None),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode(data, base):
    ins = list(md.disasm(data, base))
    assert ins[-1].address + ins[-1].size == base + len(data)
    return {i.address: i for i in ins}


def objects():
    result = {}
    for path in sorted(Path(sys.argv[1]).glob('*.rcgu.o')):
        with path.open('rb') as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                if sym.name not in ('account', 'code', 'slot') and 'search_tree' not in sym.name:
                    continue
                section = elf.get_section(sym['st_shndx'])
                assert sym['st_value'] == 0 and sym['st_size'] == section.data_size
                rel = elf.get_section_by_name('.rela' + section.name)
                refs = {}
                for r in rel.iter_relocations():
                    assert r['r_addend'] == -4
                    refs[r['r_offset']] = (r['r_info_type'], syms.get_symbol(r['r_info_sym']).name)
                assert sym.name not in result
                result[sym.name] = section.data(), refs
    return result


def stack(n):
    return f'qword ptr [rsp + {hex(n) if n >= 10 else n}]'


def graph(ins, start, refs):
    # Keep only reachable decision blocks up to the first batch sink.
    todo = [start]
    blocks = {}
    while todo:
        pc = todo.pop()
        if pc in blocks:
            continue
        i = ins[pc]
        op, args = i.mnemonic, i.op_str.split(', ')
        fall = pc + i.size
        if op == 'call':
            if refs is None:
                if i.operands[0].type == X86_OP_IMM:
                    assert i.operands[0].imm == 0x3d5eba0
                    op = 'write'
                else:
                    assert 'rip' in i.op_str and fall + i.disp == 0x64e6f80
                    op = 'destroy'
            else:
                assert 'rip' in i.op_str
                kind, name = refs[pc + i.disp_offset]
                assert kind == 9
                op = {'ext_write': 'write', 'rocksdb_writebatch_destroy': 'destroy'}[name]
        else:
            if op.startswith('j'):
                todo.append(i.operands[0].imm)
            if op != 'jmp':
                todo.append(fall)
        blocks[pc] = op, args, fall
    return blocks


def effects(g, start, table, state, delta, batch, mode, tag, old, inc):
    # Symbolic names for pointers prevent aliases with concrete counter values.
    values = {f'byte ptr [{table} + 0x40]': mode, state: 0 if tag is None else 'cell',
              stack(delta): inc, batch: 'batch', f'qword ptr [{table} + 0x38]': 'owner',
              'qword ptr [rax + 0x40]': 'db'}
    fields = [tag, old]
    stores = []
    pc = start

    def read(s):
        if s.startswith('qword ptr [') and s.split('[')[1][:3] in ('r14', 'rdx'):
            reg = s.split('[')[1][:3]
            if values.get(reg) == 'cell':
                return fields[[f'qword ptr [{reg}]', f'qword ptr [{reg} + 8]'].index(s)]
        if s == 'eax':
            return values['rax'] & 0xffffffff
        return values[s] if s in values else int(s, 0)

    for _ in range(60):
        op, args, pc = g[pc]
        a = args[0]
        if op in ('write', 'destroy'):
            assert values['rdx' if op == 'write' else 'rdi'] == 'batch'
            if op == 'write':
                assert values['rsi'] == 'db'
            return op, tuple(fields), tuple(stores)
        if op.startswith('j'):
            if (op == 'jmp' or (op == 'je' and zero) or (op == 'jne' and not zero)
                    or (op == 'jae' and not carry) or (op == 'ja' and not carry and not zero)):
                pc = int(a, 16)
            continue
        b = args[1]
        if op == 'lea':
            assert a == 'rdi' and b.startswith('[rsp + ')
        elif op in ('mov', 'movzx', 'cmovae', 'cmovb'):
            if (op == 'cmovae' and carry) or (op == 'cmovb' and not carry):
                continue
            v = read(b)
            if a.startswith('qword ptr ['):
                reg = a.split('[')[1][:3]
                assert values[reg] == 'cell'
                index = [f'qword ptr [{reg}]', f'qword ptr [{reg} + 8]'].index(a)
                fields[index] = v
                stores.append((index, v))
            else:
                values['rax' if a == 'eax' else a] = v
        elif op == 'test':
            assert a == b
            zero, carry = read(a) == 0, False
        elif op == 'cmp':
            zero, carry = read(a) == read(b), read(a) < read(b)
        elif op == 'bt':
            carry = bool(read(a) & (1 << (read(b) % 32)))
        elif op == 'add':
            total = read(a) + read(b)
            values[a] = total & MAX
            carry, zero = total > MAX, values[a] == 0
        else:
            raise ValueError(op)
    raise ValueError('unexpected CFG')


def check():
    node = Path('artifacts/node/115/hl-node')
    with node.open('rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == SHA
        text = ELFFile(f).get_section_by_name('.text')
        base, blob = text['sh_addr'], text.data()

    def raw(va, size):
        return blob[va-base:va-base+size]

    with open('work/index/node-115-fde.tsv') as f:
        next(f)
        ends = {int(a, 16): int(b, 16) for a, b, *_ in map(str.split, f)}
    obj = objects()
    print('RE-011 #3918 node115', SHA)
    print('bash research/work-items/RE-011-node115-m-evm-a/replay.sh')
    for name, site, va, size, reload, delta, entry, state, saved, batch in rows:
        assert ends[va] == va + size
        parent = max(a for a in ends if a <= site)
        call = decode(raw(parent, ends[parent]-parent), parent)[site]
        assert call.mnemonic == 'call' and call.operands[0].imm == va
        native = raw(va, size)
        source, refs = obj[name]
        assert len(source) != size
        print(name, hex(site), call.bytes.hex(), '->', hex(va), hex(ends[va]), size, digest(native))
        print('STT_FUNC extent-mismatch', len(source), digest(source), 'relocations', len(refs))
        target = decode(native, va)
        rust = decode(source, 0)
        nt = (reload, 'r12' if name == 'slot' else 'r14',
              'r14' if name == 'slot' else stack(24), delta, 'r13')
        rs = (entry, 'r14', stack(state), saved, stack(batch) if batch else 'r13')
        graphs = []
        for ins, inputs, reloc in [(target, nt, None), (rust, rs, refs)]:
            g = graph(ins, inputs[0], reloc)
            graphs.append(g)
            print('decision', hex(inputs[0]), len(g), 'instructions',
                  ' '.join(f'{op}@{hex(pc)}' for pc, (op, _, _) in sorted(g.items())
                           if op in ('write', 'destroy', 'add', 'bt')))
            assert sum(op == 'cmovae' for op, _, _ in g.values()) == 2
        counts = Counter()
        cases = itertools.product(range(29), [None, 0, 1, 2], [0, 1, MAX-1, MAX], [0, 1, 2, MAX])
        for case in cases:
            left = effects(graphs[0], *nt, *case)
            right = effects(graphs[1], *rs, *case)
            assert left == right, (name, case, left, right)
            counts[left[0], len(left[2])] += 1
        print('equal sink and ordered stores', sum(counts.values()), sorted(counts.items()))
        for ins, inputs, reloc, original in [(target, nt, None, native), (rust, rs, refs, source)]:
            origin = min(ins)
            for literal, case in [(0x1fffe5, (0, 0, 0, 1)), (0x1fe00000, (26, 0, 0, 1))]:
                inst, = [i for i in ins.values() if i.op_str == f'ecx, {hex(literal)}']
                bad = bytearray(original)
                bad[inst.address-origin+inst.imm_offset+case[0]//8] ^= 1 << (case[0] % 8)
                changed = graph(decode(bytes(bad), origin), inputs[0], reloc)
                assert effects(changed, *inputs, *case) != effects(graphs[0], *nt, *case)
            bad = bytearray(original)
            for pc, (op, _, _) in graph(ins, inputs[0], reloc).items():
                if op == 'cmovae':
                    assert bad[pc-origin+2] == 0x43
                    bad[pc-origin+2] = 0x42
            changed = graph(decode(bytes(bad), origin), inputs[0], reloc)
            case = (28, 2, MAX, 1)
            assert effects(changed, *inputs, *case)[1][1] == 0
            assert effects(graphs[0], *nt, *case)[1][1] == MAX
        print('caught both mask flips and carry inversion in each image')
    typ, symbol = refs[193]
    assert typ == 4 and 'search_tree' in symbol and rust[192].mnemonic == 'call'
    assert target[va+192].mnemonic == 'call' and target[va+192].operands[0].imm == 0x35bfa90
    search, reloc = obj[symbol]
    assert reloc == {60: (9, 'memcmp')}
    assert ends[0x35bfa90] == 0x35bfc15 and len(search) == 389
    body = raw(0x35bfa90, 389)
    assert 0x35bfa90 + 64 + int.from_bytes(body[60:64], 'little', signed=True) == 0x64dfb50
    assert search[:60]+search[64:] == body[:60]+body[64:]
    print('slot+192 -> 0x35bfa90 prior search reproduced', digest(search),
          str(sum(a == b for a,b in zip(search,body)))+'/389 raw', '385/385 excluding GOTPCREL [60,64)')
    print('no new registered windows')


if __name__ == '__main__':
    assert __debug__
    check()
