"""Static #115 history retention checks. All addresses are ELF VAs."""
import json
import runpy
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / 'RE-009-node115-abci-history-split-off/record.py'))
plain = runpy.run_path(str(HERE.parent/'RE-009-node115-abci-history-bulk/verify.py'))['plain_frame']
unwind = runpy.run_path(str(HERE.parent/'RE-009-node115-abci-history-entry-cleanup/verify.py'))['unwind']
r, conv = prior['base'], prior['conv']
require = r.require
OUTER, INNER = 0x2D23610, 0x2D25620
TREE, DROP, DYING = 0x239A3D0, 0x24738F0, 0x2444FA0
# map, guard, inline tree calls, reverse helper, absent exit, split site, split, tree drop, replacement
SITES = [
    (0x400, 0x2D25C57, 5, 0x2666C80, 0x2D262AC, 0x2D261DD, 0x2DD1B80, 0x2D26200, 0x2D26292),
    (0x3E0, 0x2D269EC, 4, 0x2666CD0, 0x2D2701C, 0x2D26F21, 0x2DD0B50, 0x2D26F46, 0x2D2700A),
]
# map, marker guard, skip, split site, split, release loop, replacement
MARKS = [
    (0x3E0, 0x2D2454F, 0x2D24DC1, 0x2D24598, 0x2DD0B50, 0x2D24D96, 0x2D24DA6),
    (0x400, 0x2D24DC1, 0x2D24ED1, 0x2D24E00, 0x2DD1B80, 0x2D24EA6, 0x2D24EB6),
]


def one(seq):
    x, = seq
    return x


def build(t, folder, units, source):
    r.build(source, folder, ['-Clto=thin', f'-Ccodegen-units={units}', '--target=x86_64-unknown-linux-gnu'])
    funcs = list(r.functions(folder, ''))
    parent = one(u for u in funcs if '13retain_latest17' in u[1])
    advance = one(u for u in funcs if '7advance17' in u[1])
    def follow(edge):
        return one(u for u in funcs if u[1] == edge[1].removeprefix('.text.'))
    steps = [e for e in parent[3] if '9next_back17' in e[1]]
    step = follow(steps[0])
    split = follow(parent[3][-4])
    drop = follow(parent[3][-3])
    tree = follow(step[3][0])
    require(len({e[1] for e in steps}) == 1 and advance[3][0][1] == parent[3][-4][1], 'callers')
    require('9split_off17h' in split[1] and '4drop17h' in drop[1] and '10dying_next' in drop[3][0][1], 'roles')
    require('btree..map..Iter' in tree[1] and '9next_back17h' in tree[1], 'reverse tree')
    return parent, advance, steps, step, split, drop, tree


def helper(t, folder, va, u):
    obj, name, b, fields = u
    original = t.body(va)
    rel = [f for f, _, _ in fields]
    metric = r.compare(b, original, rel)
    require(metric['relocation_qualified'], hex(va))
    unit = (obj, name, b, [(f, ref, (ref, val) if ref.startswith('anon.') and not idx else (idx, val))
                           for f, ref, (idx, val) in fields])
    links = conv.bind(t, r.imports(t), r.globs(t), folder, va, original, unit)
    for link, field in zip(links, rel, strict=True):
        pos = field['offset']
        delta = int.from_bytes(original[pos:pos+4], 'little', signed=True)
        require(delta == int(link['effective_va'], 16) + field['addend'] - va - pos, 'placement')
        require(va+pos+4+(delta ^ 1) != int(link['effective_va'], 16), 'displacement mutation')
    size = {0x2DD0B50: 60, 0x2DD1B80: 60, TREE: 16, DYING: 20}.get(va, 0)
    frame = unwind(t, va, obj, name, size) if size else plain(t, va, obj, name)
    print(hex(va), 'frame and', size, 'LSDA bytes agree')
    print(hex(va), len(b), 'bytes', metric['raw_equal_bytes'], 'raw', len(fields), 'RELA')
    return dict(unwind=frame, fde=t.fdes[va], target_sha256=r.sha(original), symbol=conv.stable(name),
                object_hex=b.hex(), relocations=rel, links=links, comparison=metric)


def compare(t, folder, units, source):
    conv.OUT = folder.parent
    conv.CODE.update({0x237BED0: (prior['VEC_FROM_ITER'],), 0x231E050: ('21do_reserve_and_handle17h',),
                      TREE: ('9next_back17h',), 0x2E020B0: ('drop_in_place$LT$history..l1_map..L1Map',),
                      0x2DD7D70: ('drop_in_place$LT$history..l1_map..L1Map',)})
    conv.DIFFERS[TREE] = '709-byte helper'
    parent, advance, steps, step, split, drop, tree = build(t, folder, units, source)
    site = SITES[units == 6]
    require(len(steps) == 50, 'rank')
    helpers = {hex(va): helper(t, folder, va, u)
               for va, u in [(site[3], step), (site[6], split), (DROP, drop)]}
    return helpers, parent, advance, steps, tree


def direct(ins, dest):
    return ins.mnemonic == 'call' and ins.op_str == hex(dest)


def calls(t, va):
    code = t.body(va)
    return {i.address: i for i in t.disassemble(va, code)}


def at(ins, va, n):
    out = []
    for _ in range(n):
        i = ins[va]
        out.append(i.mnemonic + ' ' + i.op_str)
        va += i.size
    return out


def marker(ins, site):
    off, guard, skip, call, split, loop, put = site
    flag = '[r13]' if off == 0x3e0 else '[r13 + 0x10]'
    want = [f'cmp byte ptr {flag}, 0']
    if off == 0x3e0:
        want.append('movabs r15, 0x8000000000000000')
    want += [f'je {skip:#x}', f'mov rax, qword ptr [r13 + {8 if off == 0x3e0 else hex(24)}]',
             'inc rax', 'mov rcx, 0xffffffffffffffff', 'cmovne rcx, rax',
             'mov qword ptr [rsp + 0x120], rcx', f'lea rbx, [r13 + {off:#x}]',
             'lea rdi, [rsp + 0xc0]', 'lea rdx, [rsp + 0x120]', 'mov rsi, rbx',
             f'call {split:#x}', 'mov rax, qword ptr [rbx]', 'cmp rax, r15']
    require(at(ins, guard, len(want)) == want and direct(ins[call], split), hex(guard))
    require(at(ins, loop, 3) == [f'call {DYING:#x}', 'cmp qword ptr [rsp + 0x150], 0',
                                  f'jne {loop-6:#x}'], 'prefix tree')
    require(at(ins, put, 4) == ['movdqu xmm0, xmmword ptr [rsp + 0xc0]',
                                'movdqu xmm1, xmmword ptr [rsp + 0xd0]',
                                'movdqu xmmword ptr [rbx + 0x10], xmm1',
                                'movdqu xmmword ptr [rbx], xmm0'], 'suffix')
    return dict(offset=hex(off), guard=hex(guard), check=want, tree_loop=hex(loop), put=hex(put))


def rank(ins, site):
    off, guard, count, reverse, absent, call, split, drop, put = site
    skip = 0x2D27021 if off == 0x3e0 else absent
    require(at(ins, guard, 3) == [f'mov rdx, qword ptr [r13 + {off+24:#x}]',
                                  'cmp rdx, 0x33', f'jb {skip:#x}'], 'length')
    region = [v for k, v in ins.items() if guard <= k < call]
    steps = [i for i in region if i.mnemonic == 'call']
    require([i.op_str for i in steps] == [hex(TREE)]*count+[hex(reverse)]*(50-count), 'rank')
    for j, i in enumerate(steps):
        require(at(ins, i.address-3, 4) == ['mov rdi, rsp', 'call '+i.op_str,
                                           'test rax, rax', f'je {absent:#x}'], 'iterator exit')
        if j < count:
            start = guard if j == 0 else steps[j-1].address+14
            prefix = [v for v in region if start <= v.address < i.address]
            require(sum(v.mnemonic == 'add' and v.op_str.endswith(', -0x28')
                        for v in prefix) == 1, 'ring stride')
            branch = one(v for v in prefix if v.mnemonic == 'jne' and v.op_str == hex(i.address-3))
            require(at(ins, branch.address-4, 1) == ['cmp ' + ('r8' if j == 0 else 'dword ptr [rsp]') + ', 2'],
                    'iterator tag')
            require(any(v.mnemonic == 'jmp' and v.op_str == hex(i.address+5) for v in prefix), 'ring join')
        elif j > count:
            require(i.address-steps[j-1].address == 17, 'step width')
    source = 'rbx' if off == 0x3e0 else 'qword ptr [rsp + 0x70]'
    require(at(ins, steps[-1].address+14, 6) == [
        'mov rax, qword ptr [rax]', 'mov qword ptr [rsp + 0x90], rax',
        'mov rdi, rsp', 'lea rdx, [rsp + 0x90]', 'mov rsi, '+source, f'call {split:#x}'], 'key')
    require(direct(ins[call], split) and direct(ins[drop], DROP), 'calls')
    require(at(ins, drop-7, 3) == [f'lea rdi, [r13 + {off+8:#x}]', f'call {DROP:#x}',
                                   f'jmp {put:#x}'], 'drop')
    dst = 'r14' if off == 0x3e0 else 'rax'
    moves = ['movups xmm0, xmmword ptr [rsp]', 'movups xmm1, xmmword ptr [rsp + 0x10]']
    if dst == 'rax':
        moves.append('mov rax, qword ptr [rsp + 0x70]')
    moves += [f'movups xmmword ptr [{dst} + 0x10], xmm1', f'movups xmmword ptr [{dst}], xmm0']
    require(at(ins, put, len(moves)) == moves, 'replacement')
    return [i.address for i in steps]


def prefix_free(t, ins, va, offset, put):
    seq = at(ins, va, 7)
    require(seq[:6] == ['test rax, rax', f'je {put:#x}', f'mov rdi, qword ptr [r13 + {offset+8:#x}]',
                         'shl rax, 3', 'lea rsi, [rax + rax*4]', 'xor edx, edx'], 'ring layout')
    inst = list(v for k,v in ins.items() if k>=va)[6]
    got = inst.address + inst.size + inst.disp
    require(inst.mnemonic == 'call' and got == 0x64DF4A0 and conv.GOT[got] == (t.relative[got], 'sdallocx'), 'free')
    after = inst.address+inst.size
    require(after == put or at(ins, after, 1) == [f'jmp {put:#x}'], 'free join')
    return dict(va=hex(va), sequence=seq, destination=hex(put), got=hex(got))


def controls(t, outer, inner):
    # Change one machine operand in a private copy and decode again.
    def rejects(ins, address, check):
        i = ins[address]
        data = bytearray(i.bytes)
        data[-1] ^= 1
        altered = dict(ins)
        altered[address] = one(t.disassemble(address, data))
        try:
            check(altered)
        except ValueError:
            return hex(address)
        raise ValueError('mutation survived at '+hex(address))

    rejected = []
    for site in SITES:
        step_vas = rank(inner, site)
        for address in [site[1]+7, *step_vas, site[5], site[7]]:
            rejected.append(rejects(inner, address, lambda ins: rank(ins, site)))
    for site in MARKS:
        for address in [site[1], site[3], site[5], site[6]]:
            rejected.append(rejects(outer, address, lambda ins: marker(ins, site)))
    print('caller mutations rejected',len(rejected))
    return rejected


def tree_build(t, folder):
    r.build(HERE/'history.rs', folder, ['-Clto=thin', '-Ccodegen-units=2',
                                      '--target=x86_64-unknown-linux-gnu'])
    funcs = list(r.functions(folder, ''))
    step = one(u for u in funcs if 'l1_map..Iter' in u[1] and '9next_back17' in u[1])
    tree = one(u for u in funcs if u[1] == step[3][0][1].removeprefix('.text.'))
    dying = one(u for u in funcs if '10dying_next17' in u[1])
    result = {}
    for va, unit in [(0x2666CD0, step), (TREE, tree), (DYING, dying)]:
        result[hex(va)] = helper(t, folder, va, unit)
    return result


def run(t, root):
    outer, inner = calls(t, OUTER), calls(t, INNER)
    require(at(outer, 0x2d24ed6, 2) == ['mov rsi, r13', 'call 0x2d25620']
            and at(inner, 0x2d25631, 1) == ['mov r13, rsi'], 'state argument')
    require(at(inner, 0x2d258f2, 2) == ['lea rax, [r13 + 0x400]', 'mov qword ptr [rsp + 0x70], rax']
            and at(inner, 0x2d266bb, 1) == ['lea rbx, [r13 + 0x3e0]'], 'field bases')
    out = dict(target=r.sha(t.data), source=r.sha((HERE/'history.rs').read_bytes()),
               callers=[dict(fde=t.fdes[a], sha256=r.sha(t.body(a))) for a in (OUTER, INNER)],
               markers=[marker(outer, site) for site in MARKS], histories=[])
    out['ring_release'] = [prefix_free(t, ins, addr, site[0], site[-1]) for ins, addr, site in [
        (outer, 0x2D2483E, MARKS[0]), (outer, 0x2D24E54, MARKS[1]),
        (inner, 0x2D26276, SITES[0]), (inner, 0x2D26FEE, SITES[1])]]
    out['mutations_rejected'] = controls(t, outer, inner)
    for site in SITES:
        off, guard, count, reverse, absent, call, split, drop, put = site
        targets = rank(inner, site)
        print(hex(guard), 'map', hex(off), '>= 51:', count, 'inline +', 50-count,
              'out of line, split', hex(split), 'replace', hex(put))
        units = 6 if off == 0x3e0 else 8
        a = compare(t, root/'a'/str(units)/'split', units, HERE/'history.rs')
        b = compare(t, root/'b'/str(units)/'split', units, HERE/'history.rs')
        require(a[0] == b[0] and all(a[j][1:] == b[j][1:] for j in (1, 2, 4)), 'build drift')
        helpers, parent, advance, steps, tree = a
        require(len(tree[2]) == 709 and len(t.body(TREE)) == 693, 'tree gap')
        pi = {i.address:i for i in t.disassemble(0, parent[2])}
        require(at(pi, 0xd, 2) == ['cmp rax, 0x33', 'jb 0x480'], 'probe length guard')
        for field, _, _ in steps:
            pos = field['offset']-1
            require(field['kind'] == 4 and at(pi, pos-3, 4) == ['mov rdi, rsp', f'call {pos+5:#x}',
                    'test rax, rax', 'je 0x480'], 'compiled step')
        # Keep all local jump operands. Only compare equal-width instruction runs separately.
        run_start = steps[count][0]['offset']-4
        end = steps[-2][0]['offset']-4
        native = t.read(targets[count]-3, end-run_start)
        probe = parent[2][run_start:end]
        require(len(probe) == 17*(48-count), 'long conditional branches')
        for j in range(48-count):
            i = j*17
            require(native[i:i+4] == probe[i:i+4] and native[i+8:i+13] == probe[i+8:i+13], 'opcodes')
        print('probe', units, 'CGU, 50 calls,', len(probe), 'bytes in long-step run,',
              sum(x == y for x,y in zip(native,probe)), 'raw positions equal')
        out['histories'].append(dict(units=units, map_offset=hex(off), target_steps=list(map(hex, targets)),
            helper_results=helpers, tree_miss=dict(source=tree[2].hex(), target_sha256=r.sha(t.body(TREE))),
            extent_mismatches=[dict(parent=hex(va), target_length=len(t.body(va)), source=u[2].hex(),
                              relocations=[dict(f, symbol=conv.stable(k)) for f,k,_ in u[3]])
                              for va,u in [(INNER,parent),(OUTER,advance)]],
            long_steps=dict(start=hex(targets[count]-3), object_offset=run_start,
                            native=native.hex(), raw_equal=sum(x==y for x,y in zip(native,probe)))))
    out['tree_cgu2'] = tree_build(t, root/'tree1')
    require(out['tree_cgu2'] == tree_build(t, root/'tree2'), 'tree build drift')
    # Adjacent ranks are independently compiled. Keep the guard fixed.
    for rank_index in (48, 50):
        code = (HERE/'history.rs').read_text().replace('nth_back(49)', f'nth_back({rank_index})')
        for path in ('../RE-009-node115-abci-history-promote/growth.rs', '../../../src/node115-base/src/l1_map.rs'):
            code = code.replace(path, str((HERE/path).resolve()))
        src = root/'history.rs'
        src.write_text(code)
        variant = build(t, root/str(rank_index), 6, src)
        n = len(variant[2])
        require(n == rank_index+1 and n != 50, 'wrong-rank control')
        print('nth_back', rank_index, 'produces', n, 'steps: rejected')
    return out


if __name__ == '__main__':
    t = r.Target()
    print('RE-009 #3923 node #115', r.sha(t.data))
    with TemporaryDirectory(dir='work') as tmp:
        result = run(t, Path(tmp))
    path = HERE/'compiled.json'
    if '--write' in sys.argv:
        path.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    require(json.loads(path.read_bytes()) == result, 'record drift')
