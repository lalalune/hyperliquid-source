"""Static comparison of the two key copies and single-tree drains in node #115."""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-agent-cleanup-39052e0')
from cleanup import SINGLE, digest, m, parent, require, trees


def decode(data):
    return {i.address: i for i in m.MD.disasm(data, 0)}


def line(i):
    return (i.mnemonic + ' ' + i.op_str).strip()


def sequence(code, off, expected):
    for op in expected.split(';'):
        require(off in code and line(code[off]) == op.strip(), f'{off:#x} expected {op}')
        off += code[off].size
    return off


def edge(code, off, op, dest):
    require(off in code and code[off].mnemonic == op and code[off].operands and
            code[off].operands[0].imm == dest and dest in code, f'{op} at {off:#x}')
    return off + code[off].size


def key(code, linked):
    # Check both copy chains in order. An assertion spans each complete
    # straight-line segment, including loads from the split 40-byte element.
    sequence(code, 0x17, 'mov rbx, rdi; mov qword ptr [rsp + 0xf8], rdx')
    sequence(code, 0x4a3, 'add rbx, 0xd8; lea rsi, [rsp + 0xf8]; mov rdi, rbx')
    pre = ('lea rbp, [rsp + 0x114]; lea r15, [rsp + 0x50]' if linked else
           'lea r15, [rsp + 0x50]; lea r13, [rsp + 0xa0]')
    p = sequence(code, 0x169, pre + '; movabs r12, 0x7fffffffffffffff')
    edge(code, p, 'jmp', 0x1da)
    sequence(code, 0x1da, 'mov rdi, r15; lea rsi, [rsp + 8]')
    p = sequence(code, 0x1e7, 'mov rax, qword ptr [rsp + 0x50]; test rax, rax')
    p = edge(code, p, 'je', 0x47d if linked else 0x479)
    p = sequence(code, p, 'mov rcx, qword ptr [rsp + 0x60]; lea rcx, [rcx + rcx*4];'
                 'movups xmm0, xmmword ptr [rax + rcx*8 + 8]; movups xmm1, xmmword ptr [rax + rcx*8 + 0x18];'
                 'movaps xmmword ptr [rsp + 0x100], xmm0; movaps xmmword ptr [rsp + 0x110], xmm1')
    if linked:
        p = sequence(code, p, 'mov rax, qword ptr [rax + rcx*8 + 0x28]; mov qword ptr [rsp + 0x120], rax;'
                     'mov eax, dword ptr [rbp + 0x10]; mov dword ptr [rsp + 0x140], eax;'
                     'movups xmm0, xmmword ptr [rbp]')
    else:
        p = sequence(code, p, 'mov rdx, qword ptr [rax + rcx*8 + 0x28]; mov qword ptr [rsp + 0x120], rdx;'
                     'lea rdx, [rax + rcx*8 + 0x1c]; mov esi, dword ptr [rax + rcx*8 + 0x2c];'
                     'mov dword ptr [rsp + 0x140], esi; movups xmm0, xmmword ptr [rax + rcx*8 + 0x1c]')
    p = sequence(code, p, 'movaps xmmword ptr [rsp + 0x130], xmm0; mov rdi, qword ptr [rbx + 0x158];'
                 'mov rsi, qword ptr [rbx + 0x160]')
    if linked:
        p = sequence(code, p, 'lea rdx, [rsp + 0x130]')
    sites = [p]
    result = 'r13' if linked else 'rbp'
    high = 'rbp + 0x10' if linked else 'rsp + 0x140'
    low = 'movups xmm0, xmmword ptr [rbp]' if linked else 'movaps xmm0, xmmword ptr [rsp + 0x130]'
    p = sequence(code, p+5, f'mov {result}, rax; mov eax, dword ptr [{high}];'
                 f'mov dword ptr [rsp + 0x90], eax; {low}; movaps xmmword ptr [rsp + 0x80], xmm0;'
                 'movups xmm0, xmmword ptr [rbx + 0x128]; lea rax, [rsp + 0x80];'
                 'mov qword ptr [rsp + 0xa0], rax; movups xmmword ptr [rsp + 0xa8], xmm0;'
                 f'lea rdi, [rbx + 0x138]; mov rsi, {result}')
    p = sequence(code, p, 'lea rdx, [rsp + 0xa0]' if linked else 'mov rdx, r13')
    sites.append(p)
    p = sequence(code, p+5, 'test rax, rax')
    p = edge(code, p, 'je', 0x2d0)
    p = sequence(code, p, 'mov rdi, qword ptr [rax - 8]; mov rsi, qword ptr [rbx + 0x130]; cmp rdi, rsi')
    p = edge(code, p, 'jae', 0x5d5)
    join = 0x362 if linked else 0x35d
    p = sequence(code, p, f'imul {result}, rdi, 0x38; add {result}, qword ptr [rbx + 0x128]')
    edge(code, p, 'jmp', join)
    p = sequence(code, 0x2d0, 'mov eax, dword ptr [rsp + 0x90]; lea r8, [rsp + 0x68];'
                 'mov dword ptr [r8 + 0x10], eax; movaps xmm0, xmmword ptr [rsp + 0x80];'
                 'movups xmmword ptr [r8], xmm0; lea rsi, [rbx + 0x138]; mov qword ptr [rsp + 0x50], rsi;'
                 'lea rdx, [rbx + 0x120]; mov qword ptr [rsp + 0x58], rdx;'
                 f'mov qword ptr [rsp + 0x60], {result}; mov qword ptr [rsp + 0x80], 0;'
                 'mov qword ptr [rsp + 0x90], 0')
    p = sequence(code, p, 'lea rdi, [rsp + 0xa0]' if linked else 'mov rdi, r13')
    p = sequence(code, p, f'mov rcx, {result}; lea r9, [rsp + 0x80]')
    sites.append(p)
    p = sequence(code, p+5, 'mov rax, qword ptr [rsp + 0xa0]; mov rcx, qword ptr [rsp + 0xa8];'
                 'mov rdi, qword ptr [rcx - 8]; mov rsi, qword ptr [rax + 0x10]; cmp rdi, rsi')
    p = edge(code, p, 'jae', 0x5d5)
    p = sequence(code, p, f'imul {result}, rdi, 0x38; add {result}, qword ptr [rax + 8]')
    require(p == join, 'occupied and inserted row join')
    return sites


def drains(code, linked):
    for start, slot, loop in [(0x4ba, 0xe0, 0x530), (0x543, 0xc0, 0x5b0)]:
        if linked:
            p = sequence(code, start, f'mov rax, qword ptr [rsp + {slot:#x}];'
                         f'mov rcx, qword ptr [rsp + {slot+8:#x}]; mov rdx, rax; test rax, rax')
            p = edge(code, p, 'je', start+0x20)
            p = sequence(code, p, f'mov rdx, qword ptr [rsp + {slot+16:#x}]')
            require(p == start+0x20, 'count load exit')
            p = sequence(code, p, 'setne sil; movzx esi, sil; mov qword ptr [rsp + 8], rsi;'
                         'mov qword ptr [rsp + 0x10], 0; mov qword ptr [rsp + 0x18], rax;'
                         'mov qword ptr [rsp + 0x20], rcx; mov qword ptr [rsp + 0x28], rsi;'
                         'mov qword ptr [rsp + 0x30], 0; mov qword ptr [rsp + 0x38], rax;'
                         'mov qword ptr [rsp + 0x40], rcx; mov qword ptr [rsp + 0x48], rdx')
        else:
            p = sequence(code, start, f'mov rcx, qword ptr [rsp + {slot:#x}]; test rcx, rcx')
            p = edge(code, p, 'je', start+0x4a)
            p = sequence(code, p, f'mov rdx, qword ptr [rsp + {slot+8:#x}];'
                         f'mov rax, qword ptr [rsp + {slot+16:#x}];'
                         'mov qword ptr [rsp + 0x10], 0; mov qword ptr [rsp + 0x18], rcx;'
                         'mov qword ptr [rsp + 0x20], rdx; mov qword ptr [rsp + 0x30], 0;'
                         'mov qword ptr [rsp + 0x38], rcx; mov qword ptr [rsp + 0x40], rdx; mov ecx, 1')
            p = edge(code, p, 'jmp', start+0x4e)
            p = sequence(code, p, 'xor ecx, ecx; xor eax, eax')
            require(p == start+0x4e, 'null root exit')
            p = sequence(code, p, 'mov qword ptr [rsp + 8], rcx; mov qword ptr [rsp + 0x28], rcx;'
                         'mov qword ptr [rsp + 0x48], rax')
        p = sequence(code, p, 'lea rbx, [rsp + 0x50]; lea r14, [rsp + 8]')
        require(code[p].mnemonic == 'nop' and p+code[p].size == loop, 'loop alignment')
        p = sequence(code, loop, 'mov rdi, rbx; mov rsi, r14')
        require(code[p].mnemonic == 'call' and code[p].size == 5, 'single step')
        p = sequence(code, p+5, 'cmp qword ptr [rsp + 0x50], 0')
        edge(code, p, 'jne', loop)


def null_exit(code, linked):
    # With length zero and first tag zero, follow both taken edges.
    p = sequence(code, 0, 'push rbp; push r15; push r14; push r13; push r12; push rbx; push rax;'
                 'mov r13, rdi; mov rax, qword ptr [rsi + 0x40]; test rax, rax')
    empty, done = (0x149, 0x35c) if linked else (0xa9, 0x12e)
    edge(code, p, 'je', empty)
    a, b, c = ('rdi', 'rax', 'rcx') if linked else ('rcx', 'r14', 'rax')
    p = sequence(code, empty, f'mov rdx, qword ptr [rsi]; mov {a}, qword ptr [rsi + 8];'
                 f'mov {b}, qword ptr [rsi + 0x10]; mov {c}, qword ptr [rsi + 0x18];'
                 'mov qword ptr [rsi], 0; cmp rdx, 1')
    edge(code, p, 'jne', done)
    p = sequence(code, done, 'mov qword ptr [r13], 0')
    if not linked:
        edge(code, p, 'jmp', 0x2bd)
        p = 0x2bd
    sequence(code, p, 'add rsp, 8; pop rbx; pop r12; pop r13; pop r14; pop r15; pop rbp; ret')
    return [empty, done]


def mutations(data, check, sites):
    code = decode(data)
    rejected = []
    for site in sites:
        i = code[site]
        offset = site + i.size - 1
        changed = bytearray(data)
        changed[offset] ^= 1
        try:
            check(decode(changed))
        except ValueError:
            rejected.append(offset)
        else:
            raise ValueError(f'accepted mutation {offset:#x}')
    return rejected


def verify_side(body, cursor, linked, fields):
    code = decode(body)
    calls = key(code, linked)
    drains(code, linked)
    sites = [0x1d5, 0x1e2, *calls, 0x4b5, 0x536, 0x5b6]
    refs = [0x3900d60, 0x39052e0, 0x4717440, 0x3ee64f0, 0x3ec7f10, 0x3ed33f0, SINGLE, SINGLE]
    column = 'source_offset' if linked else 'target_offset'
    edges = {r[column]: r['target_va'] for r in fields}
    for pc, dest in zip(sites, refs, strict=True):
        require(code[pc].mnemonic == 'call' and code[pc].size == 5 and
                edges.get(pc+1) == dest, 'call destination')
    exit_path = null_exit(decode(cursor), linked)
    key_sites = [0x1a, 0x169, 0x1ef, 0x1fa, 0x225, 0x2d0, 0x4aa]
    key_sites.extend(i.address for i in code.values() if i.mnemonic == 'jae' and i.address < 0x360)
    require(len(key_sites) == 9, 'two index guards')
    rejected = mutations(body, lambda c: key(c, linked), key_sites)
    rejected += mutations(body, lambda c: drains(c, linked), [0x4ba, 0x541, 0x543, 0x5c1])
    cursor_bad = mutations(cursor, lambda c: null_exit(c, linked), [0xe, 0x15, *exit_path])
    return dict(calls=sites, null_path=exit_path, parent_mutations=rejected, cursor_mutations=cursor_bad)


def check(node, root):
    path = root / 'release/pending_prune'
    img = m.Image(path)
    symbols = img.elf.get_section_by_name('.symtab')
    rels = {r['r_offset']: r for r in img.elf.get_section_by_name('.rela.text').iter_relocations()}
    bindings, info = parent(node, img, symbols, rels, control=True)
    doc, body = m.analyse(node, path)
    require(doc['raw_equal_bytes'] == info['raw'] == 868 and info['compiled_hex'] == body.hex(),
            'reassess parent')
    require(all(bindings[r['target_va']] == r['source_va'] for r in doc['references']), 'binding drift')
    baseline = m.Image(root / 'control')
    prior = json.loads((trees.HERE / 'allocator.json').read_text())
    require(digest(baseline.elf.get_section_by_name('.text').data()) == prior['text_sha256'], 'control link')
    fn, = [s for s in baseline.elf.get_section_by_name('.symtab').iter_symbols() if '8maintain17' in s.name]
    require(fn['st_size'] == m.SIZE, 'baseline extent')
    old = baseline.read(fn['st_value'], m.SIZE)
    target = node.read(m.START, m.SIZE)
    control = dict(sha256=digest(old), raw=sum(x == y for x, y in zip(target, old)),
                   floor=line(decode(old)[0x1a]))
    require(control['floor'] == 'mov qword ptr [rsp + 0x118], rdx', 'baseline floor')
    node.extent(SINGLE, 938)
    img.extent(bindings[SINGLE], 938)
    doc.update(target_sha256=trees.SHA, baseline=control, target_routes=info['target_routes'],
               source_routes=info['source_routes'],
               target_paths=verify_side(target, node.read(SINGLE, 938), False, doc['references']),
               linked_paths=verify_side(body, img.read(bindings[SINGLE], 938), True, doc['references']))
    return doc, body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('directory', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    node = m.Image(m.ROOT / 'artifacts/node/115/hl-node')
    require(digest(node.data) == trees.SHA, 'target digest')
    call = node.read(0x2be4149, 6)
    require(call[:2] == bytes.fromhex('ff15') and m.dest(call, 0x2be4149, 2) == 0x64e7908
            and node.relative[0x64e7908] == m.START, 'caller')
    first, second = [check(node, args.directory / d) for d in ('first', 'second')]
    require(first == second, 'paired build drift')
    doc, body = first
    print('node #115', trees.SHA)
    print('two links', doc['text_sha256'], 'control', doc['baseline'])
    print('0x3be7fc0', doc['raw_equal_bytes'], '/', len(body), 'raw, unmatched, floor rsp+0xf8,',
          len(doc['references']), 'references,', len(doc['source_routes']), 'LSDA routes')
    for side in ('target_paths', 'linked_paths'):
        r = doc[side]
        print(side, 'call offsets', *(hex(v) for v in r['calls']), 'cursor null path',
              *(hex(v) for v in r['null_path']), 'rejected', len(r['parent_mutations']), len(r['cursor_mutations']))
    for r in doc['iterator_mismatches']:
        print(hex(r['start']), r['raw_equal_bytes'], '/ 938 raw, unmatched')
    rows = [r['comparison'] for r in doc['retains'] + doc['helpers']]
    rows += [r['loop_comparison'] for r in doc['retains']]
    print(len(rows), 'distinct helpers and loops', sum(r['raw_equal_bytes'] for r in rows),
          '/', sum(r['bytes'] for r in rows), 'raw,', sum(r['non_relocation_bytes'] for r in rows),
          'equal outside', sum(r['relocation_bytes'] for r in rows)//4, 'fields')
    print(doc['rejected'], 'boundary and reference controls,',
          sum(h['rejected'] for h in doc['helpers']), 'helper mutations')
    for name, data in [('body.bin', body), ('records.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, 'drift ' + name)


if __name__ == '__main__':
    main()
