"""Check the partially moved result, parent and child sections against #115."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-foundation-marker-join-2b19ea0')
from replay_join import c, digest, eh_frame_records, resolve, symbol, unwind

PARENT, ROWS, OUTCOME = 0x2ac2050, 0x2ab9cc0, 0x2ab9d60
CYCLE, NEXT, PROVIDER = 0x2a94e10, 0x24415c0, 0x64e7280
A, B, FREE = 0x64e7220, 0x64e7250, 0x64df4a0
PANIC, RESUME, SETUP, STATE = 0x64df4c0, 0x63f0a50, 0x2a93ba0, 0x2ac3a80
SLOTS = {A: (0x5a8eef0, 'dep::Config'), B: (0x5a8cdb0, 'dep::Remote'),
         PROVIDER: (0x5a8e230, 'dep::Provider'), FREE: (0x635de30, '_rjem_sdallocx'),
         PANIC: (0x1680cab, 'panic_in_cleanup')}
LABELS = {PARENT: '6parent', ROWS: '4Rows', OUTCOME: '7Outcome', CYCLE: '5cycle',
          SETUP: '5setup', STATE: '3F13E'}
EDGES = {
    PARENT: [CYCLE, FREE, SETUP, PROVIDER, B, A, NEXT, STATE, FREE, A, B, PROVIDER,
             B, A, ROWS, OUTCOME, A, B, PROVIDER, RESUME, PANIC],
    OUTCOME: [FREE, STATE], ROWS: [FREE, NEXT],
}
KNOWN = {
    SETUP: '1035d3bdd5ff4ce9659f58c9376dcca46003c84dea18eb1ba0d9317b524fba8d',
    CYCLE: '86f363010d7d9643a6ec69bf2150fe0513f496f09f219de6f7bf2352e167092c',
    STATE: '9ccffa65e4d4f4ac5772cc8802ab300b813e29254fdc6a449de5d81f06c8af15',
}


def result_paths(t, ins, producer):
    def check(start, sequence):
        for line in sequence.strip().splitlines():
            i = ins[start]
            if not (i.mnemonic+' '+i.op_str == line.strip()):
                raise AssertionError((hex(start), line))
            print(hex(start), i.bytes.hex(), i.mnemonic, i.op_str)
            start += i.size

    if producer:
        check(0x2adce5c, """
            mov qword ptr [rsp + 0x208], rdi
            movabs rbp, 0x8000000000000000""")
        check(0x2add160, """
            movabs r14, 0x8000000000000000
            add r14, 3
            mov byte ptr [rbx + 0xf89], 0
            jmp 0x2add8cc""")
        check(0x2add838, """
            mov rax, qword ptr [rsp + 0x10]
            mov rbp, qword ptr [rax + 0xa8]
            test rbp, rbp
            je 0x2add87e
            mov r13, qword ptr [rax + 0xa0]
            lea r14, [rbp*4]
            mov rdi, r14
            call qword ptr [rip + 0x3a01c1f]
            test rax, rax
            je 0x2ade696
            mov r15, rax
            mov rdi, rax
            mov rsi, r13
            mov rdx, r14
            call qword ptr [rip + 0x3a01c8c]
            jmp 0x2add884
            mov r15d, 1
            mov qword ptr [rsp + 0x1f0], rbp
            mov rdi, r12
            call 0x2ac3a80
            mov rax, qword ptr [rsp + 0x10]
            lea rbp, [rax + 0xf89]
            mov rsi, qword ptr [rbx]
            test rsi, rsi
            mov rbx, qword ptr [rsp + 0x10]
            je 0x2add8c0
            mov rdi, qword ptr [rbx + 0xa0]
            shl rsi, 2
            xor edx, edx
            call qword ptr [rip + 0x3a01be0]
            mov byte ptr [rbp], 0
            mov r14, qword ptr [rsp + 0x1f0]""")
        if not (resolve(0x2add85b, ins[0x2add85b].bytes, 2) == 0x64df480):
            raise AssertionError()
        if not (t.rel[0x64df480] == 0x6355830):
            raise AssertionError()
        if not (resolve(0x2add8ba, ins[0x2add8ba].bytes, 2) == FREE):
            raise AssertionError()
        slot = resolve(0x2add876, ins[0x2add876].bytes, 2)
        if not (slot == 0x64df508):
            raise AssertionError()
        elf = ELFFile(BytesIO(t.raw))
        rela = elf.get_section_by_name('.rela.dyn')
        copy, = [r for r in rela.iter_relocations() if r['r_offset'] == slot]
        sym = elf.get_section(rela['sh_link']).get_symbol(copy['r_info_sym'])
        if not (sym.name == 'memcpy' and copy['r_info_type'] == 6 and copy['r_addend'] == 0):
            raise AssertionError()
        print(hex(slot), 'GLOB_DAT', sym.name)
        check(0x2add8cc, """
            mov rax, qword ptr [rsp + 0x208]
            mov qword ptr [rax], r14
            mov qword ptr [rax + 8], r15
            mov qword ptr [rax + 0x10], r14
            mov al, 1
            jmp 0x2adfcfd""")
        check(0x2adfcbd, """
            movabs rbp, 0x8000000000000000
            mov rcx, qword ptr [rsp + 0x200]
            mov byte ptr [rcx], al
            mov rax, qword ptr [rsp + 0x1a8]
            mov byte ptr [rax], 3
            mov rax, qword ptr [rsp + 0x1b0]
            mov byte ptr [rax], 3
            add rbp, 4
            mov rax, qword ptr [rsp + 0x208]
            mov qword ptr [rax], rbp
            mov al, 3
            mov rbx, qword ptr [rsp + 0x10]
            mov byte ptr [rbx + 0xf8a], al""")
        return

    check(0x2af4782, """
        lea r14, [rbx + 0x90]
        lea rdi, [rsp + 0x2f8]
        mov rsi, r14
        mov rdx, r12
        call 0x2adce40
        movabs rax, 0x8000000000000000
        lea rcx, [rax + 4]
        mov al, 3
        cmp qword ptr [rsp + 0x2f8], rcx
        je 0x2af4dfc
        mov word ptr [rbx + 0x89], 0x101
        movdqu xmm0, xmmword ptr [rsp + 0x2f8]
        movdqu xmmword ptr [rbx + 0x58], xmm0
        mov rax, qword ptr [rsp + 0x308]
        mov qword ptr [rbx + 0x68], rax
        mov rdi, r14
        mov qword ptr [rsp + 0x28], r13
        call 0x2a93ba0""")
    check(0x2af4dfc, 'mov byte ptr [r15], al')
    check(0x2af4821, 'movabs r14, 0x8000000000000000')
    check(0x2af4882, 'lea r15, [rbx + 0x58]')
    check(0x2af4897, """
        mov rax, qword ptr [r15]
        mov rcx, rax
        xor rcx, r14
        test rax, rax
        mov eax, 2
        cmovs rax, rcx""")
    check(0x2af48b3, 'mov rcx, qword ptr [rcx + rax*8]')
    check(0x2af48be, """
        movsxd rax, dword ptr [rdx + rax*4]
        add rax, rdx
        mov qword ptr [rsp + 0x150], rax
        mov qword ptr [rsp + 0x158], rcx""")
    lengths, offsets = 0x4588a0, 0x606f48
    for site, reg, base in [(0x2af48ac, 'rcx', lengths), (0x2af48b7, 'rdx', offsets)]:
        i = ins[site]
        if not (i.mnemonic == 'lea' and i.op_str.startswith(reg+', [rip ') and i.size == 7):
            raise AssertionError()
        if not (resolve(site, i.bytes, 3) == base):
            raise AssertionError()
        print(hex(site), i.bytes.hex(), reg, hex(base))
    expected = [(0x605905, b'network upgrade'), (0x605914, b'fresh'),
                (0x605919, b'stale'), (0x60591e, b'missing')]
    for idx, (address, label) in enumerate(expected):
        size = t.read(lengths+idx*8, 8)
        delta = t.read(offsets+idx*4, 4)
        length, = struct.unpack('<Q', size)
        target = offsets+struct.unpack('<i', delta)[0]
        if not ((target, length) == (address, len(label))):
            raise AssertionError()
        if not (t.read(target, length) == label):
            raise AssertionError()
        if not (t.read(target+1, length) != label and t.read(target, length-1) != label):
            raise AssertionError()
        print(idx, size.hex(), delta.hex(), hex(target), label)


def xrefs(t):
    dec = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent, pairs in [
        (0x2ac2bf0, [(0x2ac2c0b, PARENT)]),
        (0x2adce40, []),
        (0x2af45f0, [(0x2af5c79, PARENT), (0x2af619f, ROWS),
                     (0x2af63fd, OUTCOME), (0x2af6483, PARENT)]),
        (PARENT, [(0x2ac2258, ROWS), (0x2ac228d, OUTCOME)]),
    ]:
        code = t.read(parent, t.fde[parent]-parent)
        ins = {i.address: i for i in dec.disasm(code, parent)}
        if parent in (0x2af45f0, 0x2adce40):
            result_paths(t, ins, parent == 0x2adce40)
        for site, dst in pairs:
            i = ins[site]
            if not (i.bytes[0] == 0xe8 and resolve(site, i.bytes, 1) == dst):
                raise AssertionError()
            print(hex(parent), hex(site), i.bytes.hex(), i.mnemonic, i.op_str)
        if parent == PARENT:
            for site, reg, dst in [(0x2ac2181, 'rsi', 0x2ac21bd), (0x2ac2284, 'rdi', 0x2ac2292)]:
                cmp = ins[site]
                jump = ins[site+cmp.size]
                if not (cmp.mnemonic == 'cmp' and cmp.op_str == reg+', rax'):
                    raise AssertionError()
                if not (jump.mnemonic == 'jl' and jump.op_str == hex(dst)):
                    raise AssertionError()
                print(hex(site), cmp.bytes.hex(), cmp.op_str, jump.mnemonic, jump.op_str)


def select(path):
    selected = {}
    for o in map(c.Obj, sorted(path.glob('app.app.*rcgu.o'))):
        for fn in o.funcs:
            if 'drop_in_place' not in fn[0]:
                continue
            for va, tag in LABELS.items():
                if tag in fn[0] and (va != STATE or '3Box' in fn[0]):
                    if not (va not in selected and fn[4] == 0 and o.bytes(fn[3]) == fn[1]):
                        raise AssertionError()
                    selected[va] = o, fn
    if not (selected.keys() == LABELS.keys()):
        raise AssertionError()
    return selected


def simple_frame(t, f, obj, fn):
    i, = [i for i, section in enumerate(obj.sections) if section.name == '.eh_frame']
    loc, = [x for x, (kind, sym, add) in obj.relocs[i].items()
            if kind == 2 and sym['st_shndx'] == fn[3] and add == 0]
    data = obj.bytes(i)
    start = loc-8
    cie = start+4-struct.unpack_from('<I', data, start+4)[0]
    if not (f['lsda'] is None):
        raise AssertionError()
    for off, va, skip in [(cie, f['cie'], ()), (start, f['fde'], range(4, 12))]:
        n = 4+struct.unpack_from('<I', data, off)[0]
        target = t.read(va, n)
        if not (len(target) == n and all(j in skip or data[off+j] == target[j] for j in range(n))):
            raise AssertionError()
        print(hex(va), target.hex(), data[off:off+n].hex())
    return ''


def controls(va, body, code, rows):
    def bound(x):
        return (len(x) == len(body) and c.byte_progress.compare(body, x, rows)['relocation_qualified']
                and all(resolve(va, x, r['offset']) == dst
                        for r, dst in zip(rows, EDGES[va], strict=True)))
    if not (bound(code)):
        raise AssertionError()
    if not (not any(map(bound, [code[1:], code+b'\0', code[1:]+b'\0']))):
        raise AssertionError()
    for j in range(len(body)):
        altered = bytearray(code)
        altered[j] ^= 1
        if not (not bound(bytes(altered))):
            raise AssertionError()
    for row, dst in zip(rows, EDGES[va], strict=True):
        alt = (B if dst == A else A) if dst in SLOTS else (ROWS if dst == CYCLE else CYCLE)
        i = row['offset']
        redirected = code[:i]+struct.pack('<i', alt-va-i-4)+code[i+4:]
        if not (c.byte_progress.compare(body, redirected, rows)['relocation_qualified']):
            raise AssertionError()
        if not (not bound(redirected)):
            raise AssertionError()
    print('rejected', len(body), 'flips', len(rows), 'redirects, shift, short and long')


def compare(t, frames, directory):
    selected = select(directory/'moved')
    # Follow the parent's external iterator reference into its defining CGU.
    parent = selected[PARENT][1]
    i = EDGES[PARENT].index(NEXT)
    key = parent[2][i][2].name
    iterator, = [fn for o in map(c.Obj, sorted((directory/'moved').glob('app.app.*rcgu.o')))
                 for fn in o.funcs if fn[0] == key]
    if not (len(iterator[1]) == 850 and t.fde[NEXT]-NEXT == 834):
        raise AssertionError()
    print('uncredited iterator', hex(NEXT), '850 vs 834', digest(iterator[1]),
          digest(t.read(NEXT, 834)))
    pool, windows = bytearray(), []
    for va in [CYCLE, SETUP, STATE, ROWS, OUTCOME, PARENT]:
        obj, fn = selected[va]
        f = frames[va]
        body = fn[1]
        if not (f['end'] == t.fde[va] == va+len(body)):
            raise AssertionError()
        code = t.read(va, len(body))
        rows = c.rows_for(fn)
        stats = c.byte_progress.compare(body, code, rows)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        print(hex(va), len(body), stats['raw_equal_bytes'], 'raw', digest(body))
        if va in KNOWN:
            if not (digest(body) == KNOWN[va]):
                raise AssertionError()
            continue
        for r, (off, kind, s, add), dst in zip(rows, fn[2], EDGES[va], strict=True):
            key = symbol(obj, s)
            label, = c.demangle([key])
            if not (add == -4 and resolve(va, code, off) == dst):
                raise AssertionError()
            if dst in selected:
                other, sub = selected[dst]
                if not (kind == 4 and other is obj and key == sub[0] and s['st_shndx'] == sub[3]):
                    raise AssertionError()
            elif dst in SLOTS:
                address, tag = SLOTS[dst]
                if not (kind == 9 and tag in label and t.rel[dst] == address):
                    raise AssertionError()
            elif dst == NEXT:
                if not (kind == 4 and dst in t.fde and 'IntoIter<u32, ()>>::dying_next' in label):
                    raise AssertionError()
            else:
                if not (kind == 4 and dst == RESUME and label == '_Unwind_Resume'):
                    raise AssertionError()
            print(hex(va), off, kind, add, hex(dst), hex(t.rel.get(dst, 0)), label)
            r['symbol'] = label
        table = (unwind if va == PARENT else simple_frame)(t, f, obj, fn)
        print(hex(va), hex(f['fde']), hex(f['lsda'] or 0), len(table)//2, 'LSDA bytes')
        if va == ROWS:
            continue
        controls(va, body, code, rows)
        windows.append(dict(start=va, end=f['end'], offset=len(pool), component='foundation',
                            dependency='rust-core', body_sha256=digest(body),
                            target_body_sha256=digest(code), symbol='Startup result '+c.demangle([fn[0]])[0],
                            exception_table=table, relocations=rows, destinations=list(map(hex, EDGES[va])),
                            **{k: f[k] for k in ('fde','cie','lsda')}, **stats))
        pool.extend(body)
    for name, expected in [('borrow', (641,77)), ('short', (632,71)), ('extra', (668,77)),
                           ('word', (668,77))]:
        variant = select(directory/name)
        for va, n in zip((PARENT, OUTCOME), expected, strict=True):
            body = variant[va][1][1]
            if not (len(body) == n):
                raise AssertionError()
            print(name, hex(va), n, digest(body))
            if n == 77 or name in ('extra', 'word'):
                if not (body == selected[va][1][1]):
                    raise AssertionError()
    for mode, alignment in [('moved', 1), ('word', 4)]:
        ptr, = [fn[1] for obj in map(c.Obj, sorted((directory/mode).glob('app.app.*rcgu.o')))
                for fn in obj.funcs if fn[0] == 'empty_data_pointer']
        dec = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        load, ret = dec.disasm(ptr, 0)
        if not (load.mnemonic == 'mov' and load.op_str == f'eax, {alignment}'):
            raise AssertionError()
        if not (ret.mnemonic == 'ret' and ret.address + ret.size == len(ptr)):
            raise AssertionError()
        print(mode, 'empty pointer', alignment, ptr.hex())
    doc = dict(target_sha256=c.SHA, windows_total=2, bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode()+b'\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs', type=Path, nargs=2)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t = c.Target()
    print(c.SHA)
    xrefs(t)
    cies, fs = eh_frame_records(t.raw)
    frames = {f['start']: f for f in fs}
    if not (cies[frames[PARENT]['cie']]['personality_slot'] == 0x64efa28):
        raise AssertionError()
    first, second = [compare(t, frames, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))


if __name__ == '__main__':
    main()
