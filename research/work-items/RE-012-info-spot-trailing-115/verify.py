"""RE-012 #3921. Static comparison of the spot order converter in node #115."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0, str(ITEMS / 'RE-006-i3915-trailing-price'))
import replay as price

q = runpy.run_path(str(ITEMS / 'RE-012-info-query-cleanup-115/census.py'))
require, sha = q['require'], q['sha']
A, N = 0x23E02C0, 1890
SITES = [(0x2362850, 0x236290B), (0x2362850, 0x2362C1A), (0x23D0600, 0x23D1588),
         (0x23DC4E0, 0x23DCBE4), (0x2427470, 0x2427795)]


def objects(path):
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(path.glob('mapped.mapped.*.o'))]


def caller_checks(node, segment):
    body, start = segment.data(), segment['sh_addr']
    hits = [start + m.start() for m in re.finditer(b'\xe8', body) if m.start()+5 <= len(body)
            and start+m.start()+5+struct.unpack_from('<i', body, m.start()+1)[0] == A]
    require(hits == [s for _, s in SITES], 'direct candidates')
    for root, site in SITES:
        op, = [i for i in node.instructions(root) if i.address == site]
        require((op.mnemonic, op.op_str) == ('call', hex(A)), 'direct call')


def extract(folder, node, refs):
    # Reuse the RE-006 symbol, data and target Location checks with these distinct bindings.
    price.A, price.N = A, N
    price.ROLES = (
        'normal hi bias sizes lookup at char hash char integer join format scale describe '
        'alloc last purr hi bias minus one round hi bias denominator one round inf top top '
        'half cap hi bias scale kind hi bias token unwrap token unwrap token unwrap '
        'spot1 bounds diff sub diff sub spot2 bounds error vector abort free free resume'
    ).split()
    price.DATA.update(sizes=(0x60D448, 2048), scale=(0x5ED748, 2048))
    price.LINKS.update(normal=('6normal', 4, 0x23DE360), describe=('8describe', 4, 0x2D39AD0),
                       vector=('drop_in_place', 4, 0x24391C0))
    files = objects(folder/'late')
    raw, rows, cie, frame, table = price.run(
        files, lambda section, va, n: node.read(va, n, section), node.frames, refs)
    obj, = [o for o in files if o.get_section_by_name('.text.mapped')]
    notes = {}
    for r, field in zip(obj.get_section_by_name('.rela.text.mapped').iter_relocations(), rows, strict=True):
        role = field['role']
        sym = price.text.symbols(obj).get_symbol(r['r_info_sym'])
        if role in ('sizes', 'scale'):
            require(('SIZES' if role == 'sizes' else 'PRICES') in price.text.name_of(obj, sym), "table role")
        if role in price.LOC:
            file, line, col = price.text.source_location(files, obj, sym)
            notes[role] = [Path(file).name, line, col, price.LOC[role]]
        if role in ('normal', 'describe', 'vector'):
            owner, z = price.text.definition(files, obj, sym)
            code = owner.get_section(z['st_shndx']).data()
            notes[role] = dict(local=code.hex(), destination=field['base'],
                               target=sha(node.code(field['base'])))
    return raw, rows, cie, frame, table, notes


def compare(folder):
    node = q['Image'](q['NODE'])
    elf = ELFFile(io.BytesIO(node.data))
    refs = {a: v for a, k, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()) if k == 8}
    caller_checks(node, elf.get_section_by_name('.text'))
    entry, target = node.frame(A), node.code(A)
    require(len(target) == N and refs[0x64EFA28] == 0x5CAD7B0, 'extent/personality')
    control, = [s.data() for o in objects(folder/'base') if (s := o.get_section_by_name('.text.mapped'))]
    require(len(control) == 1889, 'original projection')
    raw, rows, cie, frame, table, notes = extract(folder, node, refs)
    placed = price.place(raw, rows)
    head, fde = price.linked_frame(cie, frame, entry, 0x64EFA28)
    original = node.read(entry['fde'], 84, '.eh_frame')
    lsda = node.read(entry['lsda'], len(table), '.gcc_except_table')
    require(head == node.read(entry['cie'], len(head), '.eh_frame') and fde == original
            and len(table) == 80 and table == lsda, 'unwind')
    gaps = [i for i in range(N) if placed[i] != target[i]]
    require(gaps == [159, 160, 345] + list(range(1691, 1709)) + list(range(1710, 1715)),
            'unexpected placed differences')
    require(len(rows) == 58 and sum(a == b for a, b in zip(raw, target)) == 1643, 'raw')
    ops = {i.address: i for i in node.instructions(A)}
    for at, name, args in [
        (0x23E02DD, 'cmp', 'rax, 2'), (0x23E02E1, 'jne', '0x23e02fa'),
        (0x23E02E3, 'add', 'r14, 8'), (0x23E02F0, 'call', '0x23de360'),
        (0x23E032F, 'cmp', 'eax, 1'), (0x23E0344, 'jae', '0x23e09a1'),
        (0x23E035D, 'jae', '0x23e095a'), (0x23E0417, 'jo', '0x23e0967'),
        (0x23E0568, 'call', '0x2d39ad0'), (0x23E0581, 'je', '0x23e07e8'),
        (0x23E0587, 'movzx', 'edx, byte ptr [r14 + 0xb8]'),
        (0x23E05B0, 'ja', '0x23e077f'), (0x23E05CB, 'jae', '0x23e077f'),
        (0x23E0772, 'cmp', 'rax, 1'), (0x23E0776, 'adc', 'rax, 0'),
        (0x23E08BD, 'movsd', 'qword ptr [rbx + 0x80], xmm0'),
        (0x23E08D7, 'mov', 'byte ptr [rbx + 0x92], 0'),
        (0x23E0903, 'mov', 'byte ptr [rbx + 0xa5], 5'),
    ]:
        require((ops[at].mnemonic, ops[at].op_str) == (name, args), hex(at))
    # No additional direct branch into the exchanged ranges from this FDE.
    require([i.address for i in ops.values() if i.group(cs.CS_GRP_JUMP) and
             A+0x69A <= i.operands[0].imm < A+0x6B3] == [0x23E035D, 0x23E0417], 'incoming edges')
    require(check_graph(placed, target), 'control flow')
    require(not check_graph(placed[:-1], target), 'truncation')
    for i in range(N):
        bad = bytearray(placed)
        bad[i] ^= 1
        # Every single-byte change must disturb its decoded instruction or operand.
        require(not check_graph(bytes(bad), target), 'mutation ' + hex(i))
    for i, row in enumerate(rows):
        bad = rows.copy()
        bad[i] = dict(row, base=row['base']+1)
        require(not check_graph(price.place(raw, bad), target), 'misplaced ' + row['role'])
    slots = {hex(r['base']): hex(refs[r['base']]) for r in rows if r['kind'] == 9}
    slots['0x64efa28'] = hex(refs[0x64EFA28])
    require(node.read(0x63F0A50, 6, '.plt')[:2] == b'\xff\x25', 'resume jump')
    stub = node.read(0x63F0A50, 6, '.plt')
    require(0x63F0A56 + struct.unpack_from('<i', stub, 2)[0] == 0x64EE178, 'resume slot')
    plt = elf.get_section_by_name('.rela.plt')
    relocation, = [r for r in plt.iter_relocations() if r['r_offset'] == 0x64EE178]
    require(relocation['r_info_type'] == 7 and
            elf.get_section(plt['sh_link']).get_symbol(relocation['r_info_sym']).name == '_Unwind_Resume',
            'resume import')
    print(hex(A), 'base', len(control), 'raw 1643/1890, placed', N-len(gaps), 'fields', len(rows),
          'unmatched, instructions', len(node.instructions(A)), 'CFI/LSDA exact')
    print('mutations rejected', N, 'redirects rejected', len(rows), 'callers', len(SITES))
    paths = [ITEMS/'RE-006-i3915-trigger-row/trigger.rs', ITEMS/'RE-006-i3915-trailing-price/mapped.rs',
             Path(price.__file__), Path(price.text.__file__), Path(q['__file__']),
             ITEMS/'RE-006-i3915-children/verify.py']
    return dict(sha256=q['SHA'], frame=entry, sites=SITES, relative_xrefs=[k for k,v in refs.items() if v == A],
                base=control.hex(), raw=raw.hex(), target=target.hex(), placed=placed.hex(),
                residual=gaps, fields=rows, bindings=slots, notes=notes, cie=head.hex(),
                frame_object=frame.hex(), frame_linked=fde.hex(), lsda=table.hex(),
                sources={str(f.relative_to(ITEMS)): sha(f.read_bytes()) for f in paths})


def to_target(pc):
    # The 12-byte saturation block and 13-byte divergent panic block exchange places.
    offset = pc-A
    if 0x69A <= offset < 0x6A6:
        return pc+13
    if 0x6A6 <= offset < 0x6B3:
        return pc-12
    return pc


def check_graph(body, target):
    if len(body) != N or len(target) != N:
        return False
    # Outside these four instructions and their two incoming branches the bytes are exact.
    if any(body[a:b] != target[a:b] for a, b in [(0, 0x9D), (0xA3, 0x157), (0x15D, 0x69A), (0x6B3, N)]):
        return False
    md = q['MD']
    def decode(data):
        return [op for a,b in [(0x9D, 0xA3), (0x157, 0x15D), (0x69A, 0x6B3)]
                for op in md.disasm(data[a:b], A+a)]
    source, dest = decode(body), {i.address: i for i in decode(target)}
    if [op.mnemonic for op in source] != ['jae', 'jo', 'mov', 'jmp', 'lea', 'call']:
        return False
    for op in source:
        other = dest.get(to_target(op.address))
        if not other or op.size != other.size:
            return False
        if op.group(cs.CS_GRP_JUMP):
            if (op.imm_size != 4 or op.bytes[:-4] != other.bytes[:-4]
                    or to_target(op.operands[0].imm) != other.operands[0].imm):
                return False
        elif op.mnemonic in ('lea', 'call'):
            if (op.disp_size != 4 or op.bytes[:-4] != other.bytes[:-4]
                    or op.address + op.disp != other.address + other.disp):
                return False
        elif op.bytes != other.bytes:
            return False
    return True


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = json.dumps(compare(args.folder), indent=2, sort_keys=True) + '\n'
    out = HERE/'comparison.json'
    if args.write:
        out.write_text(data)
    require(data == out.read_text(), 'comparison drift')
