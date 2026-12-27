"""Point 3 of the bar: relocation fields of the counted windows. Used by measure.py and operands.py; new code, MIT.

fields.tsv  one row per relocation field of a counted window that does not hold the bytes of #115, with the destination read from #115
placed.tsv  one row per registered window: every relocation that the newest record in its chain lists, judged against #115 by ob_placed.py of the
            orderbook list (operand of the type, destination of the kind; rules of RE-001-node115-relocation-engine)
"""
import json, sys

import inventory as I

FIELDS = 'start offset width kind symbol operand destination place covered_by'.split()
PARTS = ('.rodata', '.data.rel.ro', '.data')


def opened(reg, starts):
    """start -> [(offset, width, kind, symbol)]: relocations of the compiled body whose bytes are not those of #115"""
    files, out = {}, {}
    for a in starts:
        if a not in reg or not reg[a][4]:
            continue
        ref, wrong = reg[a][4][0], set(reg[a][4][1])
        if ref['path'] not in files:
            files[ref['path']] = json.loads((I.ROOT / ref['path']).read_text())
        value = files[ref['path']]
        for k in ref['pointer']:
            value = value[k]
        rows = [value] if isinstance(value, dict) else value
        out[a] = [(r['offset'], r.get('width', 4), str(r.get('kind', r.get('type', ''))), ' '.join(str(r.get('symbol', r.get('name', ''))).split())) for r in rows
                  if wrong & set(range(r['offset'], r['offset'] + r.get('width', 4)))]
    return out


def table(b, M, fields, reg, cover):
    """M: measure.py. The destination is read from the instruction of #115 that holds the field."""
    import capstone
    from capstone import x86 as X
    md, names, out = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64), M.imported(b.image), []
    md.detail = True
    im = b.image

    def section(va):
        return next((n for n, (at, _, length, *_) in im.sections.items() if at and at <= va < at + length), 'none')

    def place(to):
        s = section(to)
        if s == '.plt':
            to = M.stub(im, to)
            s = section(to)
        if s in ('.got', '.got.plt'):
            if to not in im.relative:
                return 'import', names.get(to, 'GOT slot %#x without a symbol' % to)
            to = im.relative[to]
            s = section(to)
        if s == '.text':
            home = b.containing(to)
            return ('code', to) if home is None else ('function', home)
        return s, to
    for a, rows in sorted(fields.items()):
        at = {}
        for i in md.disasm(im.read('.text', a, b.size[a]), a):
            for o in i.operands:
                if o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_RIP:
                    at[i.address - a + i.disp_offset] = ('call' if i.group(X.X86_GRP_CALL) else 'jump' if i.group(X.X86_GRP_JUMP) else 'address', i.address + i.size + o.mem.disp)
                elif o.type == X.X86_OP_IMM and (i.group(X.X86_GRP_CALL) or i.group(X.X86_GRP_JUMP)):
                    at[i.address - a + i.imm_offset] = ('call' if i.group(X.X86_GRP_CALL) else 'jump', o.imm)
        for off, width, kind, symbol in sorted(rows):
            if off not in at:
                out.append(['%#x' % a, off, width, kind, symbol, 'no operand with a rip-relative or branch destination here', '', '', ''])
                continue
            how, to = at[off]
            s, end = place(to)
            if s == 'function':
                o = reg.get(end)
                got = o[5] + ' ' + o[2] if o else ''
            elif s in PARTS:
                c = cover.of(end)
                got = c[2] if c else ''
            else:
                got = 'import' if s == 'import' else ''
            out.append(['%#x' % a, off, width, kind, symbol, how, end if s == 'import' else '%#x' % end, s, got])
    return [[str(v) for v in r] for r in out]


def placed():
    """ob_placed.py of the orderbook list, with its files beside this one."""
    sys.path.append(str(I.ROOT / 'research/work-items/RE-006-node115-orderbook-binary-inventory'))
    import ob_placed
    ob_placed.HERE = I.HERE
    return ob_placed
