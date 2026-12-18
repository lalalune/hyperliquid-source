"""Compare directory integer diagnostics from the same iterator and parser build."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

JOINT = Path('research/work-items/RE-012-node115-startup-end-height-rebuild/joint')
sys.path.insert(0, str(JOINT))
import check as c
from objects import Objects, symbol
from walk import require

DEBUG, KIND, DISPLAY = 0x4e18810, 0x5615b10, 0x1688270
TABLE = 0x649cf58
DEST = {
    DEBUG: [0x918549, 0x459f20, TABLE, 0x64dfad0, 0x46e92e, 0x46e84c],
    KIND: [0x92b450, 0x92b478],
    DISPLAY: [0x479390, 0x6408150, 0x64df720],
}
GOT = {0x64dfad0: ('DebugStruct5field', 0x167d950), 0x64df720: ('Formatter3pad', 0x167fa70)}


def core_object(folder, objects):
    path, = folder.glob('hl.core-*.o')
    core = ELFFile(BytesIO(path.read_bytes()))
    require(core['e_type'] == 'ET_REL' and core['e_machine'] == 'EM_X86_64', 'core object')
    syms = core.get_section_by_name('.symtab')
    for s in syms.iter_symbols():
        if 'ParseIntError' in s.name and 'Display3fmt' in s.name and isinstance(s['st_shndx'], int):
            objects.functions.setdefault(s.name, []).append((core, s))
    for sec in core.iter_sections():
        if sec['sh_type'] == 'SHT_RELA' and ('ParseIntError' in sec.name or sec.name == '.rela.eh_frame'):
            rows = objects.relas.setdefault((core, sec['sh_info']), {})
            for r in sec.iter_relocations():
                require(r['r_offset'] not in rows, 'duplicate core RELA')
                rows[r['r_offset']] = (r['r_info_type'], r['r_addend'], syms.get_symbol(r['r_info_sym']))
    return syms


def data(e, s):
    return e.get_section(s['st_shndx']).data()[s['st_value']:]


def labels(m, o, e, va, sym, lengths):
    width = 4 if va == KIND else 8
    base = DEST[va][1]
    links = o.links(e, sym['st_shndx'])
    require(data(e, sym) == bytes(5*width) and len(links) == 5, 'table shape')
    rows = []
    for i, size in enumerate(struct.unpack('<5Q', lengths)):
        off = i*width
        kind, add, s = links[off]
        value = data(e, s)
        require(len(value) == size, 'string extent')
        if width == 4:
            require(kind == 2 and add == off, 'relative name')
            addr = base + struct.unpack('<i', m.read(base+off, 4))[0]
        else:
            require(kind == 1 and add == 0 and m.read(base+off, 8) == bytes(8), 'absolute message')
            addr = m.relative[base+off]
        require(m.read(addr, size) == value, 'target text')
        rows.append(dict(tag=i, offset=off, kind=kind, addend=add, target=addr, text=value.decode()))
    return rows


def compare(folder, m, eh, frames, prior, graph):
    joint = c.evaluate(folder, m, eh, frames, prior)
    for key, value in joint.items():
        require(json.loads(json.dumps(value)) == graph[key], 'joint drift')
    trait = joint['tables']['0x649dec8']
    o = Objects(folder)
    syms = core_object(folder, o)
    names = {}
    for off, va in [(24, DEBUG), (32, DISPLAY)]:
        require(trait['slots'][off] == va and 'ParseIntError' in trait['symbols'][off], 'trait')
        names[va] = trait['symbols'][off]
    result = {}
    for va in (DEBUG, KIND, DISPLAY):
        e, index, code = o.text(names[va])
        refs, fields = [], []
        native = m.read(va, m.fdes[va] - va)
        require(len(native) == len(code) and len(code) == {DEBUG: 177, KIND: 47, DISPLAY: 40}[va],
                'FDE and object length')
        for (off, (kind, add, s)), dst in zip(sorted(o.links(e, index).items()), DEST[va], strict=True):
            name = symbol(e, s)
            field = dict(offset=off, symbol=name, destination=dst, kind=kind, addend=add)
            require(add == -4 and kind == (9 if dst in GOT else 2), 'relocation')
            if dst in GOT:
                part, callee = GOT[dst]
                require(m.relative[dst] == callee and part in name, 'GOT role')
                field['callee'] = callee
            elif dst == TABLE:
                raw = data(e, s)
                require(len(raw) == 32, 'debug table size')
                c.check_table(m, TABLE, raw, {24: KIND})
                (slot, (k, a, f)), = o.links(e, s['st_shndx']).items()
                names[KIND] = symbol(e, f)
                require((slot, k, a) == (24, 1, 0) and 'IntErrorKind' in names[KIND], 'kind edge')
                field.update(raw=raw.hex(), slot=slot, method=names[KIND])
            elif va == DEBUG:
                if s['st_shndx'] == 'SHN_UNDEF':
                    s, = syms.get_symbol_by_name(name)
                    value = data(syms.elffile, s)
                else:
                    value = data(e, s)
                require(len(value) == {0x918549: 13, 0x459f20: 4, 0x46e92e: 2, 0x46e84c: 1}[dst]
                        and value == m.read(dst, len(value)), 'Debug text')
                field['text'] = value.decode()
            elif dst == DEST[va][0]:
                lengths = data(e, s)
                require(lengths == m.read(dst, 40), 'lengths')
                field['lengths'] = lengths.hex()
            else:
                field['entries'] = labels(m, o, e, va, s, lengths)
                field['raw'] = m.read(dst, len(data(e, s))).hex()
            fields.append((off, dst))
            refs.append(field)
        c.place(code, va, fields, native)
        for i, (off, dst) in enumerate(fields):
            changed = fields.copy()
            changed[i] = (off, dst+8)
            c.exits.reject(lambda: c.place(code, va, changed, native))
        for i in range(len(code)):
            changed = bytearray(code)
            changed[i] ^= 1
            c.exits.reject(lambda: c.place(changed, va, fields, native))
        result[hex(va)] = dict(symbol=names[va], source=code.hex(), native=native.hex(), refs=refs,
                               raw=sum(a == b for a, b in zip(code, native)),
                               unwind=c.metadata(o, e, index, code, m, eh, frames, va))
    return result


def overflow(native):
    # Static AL formula when multiplication has set OF. No target execution.
    ins = c.exits.decode(native)
    def op(at):
        return ins[at].mnemonic, ins[at].op_str
    require([op(at) for at in (0x5fc, 0x5fe, 0x62a, 0x62d, 0x630, 0x63a, 0x63d,
                              0x63f, 0x641, 0x643)] ==
            [('xor', 'eax, eax'), ('jmp', '0x645'), ('add', 'edx, -0x30'), ('cmp', 'edx, 0xa'),
             ('jae', '0x643'), ('add', 'r12, rax'), ('jae', '0x611'), ('mov', 'al, 2'),
             ('jmp', '0x645'), ('mov', 'al, 1')], 'other exits')
    require([op(at) for at in (0x609, 0x619, 0x61c, 0x61f, 0x624)] ==
            [('mov', 'edi, 0xa'), ('mov', 'rax, r12'), ('mul', 'rdi'),
             ('movzx', 'edx, byte ptr [rsi + r8]'), ('jo', '0x6c2')], 'overflow branch')
    require([op(at) for at in (0x6c2, 0x6c5, 0x6c7, 0x6ca, 0x6cc, 0x645)] ==
            [('add', 'dl, 0xd0'), ('xor', 'eax, eax'), ('cmp', 'dl, 0xa'),
             ('adc', 'al, 1'), ('jmp', '0x645'), ('movzx', 'edi, al')], 'precedence')
    def imm(pc):
        return ins[pc].operands[-1].imm
    tags = [imm(0x6ca) + (((n + imm(0x6c2)) & 255) < imm(0x6c7)) for n in range(256)]
    require(tags == [2 if 48 <= n <= 57 else 1 for n in range(256)], 'digit boundary')
    return tags


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=2)
    parser.add_argument('--control', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in [args.control, *args.builds]}) == 3, 'distinct paths')
    m = c.exits.arg.count.rep.readers.Image()
    sha = c.digest(m.data)
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA, 'capture digest')
    print('RE-012 #3927 node #115', sha)
    graph = (JOINT/'graph.json').read_bytes()
    require(c.digest(graph) == '4de113443a7cb72e59355c50552c5879353b8e59d92eebb0bba6554e42d470dc',
            'parent graph')
    graph = json.loads(graph)
    parent = (c.HEIGHT/'comparison.json').read_bytes()
    require(c.digest(parent) == graph['prior_sha256'], 'directory')
    prior = json.loads(parent)['records']
    eh = ELFFile(BytesIO(m.data)).get_section_by_name('.eh_frame')
    _, records = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in records}
    for va in DEST:
        require([r for r in records if r['start'] < m.fdes[va] and va < r['end']] == [frames[va]],
                'overlap')
    result, repeat = [compare(path, m, eh, frames, prior, graph) for path in args.builds]
    require(result == repeat, 'repeat')
    for va, row in result.items():
        print(va, 'raw', row['raw'], 'placed', len(row['native'])//2, 'fields', len(row['refs']))
    o = Objects(args.control)
    core_object(args.control, o)
    e, index, old = o.text(result[hex(DISPLAY)]['symbol'])
    refs = sorted(o.links(e, index))
    mask = {off+i for off in refs for i in range(4)}
    target = m.read(DISPLAY, 40)
    bad = [i for i, (x, y) in enumerate(zip(old, target, strict=True)) if x != y and i not in mask]
    require(refs == [9, 20, 36] and len(bad) == 17, 'relative lookup control')
    print('old Display offsets', refs, 'unmasked differences', bad)
    require(m.read(0x4ece7b7, 2).hex() == '89fb' and m.read(0x4ece7c7, 2).hex() == '89df'
            and m.read(0x4ece41a, 5).hex() == '40887c2438'
            and m.read(0x4ece43d, 9).hex() == '0f105c24300f115830'
            and m.read(0x4ecdc70, 4).hex() == '488d4738', 'tag through borrowed pointer')
    native = bytes.fromhex(prior['directory']['native'])
    tags = overflow(native)
    for pc in (0x624, 0x63f, 0x643, 0x6c2, 0x6c7, 0x6ca):
        bad_code = bytearray(native)
        bad_code[pc + c.exits.decode(native)[pc].size - 1] ^= 1
        c.exits.reject(lambda: overflow(bytes(bad_code)))
    for a, b in zip(result[hex(KIND)]['refs'][1]['entries'],
                    result[hex(DISPLAY)]['refs'][1]['entries'], strict=True):
        print(a['tag'], a['text'], b['text'])
    print('multiply overflow, all byte inputs', tags.count(1), 'InvalidDigit', tags.count(2), 'PosOverflow')
    print('rejected 264 code mutations, 11 redirected fields, 6 parser changes')
    raw = (json.dumps(dict(sha256=sha, records=result, multiply_overflow=tags,
                           control=dict(source=old.hex(), offsets=refs, differences=bad)),
                      separators=(',', ':'))+'\n').encode()
    output = Path(__file__).with_name('records.json')
    if args.write:
        output.write_bytes(raw)
    require(output.read_bytes() == raw, 'replay')
    print('two matching exports', c.digest(raw))


if __name__ == '__main__':
    main()
