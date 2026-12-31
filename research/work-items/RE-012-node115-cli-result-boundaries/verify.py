"""RE-012. Check both CLI result pairs against the pinned #115 ELF and two real builds."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-002-node115-std-census')]
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require
from census import object_functions
from elf_index import sections

# Each tuple holds the function, its caller, diagnostic, Debug table, panic
# location and drop function. These are linked VAs, never file offsets.
CASES = {
    'action': [(0x2ac9cb0, 0x2ae5159, 0x605cd4, 0x64473c8, 0x6447d28, 0x2ab1b50),
               (0x2cac9f0, 0x2cdf246, 0x60f0b9, 0x644dcf8, 0x644e0c8, 0x2c97880)],
    'generated_wallet': [(0x2ac9c40, 0x2ae5686, 0x605cea, 0x6447368, 0x6447da0, 0x2aadfb0),
                         (0x2cac980, 0x2cdf77d, 0x60f0cf, 0x644dcd8, 0x644e140, 0x2c94df0)],
}
TEXT = {'action': b'could not parse action', 'generated_wallet': b'invalid generated wallet key'}
SLOTS = {0x64e73d8: 0x564a410, 0x64e1380: 0x1588540, 0x64df6a0: 0x1680c30,
         0x64df4c0: 0x1680cab, 0x64dfc18: 0x14566a0, 0x64df4a0: 0x635de30}
CALLS = {
    0x2ae5128: ('ff15', 0x64e73d8), 0x2cdf215: ('ff15', 0x64e73d8),
    0x2ae5144: ('e8', 0x1d77ef0), 0x2cdf231: ('e8', 0x1d77ef0),
    0x2ae5175: ('4c8b3d', 0x64df508), 0x2cdf263: ('4c8b3d', 0x64df508),
    0x2ae5671: ('ff15', 0x64e1380), 0x2cdf768: ('ff15', 0x64e1380),
    0x1d77f3e: ('e8', 0x2bd34f0), 0x1d77f5c: ('ff15', 0x64df508),
    0x1d77fcb: ('e8', 0x1d75420), 0x1d77fe0: ('e8', 0x1dad070),
    0x1457043: ('ff25', 0x64dfc18), 0x2ab1b80: ('e8', 0x2ab0780),
    0x2c978b0: ('e8', 0x2c96c90),
}
OPERANDS = {
    0x2ae512e: '488bb328020000488b9330020000488dbc24d0000000',
    0x2cdf21b: '498bb528020000498b9530020000488dbc2490010000',
    0x2ae517c: 'baf000000041ffd7', 0x2cdf26a: 'baf000000041ffd7',
    0x1d77f43: '813be2000000', 0x1d77f7c: '48be0026000001000000',
    0x1d77f90: '0fb67c0aff4883ff20771d480fa3fe7317',
    0x1d77fd0: '4889430848c703e2000000', 0x1588628: '48c783800000000100000031c0488903',
    0x1588651: '48894308b801000000ebd9',
}


def read(im, addr, n):
    pos = im.offset(addr)
    return im.blob[pos:pos+n]


def rel32(code, addr, field):
    return addr + field + 4 + struct.unpack_from('<i', code, field)[0]


def imported(im, addr, section, kind):
    table = im.named[section]
    for slot, info, _ in struct.iter_unpack('<QQq', read(im, table['address'], table['size'])):
        if slot == addr and info & 0xffffffff == kind:
            row = im.named['.dynsym']['address'] + (info >> 32) * 24
            index, = struct.unpack('<I', read(im, row, 4))
            return read(im, im.named['.dynstr']['address'] + index, 40).split(b'\0')[0].decode()
    raise ValueError(f'missing imported symbol for {addr:#x}')


def context(im, rel):
    for va, dst in SLOTS.items():
        require(rel[va] == dst, 'relative pointer')
    require(imported(im, 0x64df508, '.rela.dyn', 6) == 'memcpy', 'GLOB_DAT')
    jump = read(im, 0x63f0a50, 6)
    slot = rel32(jump, 0x63f0a50, 2)
    require(jump[:2] == b'\xff\x25' and imported(im, slot, '.rela.plt', 7) == '_Unwind_Resume', 'PLT')
    edges = CALLS.copy()
    for pairs in CASES.values():
        for start, caller, *_ in pairs:
            edges[caller] = ('e8', start)
    for drop in (0x2ab1b50, 0x2c97880):
        for offset, op in [(36, 'ff15'), (70, 'ff25'), (89, 'ff15')]:
            edges[drop+offset] = (op, 0x64df4a0)
    raw = {}
    for va, (prefix, dst) in sorted(edges.items()):
        op = bytes.fromhex(prefix)
        code = read(im, va, len(op)+4)
        require(code.startswith(op) and rel32(code, va, len(op)) == dst, f'edge {va:#x}')
        raw[hex(va)] = [code.hex(), hex(dst)]
    for va, value in OPERANDS.items():
        require(read(im, va, len(value)//2).hex() == value, f'operand {va:#x}')
    mask, = struct.unpack('<Q', read(im, 0x1d77f7e, 8))
    spaces = [i for i in range(33) if mask >> i & 1]
    require(spaces == [9, 10, 13, 32], 'parser trailing whitespace')
    fdes = []
    starts = {im.fde(va)[0] for va in edges} | {0x2bd34f0, 0x1588540, 0x5c549d0,
                    0x2aadfb0, 0x2c94df0, 0x2ab0780, 0x2c96c90}
    for start in sorted(starts):
        _, end = im.exact_fde(start)
        fdes.append(dict(start=hex(start), end=hex(end), file_offset=im.offset(start),
                         sha256=digest(read(im, start, end-start))))
    samples = [(0x2ae5128, 0x2ae5184), (0x2cdf215, 0x2cdf272),
               (0x2ae5661, 0x2ae568b), (0x2cdf75b, 0x2cdf782),
               (0x1d77ef0, 0x1d77fe5), (0x15885c8, 0x158865c)]
    return dict(edges=raw, relative={hex(k): hex(v) for k,v in SLOTS.items()},
                imports={'0x64df508': 'memcpy', hex(slot): '_Unwind_Resume'},
                whitespace=spaces, fdes=fdes, samples={hex(a): read(im, a, b-a).hex() for a,b in samples})


def destinations(key, case):
    _, _, msg, vtable, loc, drop = case
    if key == 'action':
        return {25: (9, 0x64df508), 41: (2, msg), 48: (2, vtable), 55: (2, loc),
                71: (9, 0x64df6a0), 86: (4, drop), 94: (4, 0x63f0a50), 100: (9, 0x64df4c0)}
    return {26: (9, 0x64df508), 42: (2, msg), 49: (2, vtable), 56: (2, loc),
            72: (9, 0x64df6a0), 95: (4, 0x63f0a50), 101: (9, 0x64df4c0)}


class Object:
    def __init__(self, raw):
        secs = sections(raw)
        self.funcs = list(object_functions(raw))
        self.data = {s['name']: raw[s['offset']:s['offset']+s['size']] for s in secs}
        self.symbols = []
        names = self.data['.strtab']
        for idx, _, _, sec, value, _ in struct.iter_unpack('<IBBHQQ', self.data['.symtab']):
            label = names[idx:names.index(0, idx)].decode()
            name = secs[sec]['name'] if 0 < sec < len(secs) else ''
            self.symbols.append((label or name, name, value))

    def refs(self, name):
        refs = {}
        for pos, info, disp in struct.iter_unpack('<QQq', self.data.get('.rela'+name, b'')):
            label, sec, value = self.symbols[info >> 32]
            require(pos not in refs, 'duplicate relocation')
            refs[pos] = (info & 0xffffffff, disp, label, sec, value)
        return refs

    def function(self, token):
        (symbol, body, fields), = [(n, b, f) for ns, b, f in self.funcs for n in ns if token in n]
        section, = [s for n, s, _ in self.symbols if n == symbol]
        require(self.data[section] == body, 'complete source FUNC')
        refs = self.refs(section)
        require(fields == sorted((o, k, d) for o, (k, d, *_) in refs.items()), 'complete relocation list')
        return symbol, body, refs

    def location(self, name):
        length, line, column = struct.unpack_from('<QII', self.data[name], 8)
        refs = self.refs(name)
        k, disp, _, sec, value = refs[0]
        require(k == 1 and len(refs) == 1, 'Location path relocation')
        path = self.data[sec][value+disp:value+disp+length].decode()
        require(path.endswith('src/cli.rs'), 'Location path')
        return [path, line, column]

    def vtable(self, name, token):
        refs = self.refs(name)
        require(sorted(refs) == [0, 24] and len(self.data[name]) == 32, 'Debug table layout')
        require(struct.unpack_from('<QQ', self.data[name], 8) == (8, 8), 'error size/alignment')
        for pos, match in [(0, 'drop_in_place'), (24, 'core..fmt..Debug')]:
            k, disp, label, _, value = refs[pos]
            require(k == 1 and disp == value == 0 and token in label and match in label, 'vtable target')
        return [refs[0][2], refs[24][2]]


def compare_one(im, obj, token, start, dst, helpers):
    symbol, body, refs = obj.function(token)
    _, end = im.exact_fde(start)
    require(end-start == len(body), f'extent mismatch {start:#x}')
    target = read(im, start, len(body))
    masks, bindings = [], []
    require(refs.keys() == dst.keys(), 'missing or extra relocation')
    for off, (kind, dest) in dst.items():
        k, addend, label, name, value = refs[off]
        require(k == kind and addend == -4, 'relocation kind or addend')
        require(rel32(target, start, off) == dest, f'wrong destination {start:#x}+{off:#x}')
        if off in helpers:
            require(helpers[off] in label, f'unexpected helper {label}')
        else:
            require(kind == 2 and value == 0 and name in obj.data, 'data operand')
        masks.append(dict(offset=off, kind=k, width=4, addend=addend))
        bindings.append(dict(offset=off, source=label, target=hex(dest)))
    result = compare(body, target, masks)
    require(result['relocation_qualified'], f'unmatched {start:#x}')
    masked = {off+i: off for off in dst for i in range(4)}
    for i in range(len(target)):
        altered = bytearray(target)
        altered[i] ^= 1
        qualified = compare(body, altered, masks)['relocation_qualified']
        require(qualified == (i in masked), 'one-bit mask control')
        if qualified:
            off = masked[i]
            require(rel32(altered, start, off) != dst[off][1], 'displacement control')
    row = dict(start=start, end=end, file_offset=im.offset(start), symbol=symbol,
               target_body_sha256=digest(target), source_body_sha256=digest(body),
               raw_target=target.hex(), comparison=result, relocations=masks, bindings=bindings,
               instruction_mutations_rejected=len(body)-len(masked), binding_mutations_rejected=len(masked))
    return row, body


def result_pair(im, rel, obj, key, case):
    start, caller, msg, vt, loc, drop = case
    action = key == 'action'
    fmt = 0x5c549d0 if action else 0x1457040
    native = im.location(loc, rel)
    require(native == ('node/src/hl_node.rs', *( (214, 56) if action else (322, 63) )), 'panic site')
    require((rel[vt], rel[vt+24]) == (drop, fmt), 'Debug pointers')
    require(struct.unpack('<QQ', read(im, vt+8, 16)) == (8, 8), 'native error layout')
    require(read(im, msg, len(TEXT[key])) == TEXT[key], 'native diagnostic')
    fn = 'node_runtime3cli' + ('13expect_action' if action else '23expect_generated_wallet')
    helpers = {25+int(not action): 'memcpy', 71+int(not action): '13unwrap_failed',
               94+int(not action): '_Unwind_Resume', 100+int(not action): '16panic_in_cleanup'}
    if action:
        helpers[86] = 'drop_in_place$LT$serde_json..error..Error'
    row, body = compare_one(im, obj, fn, start, destinations(key, case), helpers)
    _, _, refs = obj.function(fn)
    message, vtable, panic = (refs[off+int(not action)][3] for off in (41, 48, 55))
    require(obj.data[message] == TEXT[key], 'rebuilt diagnostic')
    source_table = obj.vtable(vtable, 'serde_json..error..Error' if action else 'anyhow..Error')
    if action:
        require(source_table[0] == refs[86][2], 'same cleanup target')
    row.update(boundary=key, caller=hex(caller), diagnostic=TEXT[key].decode(),
               native_location=native, source_location=obj.location(panic),
               debug_table=[hex(drop), 8, 8, hex(fmt)], source_table=source_table)
    return row, body


def evaluate(im, root):
    obj = Object((root / 'cli.o').read_bytes())
    vendor = Object((root / 'anyhow.o').read_bytes())
    rel = im.relative()
    output = bytearray()
    rows = []

    def append(record):
        row, code = record
        row['source_offset'] = len(output)
        output.extend(code)
        rows.append(row)

    for key, pairs in CASES.items():
        for case in pairs:
            append(result_pair(im, rel, obj, key, case))
    for pc, io_drop in [(0x2ab1b50, 0x2ab0780), (0x2c97880, 0x2c96c90)]:
        append(compare_one(im, obj, 'drop_in_place$LT$serde_json..error..Error', pc,
                           {38: (9, 0x64df4a0), 49: (4, io_drop), 72: (9, 0x64df4a0),
                            91: (9, 0x64df4a0), 99: (4, 0x63f0a50)},
                           {38: '_rjem_sdallocx', 49: 'drop_in_place$LT$std..io..error..Error',
                            72: '_rjem_sdallocx', 91: '_rjem_sdallocx', 99: '_Unwind_Resume'}))
    for pc in (0x2aadfb0, 0x2c94df0):
        append(compare_one(im, obj, 'drop_in_place$LT$anyhow..Error', pc, {}, {}))
    append(compare_one(im, vendor, 'core..fmt..Debug$u20$for$u20$anyhow..Error$GT$3fmt', 0x1457040,
                       {5: (9, 0x64dfc18)}, {5: 'anyhow..error..ErrorImpl$GT$5debug'}))
    for row in rows[:4]:
        drop, _, _, fmt = row['debug_table']
        cleanup, = [r for r in rows[4:] if r['start'] == int(drop, 16)]
        require(row['source_table'][0] == '.text.'+cleanup['symbol'], 'matched drop linkage')
        if fmt == '0x1457040':
            require(row['source_table'][1] == rows[-1]['symbol'], 'matched Debug linkage')
    token = 'drop_in_place$LT$std..io..error..Error'
    name, body, _ = obj.function(token)
    gap = dict(symbol=name, source=body.hex(), bytes=len(body),
               target_bytes={hex(pc): im.exact_fde(pc)[1]-pc for pc in (0x2ab0780, 0x2c96c90)})
    return rows, output, gap


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    im = load_image()
    proof = context(im, im.relative())
    for file in ['cli.o', 'anyhow.o']:
        first, second = [d / file for d in args.dirs]
        require(not first.samefile(second), 'separate build outputs')
    a, b = [evaluate(im, d) for d in args.dirs]
    require(a == b, 'two-build comparison')
    rows, data, gap = a
    for label, group in [('runtime', rows[:4]), ('dependencies', rows[4:])]:
        print(label, len(group), 'windows')
        for key in ['bytes', 'raw_equal', 'raw_equal_bytes', 'relocation_bytes', 'equal_non_relocation_bytes']:
            print(key, sum(r['comparison'][key] for r in group))
    doc = dict(target_sha256=SHA256, records=rows, nested_io_drop=gap, **proof)
    for file, text in [('records.json', json.dumps(doc, indent=2, sort_keys=True)+'\n'), ('rebuilt.hex', data.hex()+'\n')]:
        if args.write:
            (HERE / file).write_text(text)
        require((HERE / file).read_text() == text, f'evidence drift in {file}')
    print(SHA256, 'two builds,', len(data), 'byte substitutions checked,', len(proof['edges']), 'edges')


if __name__ == '__main__':
    main()
