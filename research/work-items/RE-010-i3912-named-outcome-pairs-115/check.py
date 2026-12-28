"""#3912. Follow RegisterQuestion -> namedOutcomes -> both families of rmp helpers."""
from collections import Counter
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

ITEMS = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ITEMS / name) for name in (
    'RE-010-alt-action-serializers', 'RE-010-i3912-action-wire-closing-table')]
import rebuild as rb
import close
from byte_progress import compare, digest, require

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Parent, child field, child, FDE length, rebuilt length.
PATHS = [(0x44bfe10, 460, 0x419a670, 1062, 1152), (0x44bfa30, 575, 0x419c5c0, 1157, 1180)]
STRINGS = (0x41c6110, 0x41c6610)
HELPERS = {0x3d50270: 'write_array_len', 0x3d50540: 'write_array_len',
           0x41c6110: 'write_str', 0x41c6610: 'write_str', 0x43bd910: 'do_reserve_and_handle',
           0x41acd70: 'SerializeSeq$GT$3end', 0x41acea0: 'SerializeSeq$GT$3end',
           0x3d4f6d0: 'write_map_len'}
GOT = {0x64df480: ('_rjem_malloc', 0x6355830), 0x64df4a0: ('_rjem_sdallocx', 0x635de30),
       0x64df520: ('panic_const_add_overflow', 0x1681da0), 0x64df498: ('handle_error', 0x141e264)}
UNWIND, MESSAGE, LOCATION = 0x63f0a50, 0x7c65df, 0x6481ff8


def check_location(path, name, offset):
    """Resolve the relocation inside the Location as well as the reference to it."""
    with path.open('rb') as file:
        elf = ELFFile(file)
        symbols = elf.get_section_by_name('.symtab')
        [symbol] = symbols.get_symbol_by_name(name)
        section = elf.get_section(symbol['st_shndx'])
        fields = elf.get_section_by_name('.rela' + section.name)
        [field] = [r for r in fields.iter_relocations() if r['r_offset'] == symbol['st_value'] + offset]
        loc = symbols.get_symbol(field['r_info_sym'])
        require((field['r_info_type'], field['r_addend'], loc['st_value']) == (2, -4, 0), 'Location field')
        data = elf.get_section(loc['st_shndx'])
        zero, length, line, column = struct.unpack('<QQII', data.data())
        require((zero, line, column) == (0, 525, 17), 'compiled overflow site')
        [ptr] = elf.get_section_by_name('.rela' + data.name).iter_relocations()
        require((ptr['r_offset'], ptr['r_info_type'], ptr['r_addend']) == (0, 1, 0), 'filename field')
        filename = symbols.get_symbol(ptr['r_info_sym'])
        start = filename['st_value']
        raw = elf.get_section(filename['st_shndx']).data()[start:start+length]
        require(len(raw) == length and raw.endswith(b'/rmp-serde-1.3.0/src/encode.rs'), 'compiled filename')


def objects(folder):
    functions = {}
    for path in sorted(folder.glob('*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for name, body, fields in rb.read_object(path)[0]:
            if not any(k in name for k in (*HELPERS.values(), 'RegisterQuestion', 'serialize_newtype_struct', 'write_uint')):
                continue
            require(name not in functions or functions[name] == (body, fields), 'ambiguous function')
            if 'serialize_newtype_struct' in name and len(body) in (1152, 1180):
                [offset] = [r['offset'] for r, (kind, _) in fields if kind == 'data']
                check_location(path, name, offset)
            functions[name] = body, fields
    return functions


def target(node, va):
    return node.body(va, node.ends[va])


def qualify(node, va, obj, report):
    body, fields = obj
    native = target(node, va)
    rel = [r for r, _ in fields]
    result = compare(body, native, rel)
    require(result['relocation_qualified'], hex(va))
    operands = node.operands(va, node.ends[va])
    require(list(operands) == [r['offset'] for r in rel], 'field starts')
    if report:
        print(hex(va), 'bytes', len(body), 'raw', result['raw_equal_bytes'],
              'fixed', result['non_relocation_bytes'], 'RELA', [r['offset'] for r in rel],
              'diff', result['raw_difference_offsets'])
        for i in range(len(rel)):
            require(not compare(body, native, rel[:i] + rel[i+1:])['relocation_qualified'], 'omitted field')
        require(not compare(body, bytes([native[0] ^ 1]) + native[1:], rel)['relocation_qualified'], 'entry')
    return operands


def parent_edges(node, functions, parent, at, child, report):
    roots = []
    for name, obj in functions.items():
        if 'RegisterQuestion' not in name or '9serialize17' not in name or len(obj[0]) != len(target(node, parent)):
            continue
        operands = qualify(node, parent, obj, report and not roots)
        for field, (kind, ref) in obj[1]:
            offset = field['offset']
            use, to = operands[offset]
            if kind == 'bytes':
                data = bytes.fromhex(ref)
                require(data and node.body(to, to + len(data)) == data, 'parent literal')
            else:
                require(use == 'call' and kind == 'symbol' and ref in functions, 'parent call')
                if offset == at:
                    require(to == child and 'serialize_newtype_struct' in ref, 'newtype edge')
                    roots.append(functions[ref])
                elif 'write_uint' in ref:
                    require((to, len(functions[ref][0])) in ((0x3d51450, 926), (0x3d517e0, 1966)), 'uint')
                else:
                    require(HELPERS[to] in ref, 'parent helper')
                    qualify(node, to, functions[ref], False)
    require(len(roots) == (1 if at == 460 else 2), 'all parent candidates')
    return roots


def rows(node, body, calls):
    """Check each contiguous pair of string loads, including the advanced-cursor form."""
    ins = list(node.md.disasm(body, 0))
    require(sum(i.size for i in ins) == len(body), 'decode')
    for mnemonic, operands in [('cmp', 'rcx, 0xa'), ('movabs', 'rax, 0x757274537478455f'),
                               ('xor', 'rcx, 0x7463'), ('shr', 'rax, 0x20')]:
        require(any(i.mnemonic == mnemonic and i.op_str == operands for i in ins), operands)
    for field in ('[r8 + 8]', '[r8 + 0x10]'):
        require(any(i.mnemonic == 'mov' and i.op_str.endswith(field) for i in ins), field)
    owned = 0x41acd70 in calls.values()
    markers = [i for i in ins if i.mnemonic == 'mov' and i.op_str.startswith('byte ptr [')
               and i.op_str.endswith(', 0x92')]
    require(len(markers) == (4 if owned else 1), 'two-item array markers')
    [alloc] = [j for j, i in enumerate(ins) if i.mnemonic == 'call' and calls.get(i.address + 2) == 0x64df480]
    require(ins[alloc-1].op_str == 'edi, 0x80' and ins[alloc+1].op_str == 'rax, rax'
            and ins[alloc+2].mnemonic == 'je', '128-byte allocation')
    [limit] = [j for j, i in enumerate(ins) if i.mnemonic == 'cmp' and i.op_str == 'eax, -1']
    jump, step = ins[limit+1:limit+3]
    require(jump.mnemonic == 'je' and step.mnemonic == 'inc' and step.op_str == 'eax', 'checked count')
    fail = jump.operands[0].imm
    require(calls.get(fail + 3) == LOCATION and calls.get(fail + 9) == 0x64df520, 'overflow edge')
    require(any(i.mnemonic == 'add' and i.op_str.endswith(', 0x30') for i in ins), 'row advance')
    found = []
    checks = []
    for j, i in enumerate(ins):
        if calls.get(i.address + 1) not in STRINGS or i.mnemonic != 'call':
            continue
        pair = []
        for op, reg in zip(ins[j-3:j-1], ('rsi', 'rdx'), strict=True):
            require(op.mnemonic == 'mov' and op.op_str.startswith(reg + ', qword ptr ['), 'row argument')
            m = op.operands[1].mem
            pair.append((m.base, m.index, m.scale, m.disp))
        require(ins[j+1].mnemonic == 'cmp' and ins[j+1].op_str == 'rax, 2'
                and any(op.mnemonic in ('je', 'jne') for op in ins[j+2:j+4]), 'write result')
        checks.append(ins[j+1].address + ins[j+1].size - 1)
        found.append((calls[i.address+1], pair))
    require(len(found) == 8, 'four string pairs')
    for (a, left), (b, right) in zip(found[::2], found[1::2], strict=True):
        require(a == b and len({m[:3] for m in left+right}) == 1, 'pair base')
        require([m[3] for m in left+right] in ([8, 16, 32, 40], [-40, -32, -16, -8]), 'pair offsets')
    return checks


def controls(node, native, calls, checks):
    for at in checks:
        changed = bytearray(native)
        changed[at] ^= 1
        try:
            rows(node, bytes(changed), calls)
        except ValueError as exc:
            require(str(exc) == 'write result', 'unexpected control failure')
        else:
            raise ValueError('missed string result mutation')
    print('rejected changed result at', checks)


def resolve(node, functions, helpers, ref):
    kind, name = ref
    if kind == 'bytes':
        require(bytes.fromhex(name) == b'expected tuple', 'error literal')
        return MESSAGE
    if kind == 'data':
        return LOCATION
    require(kind == 'symbol', 'unexpected reference')
    if name == '_Unwind_Resume':
        return UNWIND
    for slot, (part, _) in GOT.items():
        if part in name:
            return slot
    body, fields = functions[name]
    # Two different 713-byte writers exist. Select by symbol and compare the whole body.
    matches = [a for a, part in HELPERS.items() if part in name and len(body) == node.ends[a]-a
               and compare(body, target(node, a), [f for f, _ in fields])['relocation_qualified']]
    require(len(matches) == 1, 'helper identity')
    va = matches[0]
    qualify(node, va, functions[name], va not in helpers)
    helpers.add(va)
    return va


def run(folder):
    node = close.Node()
    require(digest(node.data) == SHA, 'node #115')
    print('Linux x86-64 node #115', SHA)
    require(node.body(MESSAGE, MESSAGE+14) == b'expected tuple', 'target error')
    require(struct.unpack('<QQII', node.body(LOCATION, LOCATION+24)) == (0, 61, 525, 17), 'Location')
    kind, path = node.dynamic[LOCATION]
    require(kind == 8 and node.body(path, path+61).endswith(b'/rmp-serde/src/encode.rs'), 'encode.rs')
    for slot, (part, dest) in GOT.items():
        require(node.dynamic[slot] == (8, dest), part)
    helpers = set()
    pair, double = (objects(folder / mode) for mode in ('pair', 'double'))
    for parent, at, child, extent, built in PATHS:
        native = target(node, child)
        require(len(native) == extent, 'FDE')
        calls = {k: to for k, (_, to) in node.operands(child, node.ends[child]).items()}
        print(hex(child), 'FDE', extent, digest(native), 'fields', ' '.join(f'{k}:{v:x}' for k,v in calls.items()))
        require(len(calls) == 22, 'child references')
        controls(node, native, calls, rows(node, native, calls))
        roots = parent_edges(node, pair, parent, at, child, True)
        for index, (body, fields) in enumerate(roots):
            require(len(body) == built, 'candidate extent changed')
            mapped = {r['offset']: resolve(node, pair, helpers, ref) for r, ref in fields}
            require(Counter(mapped.values()) == Counter(calls.values()), 'role counts')
            rows(node, body, mapped)
            if not index:
                print('object', built, digest(body), 'fields', ' '.join(f'{k}:{v:x}' for k,v in mapped.items()))
                print('encode.rs 525:17, file paths differ')
                print('different extents, no byte credit, parent candidates', len(roots))
        control = parent_edges(node, double, parent, at, child, False)
        sizes = sorted(len(b) for b, _ in control)
        require(sizes == ([728] if at == 460 else [728, 915]), 'double pair control')
        require(all(sum('write_str' in (n or '') for _, (_, n) in fields) != 8 for _, fields in control), 'control calls')
        print('96-byte rows also match parent, children', sizes, 'fail eight string calls')
    require(helpers == set(HELPERS) - {0x3d4f6d0}, 'seven nested helpers')
    print('parent map length helper')
    [obj] = [o for n, o in pair.items() if 'write_map_len' in n and len(o[0]) == 713]
    qualify(node, 0x3d4f6d0, obj, True)


if __name__ == '__main__':
    run(Path(sys.argv[1]))
