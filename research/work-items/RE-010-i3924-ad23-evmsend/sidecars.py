"""Validate formatted-string vtable entries reachable from arm 75.

Keep standard-library comparisons separate from the three caller claims.
"""
import struct
from hashlib import sha256

from byte_progress import compare
import unwind_compare_115 as unwind


# String drop, write_str, write_char, write_fmt, Debug for fmt::Error,
# the reserve helper, the second writer table and the Error literal.
TARGETS = {
    'central': (
        (0x2C934F0, 0x2B7BD40, 0x2B7BC30, 0x2DD34D0, 0x2B7BA60),
        0x231E050, 0x64512E0, 0x60C183,
        (0x2DF70D0, 0x2CEFA50, 0x2CEF940, 0x2DD34D0),
    ),
    'shared': (
        (0x5631720, 0x543C480, 0x543C370, 0x4F2CDB0, 0x543C0A0),
        0x5963A10, 0x649F870, 0x928BFB,
        (0x4F32A80, 0x4EFF4E0, 0x4EFF3D0, 0x4F2CDB0),
    ),
}
ROLES = (
    ('string_drop', 21, 'drop_in_place$LT$alloc..string..String', [(0x10, 9, 'free')]),
    ('write_str', 108, 'Write9write_str', [(0x2E, 9, 'memcpy'), (0x5F, 4, 'reserve')]),
    ('write_char', 270, 'Write10write_char', [(0x71, 4, 'reserve')]),
    ('write_fmt', 19, 'Write9write_fmt', [(9, 2, 'inner_table'), (15, 9, 'write')]),
    ('debug_error', 25, 'ErrorNtB5_5Debug3fmt', [(14, 2, 'literal')]),
)
TOKENS = {
    'free': '_rjem_sdallocx',
    'memcpy': 'memcpy',
    'reserve': '7reserve21do_reserve_and_handle',
    'write': '3fmt5write',
}


def check(test, message):
    if not test:
        raise ValueError(message)


def read(image, section, va, n):
    ix = image._offset(section, va)
    image._offset(section, va + n - 1)
    return image.data[ix:ix+n]


def callbacks(image, mode, source, extra, bindings, table, destinations):
    targets, reserve, inner, literal, nested = TARGETS['central' if mode == 'central' else 'shared']
    destinations = dict(destinations, reserve=reserve, inner_table=inner, literal=literal)
    check(image.fdes[reserve]['end'] == reserve + 142, 'writer reserve FDE')
    check(read(image, '.rodata', literal, 5) == b'Error', 'debug literal')
    check(read(image, '.data.rel.ro', inner, 48) == struct.pack('<6Q', 0, 24, 8, 0, 0, 0),
          'nested writer table')
    positions = (0, 24, 32, 40)
    check(tuple(int(image.slots[inner + j], 16) for j in positions) == nested, 'nested slots')
    check(tuple(int(table['writer'][j], 16) for j in positions) == targets[:4], 'outer slots')
    check(table['debug_error'][24] == hex(targets[4]), 'debug error slot')
    children = {b['role']: b['children'] for b in bindings if 'children' in b}
    names = [children['writer'][str(j)] for j in positions] + [children['debug_error']['24']]
    results = []

    def one(index, va, label):
        role, size, token, sites = ROLES[index]
        expected = names[index]
        check(token in expected, 'wrong writer symbol')
        obj = extra if index == 3 else source
        (_, section, off, n), = [fn for fn in obj.functions() if expected in fn[0]]
        code = obj.section(section)
        check(off == 0 and n == size == len(code), 'writer object extent')
        check(image.fdes[va]['end'] == va + n, 'writer target extent')
        native = image.body(va, n)
        placed = bytearray(code)
        refs = []
        for (pos, (kind, symbol, addend)), (site, k, name) in zip(
                sorted(obj.relocations(section).items()), sites, strict=True):
            check((pos, kind, addend) == (site, k, -4) and code[pos:pos+4] == bytes(4),
                  'unexpected writer relocation')
            symbol_name = obj.symbol(symbol)
            if kind == 2:
                _, _, sub, offset, _ = obj.syms[symbol]
                data = obj.section(sub)[offset:]
                if name == 'literal':
                    check(data.startswith(b'Error'), 'incorrect literal in compiler output')
                else:
                    check(data == struct.pack('<6Q', 0, 24, 8, 0, 0, 0), 'writer constant')
                    entries = obj.relocations(sub)
                    check(tuple(sorted(entries)) == positions, 'nested writer positions')
                    for j, slot in enumerate(positions):
                        ck, cs, ca = entries[slot]
                        check(ck == 1 and ca == 0 and obj.symbol(cs) == names[j],
                              'nested writer symbol')
            else:
                check(TOKENS[name] in symbol_name, 'unexpected writer callee')
            dst = destinations[name]
            struct.pack_into('<i', placed, pos, dst + addend - (va + pos))
            refs.append(dict(offset=pos, width=4, kind=kind, symbol=symbol_name, addend=addend,
                             role=name, target_va=dst))
        score = compare(code, native, refs)
        check(score['relocation_qualified'] and bytes(placed) == native, 'writer placement')
        reason = unwind.cause(obj.frame(section, off), image.frame(va))
        check(reason in ('equal', 'padding'), 'writer frame '+reason)
        results.append(dict(table=label, role=role, target=hex(va), symbol=expected, length=n,
                            target_hex=native.hex(), compiler_hex=code.hex(),
                            comparison=score, relocations=refs, frame=reason))

    for j, addr in enumerate(targets):
        one(j, addr, 'outer' if j < 4 else 'error')
    for j, addr in enumerate(nested[:3]):
        one(j, addr, 'inner')
    return dict(inner_table=hex(inner), reserve=hex(reserve),
                reserve_sha256=sha256(image.body(reserve, 142)).hexdigest(),
                extra_object_sha256=sha256(extra.data).hexdigest(), entries=results)
