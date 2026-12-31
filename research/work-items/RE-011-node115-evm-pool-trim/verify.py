#!/usr/bin/env python3
"""Rebuild and compare the node #115 EVM pool trim."""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

SYMBOL = '8evm_pool4trim4trim17h'
KEY, START, END = 'node115-evm-pool-trim-42119d0', 0x42119d0, 0x4212262
LABEL = 'evm_pool::trim: rebuild a pool from its best 5,000 transactions (0x42119d0)'
CALL_SITES = (0x434dc0e,)  # submission 0x434daa0
# One jump table, indexed by the envelope tag 0..4, used at five places
TABLE_AT = 0x7c761c
TABLE_FIELDS = (0x3f8, 0x41f, 0x435, 0x45c, 0x475)

# Operand by position in the body: (offset, target address or slot, RELATIVE value or import name when it is a slot)
CALLEES = (
    (0x25, 0x5c842e0, None),  # Timespec::now
    (0x4f, 0x64df498, 0x141e264),  # raw_vec::handle_error
    (0x65, 0x64df480, 0x6355830),  # malloc
    (0x145, 0x64df508, 'memcpy'),
    (0x1e9, 0x3904b80, None),  # btree IntoIter::dying_next
    (0x310, 0x4507f0, None),  # constant
    (0x3a8, 0x3d48970, None),  # account read
    (0x3f1, 0x64df4a0, 0x635de30),  # sdallocx
    (0x3f8, TABLE_AT, None),
    (0x522, 0x64ea698, 0x43bc750),  # RawVec::grow_one, 384-byte rows
    (0x539, 0x3d63560, None),  # vec::IntoIter::drop
    (0x55e, 0x458eff0, None),  # VecDeque::drop
    (0x58e, 0x393f740, None),  # btree IntoIter::drop
    (0x67b, 0x4212270, None),  # pool insertion
    (0x6c3, 0x5c84210, None),  # Timespec::sub_timespec
    (0x6c9, 0x64f01c0, None),  # startup cell
    (0x6f1, 0x3d85960, None),  # drop of a row
    (0x73f, 0x4374920, None),  # insertion_sort_shift_left
    (0x769, 0x63fe250, None),  # vtable of the initializer
    (0x770, 0x63fe278, None),  # panic location
    (0x783, 0x64df9f0, 0x5c87d50),  # Once::call
    (0x7a4, 0x64e91d8, 0x36ef0f0),  # driftsort_main
    (0x82c, 0x63f0a50, None),  # _Unwind_Resume
    (0x832, 0x64df4c0, 0x1680cab),  # panic_in_cleanup
    (0x847, 0x4233530, None),  # drop of a transaction
    (0x876, 0x4231e90, None),  # drop of the map iterator
    (0x880, 0x4231730, None),  # drop of the rows
)

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'swapped_arms_rejected',
)


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(digest(data) == TARGET_SHA, 'Target digest differs')
        self.data = data
        self.sections = sections(data)
        rows = [s for s in self.sections if s['name'] == '.rela.dyn']
        require(len(rows) == 1, 'Expected one .rela.dyn')
        names, = [s for s in self.sections if s['name'] == '.dynstr']
        symbols, = [s for s in self.sections if s['name'] == '.dynsym']
        self.relative = {}
        for at in range(rows[0]['offset'], rows[0]['offset'] + rows[0]['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, at)
            if info & 0xffffffff == 8:
                self.relative[slot] = addend
            elif info & 0xffffffff == 6:
                name = names['offset'] + struct.unpack_from('<I', data, symbols['offset'] + 24 * (info >> 32))[0]
                self.relative[slot] = data[name:data.index(b'\0', name)].decode()

    def read(self, va, size):
        for s in self.sections:
            if s['address'] and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped {va:#x}')


def jump_table(heads, body, symbols, text, start, field):
    """Return the arm offsets that one rebuilt table selects for the indices 0..4."""
    def rows(section):
        for i, head in enumerate(heads):
            if head[1] == 4 and head[7] == section:
                data = body(i)
                yield from (struct.unpack_from('<QQq', data, at) for at in range(0, len(data), 24))

    (info, addend), = [(i, a) for o, i, a in rows(text) if o == start + field]
    symbol = symbols[info >> 32]
    first = symbol[4] + addend + 4
    arms = {}
    for offset, info, addend in rows(symbol[3]):
        tag, rest = divmod(offset - first, 4)
        if 0 <= tag < 5 and rest == 0:
            target = symbols[info >> 32]
            require(target[3] == text, 'Jump table leaves the function section')
            arms[tag] = target[4] + addend - 4 * tag - start
    require(sorted(arms) == list(range(5)), 'Jump table is incomplete')
    return [arms[tag] for tag in range(5)]


def object_functions(path):
    """Return the candidate body with its named relocations and jump table arms, if this ELF object defines the trim."""
    data = path.read_bytes()
    if data[:4] != b'\x7fELF':
        return {}
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from('<HHH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]

    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return {}
    strings = body(heads[symtab][6])

    def name(at, table=strings):
        return table[at:table.index(b'\0', at)].decode()

    def raw(symbol):
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))

    symbols = [struct.unpack_from('<IBBHQQ', body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    found = {}
    for symbol in symbols:
        if symbol[1] & 15 != 2 or not symbol[5] or SYMBOL not in name(symbol[0]):
            continue
        require(not found, 'Ambiguous candidate symbol')
        _, _, _, index, value, size = symbol
        relocations = []
        for i, head in enumerate(heads):
            if head[1] != 4 or head[7] != index:
                continue
            rows = body(i)
            for at in range(0, len(rows), 24):
                offset, info, addend = struct.unpack_from('<QQq', rows, at)
                if value <= offset < value + size:
                    relocations.append({
                        'offset': offset - value,
                        'width': 4,
                        'kind': info & 0xffffffff,
                        'addend': addend,
                        'symbol': raw(symbols[info >> 32]),
                    })
        relocations.sort(key=lambda r: r['offset'])
        arms = [jump_table(heads, body, symbols, index, value, field) for field in TABLE_FIELDS]
        found[KEY] = (body(index)[value:value + size], relocations, arms)
    return found


def number_symbols(bodies):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups = {}
    out = []
    for raw_body, relocations, arms in bodies:
        new_rels = []
        for r in relocations:
            rc = dict(r)
            short = re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', rc['symbol'])
            short = re.sub(r'\.LCPI\d+_', '.LCPI_', short)
            short = re.sub(r'(?<=C)s[0-9A-Za-z]*_(?=\d)', '', short)  # v0 crate disambiguator
            short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', short))
            seen = groups.setdefault(short, [])
            if rc['symbol'] not in seen:
                seen.append(rc['symbol'])
            rc['symbol'] = f'{short}#{seen.index(rc["symbol"]) + 1}'
            new_rels.append(rc)
        out.append((raw_body, new_rels, arms))
    return out


def rebuild():
    """Compile the harness once."""
    with tempfile.TemporaryDirectory(prefix='evm-pool-trim-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp + '/out')
        # The linker is a no-op: the external symbols stay undefined and only objects are compared.
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--quiet',
                        '--manifest-path', str(PACKET / 'harness/Cargo.toml'),
                        '--', '-Csave-temps', '-Clinker=true'], check=True, env=env)
        found = {}
        for path in sorted(Path(tmp).glob('out/release/deps/evm_pool*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
    require(set(found) == {KEY}, 'Missing candidate body')
    return number_symbols([found[KEY]])[0]


def operands(image, item):
    """Every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for r in item[1]:
        field = START + r['offset']
        destination = field + struct.unpack('<i', image.read(field, 4))[0] - r['addend']
        require(bound.setdefault(r['symbol'], destination) == destination,
                f'{r["symbol"]} selects two target addresses')
    require(len(set(bound.values())) == len(bound), 'Two symbols select one target address')
    return {name: hex(va) for name, va in sorted(bound.items())}


def check_callees(image, relocations, bound):
    """Check target facts that relocation masks would otherwise hide."""
    require(len(bound) == len(CALLEES), 'Unexpected operand count')
    names = {r['offset']: r['symbol'] for r in relocations}
    facts = {}
    for offset, va, selected in CALLEES:
        require(offset in names and int(bound[names[offset]], 16) == va, f'Operand at {offset:#x} differs')
        require(selected is None or image.relative.get(va) == selected, f'Slot at {offset:#x} selects another function')
        facts[hex(offset)] = selected if isinstance(selected, str) else hex(va if selected is None else selected)
    require(len({names[row[0]] for row in CALLEES}) == len(CALLEES), 'One operand is listed twice')
    return facts


def check_arms(image, arms):
    """The node's jump table must select the same arm for every tag, at each of the five uses."""
    node = [TABLE_AT + v - START for v in struct.unpack('<5i', image.read(TABLE_AT, 20))]
    require(arms == [node] * len(TABLE_FIELDS), 'Jump table differs')


def check_calls(image):
    for site in CALL_SITES:
        call = image.read(site, 5)
        require(call[0] == 0xe8 and site + 5 + struct.unpack('<i', call[1:])[0] == START, 'Call site differs')


def build_records(image, item):
    body, relocations, arms = item
    check_arms(image, arms)
    check_calls(image)
    bound = operands(image, item)
    facts = check_callees(image, relocations, bound)
    _, rows = eh_frame_records(image.data, image.sections)
    require([r['end'] for r in rows if r['start'] == START] == [END], 'The body is not one complete FDE')
    target = image.read(START, END - START)
    result = compare(body, target, relocations)
    require(result['relocation_qualified'], 'The body differs outside relocations')
    return {
        'schema_version': 1,
        'packet': PACKET.name,
        'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
        'operand_targets': bound,
        'callee_facts': facts,
        'table_arms': arms,
        'records': [{
            'id': KEY,
            'label': LABEL,
            'component': 'evm',
            'start': START,
            'end': END,
            'source_offset': 0,
            'target_body_sha256': digest(target),
            'source_body_sha256': digest(body),
            'relocations': relocations,
            'comparison': result,
        }],
    }


def load(recorded):
    data = (PACKET / 'body.bin').read_bytes()
    require(len(data) == END - START, 'body.bin length differs')
    return data, recorded['records'][0]['relocations'], recorded['table_arms']


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, item):
    body, rels, arms = item
    target = image.read(START, len(body))
    bound = operands(image, item)
    split = [dict(r) for r in rels]
    split[0]['symbol'] = next(r['symbol'] for r in rels if r['symbol'] != rels[0]['symbol'])
    # Exchange the two drops of a row and of a transaction
    one, two = (next(n for n, v in bound.items() if v == va) for va in ('0x3d85960', '0x4233530'))
    wrong = dict(bound, **{one: bound[two], two: bound[one]})
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, rels)),
        not compare(body, image.read(START + 16, len(body)), rels)['relocation_qualified'],
        not compare(body, target, rels[1:])['relocation_qualified'],
        rejected(lambda: operands(image, (body, split, arms))),
        rejected(lambda: check_callees(image, rels, wrong)),
        rejected(lambda: check_arms(image, [row[::-1] for row in arms])),
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rebuild, then write body.bin and records.json')
    ap.add_argument('--rebuild', action='store_true', help='also reproduce the committed body from source')
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        item = rebuild()
        (PACKET / 'body.bin').write_bytes(item[0])
        (PACKET / 'records.json').write_text(json.dumps(build_records(image, item), indent=2) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_221_0104)
    item = load(recorded)
    if args.rebuild:
        require(rebuild() == item, 'Rebuild differs from the committed body')
    require(build_records(image, item) == recorded, 'Recorded comparison differs')
    controls(image, item)
    c = recorded['records'][0]['comparison']
    print(f'PASS {START:#x}..{END:#x}: {c["bytes"]} bytes, {c["raw_equal_bytes"]} raw-equal, '
          f'{len(item[1])} relocations, 0 other differences, {len(recorded["operand_targets"])} operand bindings, {len(CONTROLS)} controls'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
