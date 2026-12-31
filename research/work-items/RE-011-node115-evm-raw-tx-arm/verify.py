#!/usr/bin/env python3
"""Rebuild and compare the three node #115 copies of the raw EVM transaction action."""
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

CRATE = 'evm_raw_tx_arm'
# v0 symbol of one instance: arm::evm_raw_tx::<ext::Central> or ::<ext::Recording>
SYMBOL = re.compile(r'^_RINv.*3arm10evm_raw_tx.*3ext\d+(Central|Recording)E')
LABEL = 'evm_raw_tx: the raw EVM transaction action '
# (id, label, start, end, state type)
BODIES = (
    ('node115-evm-raw-tx-arm-2a1dd50', LABEL + '(0x2a1dd50)', 0x2a1dd50, 0x2a1eb71, 'Central'),
    ('node115-evm-raw-tx-arm-4fb8990', LABEL + '(0x4fb8990, second copy)', 0x4fb8990, 0x4fb97b1, 'Central'),
    ('node115-evm-raw-tx-arm-4fb7b60', LABEL + '(0x4fb7b60, recording state)', 0x4fb7b60, 0x4fb8981, 'Recording'),
)
CALL_SITES = ((0x2bdc55d, 0x2c1c547), (0x5550057, 0x55fa459), (0x54fa717, 0x55fb529))
# Four jump tables per copy, all indexed by the envelope tag 0..4: operand in the body, distance from the first table
TABLES = ((0x65b, 0), (0x72c, 20), (0x77c, 40), (0x941, 60))
TABLE_AT = (0x6013c0, 0x9195b0, 0x919560)

# Operand by position in the body: (offset, target address or slot, RELATIVE value or import name when it is a slot)
SHARED = (
    (0x3f, 0x64e5be8, 0x46f3fc0),  # chain configuration with the deployers
    (0x56, 0x64dfb50, 'memcmp'),
    (0x10c, 0x64e4e38, 0x36c8430),  # active validator test
    (0x15b, 0x4507f0, None),  # constant
    (0x397, 0x64df508, 'memcpy'),
    (0x70d, 0x64e2200, 0x46f3eb0),  # chain specification
    (0x8ce, 0x64e6ff0, 0x5be3cd0),  # initial gas
    (0x932, 0x64e6ff8, 0x434d930),  # account view
    (0xbdd, 0x4210fa0, None),  # pending pool check
    (0xcc0, 0x64e7000, 0x434daa0),  # submission
    (0xe17, 0x63f0a50, None),  # _Unwind_Resume
    (0xe1d, 0x64df4c0, 0x1680cab),
)
# recover_raw_transaction, residual account test, user entry, or_default, transaction drop, user lookup, U256 product,
# U256 overflowing_add, first jump table
OWN_AT = (0x14a, 0x4a6, 0x4f1, 0x4fe, 0x5eb, 0x61e, 0xa2f, 0xa68, 0x65b)
OWN = (
    (0x22def80, 0x2c6f7c0, 0x2db5da0, 0x2424400, 0x29e3f40, 0x2db04b0, 0x29b07e0, 0x29fc880, 0x6013c0),
    (0x5ae6250, 0x55ffa50, 0x4dc91f0, 0x4da56b0, 0x4f30850, 0x4dc0680, 0x4f0dfb0, 0x4fb12f0, 0x9195b0),
    (0x5ae6250, 0x55ffa50, 0x4dc91f0, 0x4da56b0, 0x4f30850, 0x4dc0680, 0x4f0dfb0, 0x4fb12f0, 0x919560),
)
CALLEES = tuple(SHARED + tuple((at, va, None) for at, va in zip(OWN_AT, own, strict=True)) for own in OWN)

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'swapped_tables_rejected',
)


def _strict_object_pairs_219_0004(pairs):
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
    """Return the candidate bodies with their named relocations and jump table arms from one ELF object, by state type."""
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
        match = SYMBOL.match(name(symbol[0]))
        if symbol[1] & 15 != 2 or not symbol[5] or not match:
            continue
        require(match[1] not in found, 'Ambiguous candidate symbol')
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
        arms = [jump_table(heads, body, symbols, index, value, field) for field, _ in TABLES]
        found[match[1]] = (body(index)[value:value + size], relocations, arms)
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
    """Compile the harness once. The two central copies in the node are the same instance."""
    with tempfile.TemporaryDirectory(prefix='evm-raw-tx-arm-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp + '/out')
        # The linker is a no-op: the external symbols stay undefined and only objects are compared.
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--quiet',
                        '--manifest-path', str(PACKET / 'harness/Cargo.toml'),
                        '--', '-Csave-temps', '-Clinker=true', '-Csymbol-mangling-version=v0'], check=True, env=env)
        found = {}
        for path in sorted(Path(tmp).glob(f'out/release/deps/{CRATE}-*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
    require(set(found) == {'Central', 'Recording'}, 'Missing candidate body')
    return [number_symbols([found[row[4]]])[0] for row in BODIES]


def operands(image, which, body):
    """Within one body, every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for r in body[1]:
        field = BODIES[which][2] + r['offset']
        destination = field + struct.unpack('<i', image.read(field, 4))[0] - r['addend']
        require(bound.setdefault(r['symbol'], destination) == destination,
                f'{r["symbol"]} selects two target addresses')
    require(len(set(bound.values())) == len(bound), 'Two symbols select one target address')
    return {name: hex(va) for name, va in sorted(bound.items())}


def check_callees(image, which, relocations, bound):
    """Check target facts that relocation masks would otherwise hide."""
    rows = CALLEES[which]
    require(len(bound) == len(rows), 'Unexpected operand count')
    names = {r['offset']: r['symbol'] for r in relocations}
    facts = {}
    for offset, va, selected in rows:
        require(offset in names and int(bound[names[offset]], 16) == va, f'Operand at {offset:#x} differs')
        require(selected is None or image.relative.get(va) == selected, f'Slot at {offset:#x} selects another function')
        facts[hex(offset)] = selected if isinstance(selected, str) else hex(va if selected is None else selected)
    require(len({names[row[0]] for row in rows}) == len(rows), 'One operand is listed twice')
    return facts


def check_arms(image, which, arms):
    """The node's jump tables must select the same arm for every index."""
    node = [[table + v - BODIES[which][2] for v in struct.unpack('<5i', image.read(table, 20))]
            for table in (TABLE_AT[which] + step for _, step in TABLES)]
    require(node == arms, 'Jump table differs')


def check_calls(image, which):
    for site in CALL_SITES[which]:
        call = image.read(site, 5)
        require(call[0] == 0xe8 and site + 5 + struct.unpack('<i', call[1:])[0] == BODIES[which][2],
                'Call site differs')


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    records, offset, bound, facts, tables = [], 0, {}, {}, {}
    for which, ((key, label, start, end, _), item) in enumerate(zip(BODIES, bodies, strict=True)):
        body, relocations, tables[key] = item
        check_arms(image, which, tables[key])
        check_calls(image, which)
        bound[key] = operands(image, which, item)
        facts[key] = check_callees(image, which, relocations, bound[key])
        require([r['end'] for r in rows if r['start'] == start] == [end], f'{key} is not one complete FDE')
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result['relocation_qualified'], f'{key} differs outside relocations')
        records.append({
            'id': key,
            'label': label,
            'component': 'evm',
            'start': start,
            'end': end,
            'source_offset': offset,
            'target_body_sha256': digest(target),
            'source_body_sha256': digest(body),
            'relocations': relocations,
            'comparison': result,
        })
        offset += len(body)
    return {
        'schema_version': 1,
        'packet': PACKET.name,
        'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
        'operand_targets': bound,
        'callee_facts': facts,
        'table_arms': tables,
        'records': records,
    }


def load(recorded):
    data = (PACKET / 'body.bin').read_bytes()
    require(len(data) == sum(r['end'] - r['start'] for r in recorded['records']), 'body.bin length differs')
    return [(data[r['source_offset']:r['source_offset'] + r['end'] - r['start']], r['relocations'],
             recorded['table_arms'][r['id']])
            for r in recorded['records']]


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, bodies):
    for which, ((key, _, start, _, _), item) in enumerate(zip(BODIES, bodies, strict=True)):
        body, rels, arms = item
        size = len(body)
        target = image.read(start, size)
        bound = operands(image, which, item)
        split = [dict(r) for r in rels]
        split[0]['symbol'] = next(r['symbol'] for r in rels if r['symbol'] != rels[0]['symbol'])
        # Exchange the user lookup and the residual account test
        one, two = (next(n for n, v in bound.items() if v == hex(OWN[which][i])) for i in (5, 1))
        wrong = dict(bound, **{one: bound[two], two: bound[one]})
        results = (
            not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
            rejected(lambda: compare(body[:-1], target, rels)),
            not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
            not compare(body, target, rels[1:])['relocation_qualified'],
            rejected(lambda: operands(image, which, (body, split, arms))),
            rejected(lambda: check_callees(image, which, rels, wrong)),
            rejected(lambda: check_arms(image, which, arms[::-1])),
        )
        for name, ok in zip(CONTROLS, results, strict=True):
            require(ok, f'Control failed: {name} on {key}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rebuild, then write body.bin and records.json')
    ap.add_argument('--rebuild', action='store_true', help='also reproduce the committed bodies from source')
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        bodies = rebuild()
        (PACKET / 'body.bin').write_bytes(b''.join(item[0] for item in bodies))
        (PACKET / 'records.json').write_text(json.dumps(build_records(image, bodies), indent=2) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
    bodies = load(recorded)
    if args.rebuild:
        require(rebuild() == bodies, 'Rebuild differs from the committed bodies')
    require(build_records(image, bodies) == recorded, 'Recorded comparison differs')
    controls(image, bodies)
    total_b = sum(r['comparison']['bytes'] for r in recorded['records'])
    total_raw = sum(r['comparison']['raw_equal_bytes'] for r in recorded['records'])
    total_rel = sum(len(r['relocations']) for r in recorded['records'])
    for r in recorded['records']:
        c = r['comparison']
        print(f'PASS {r["start"]:#x}..{r["end"]:#x}: {c["bytes"]} bytes, {c["raw_equal_bytes"]} raw-equal, '
              f'{len(r["relocations"])} relocations, 0 other differences')
    print(f'PASS {len(recorded["records"])} FDEs ({total_b} B, {total_raw} raw-equal, {total_rel} relocations), '
          f'{sum(map(len, recorded["operand_targets"].values()))} operand bindings, {len(CONTROLS)} controls each'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
