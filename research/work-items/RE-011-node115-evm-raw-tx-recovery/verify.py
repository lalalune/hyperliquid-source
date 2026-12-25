#!/usr/bin/env python3
"""Rebuild and compare the node #115 decoder of raw signed transactions with sender recovery, FDE 0x22def80."""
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

# (id, label, start, end, symbol_substring)
BODIES = (
    ('node115-evm-raw-tx-recovery-22def80',
     'recover_raw_transaction::<EthereumTxEnvelope<TxEip4844>>: EIP-2718 decoding and sender recovery (0x22def80)',
     0x22def80, 0x22e040d, 'recover_raw_transaction17h'),
)
CALL_SITES = (0x2a1de99,)  # in the raw transaction action arm 0x2a1dd50
# Two jump tables: operand, table address, meaning of the index
TABLES = (
    (0x54, 0x5e99a4),  # transaction type byte 0..4
    (0xd90, 0x5e99b8),  # envelope tag 0..4
)

# Operand by position in the body: (offset, target address or slot, RELATIVE value or import name when it is a slot)
CALLEES = (
    (0x54, 0x5e99a4, None),  # both jump tables
    (0x6b, 0x64df950, 0x1431c20),  # TxLegacy::rlp_decode_with_signature
    (0x127, 0x2987a00, None),  # rlp_decode_signed: EIP-2930, EIP-1559, EIP-4844, EIP-7702
    (0x20c, 0x2987130, None),
    (0x2fd, 0x29875e0, None),
    (0x3de, 0x2986c90, None),
    (0x1bb, 0x64df508, 'memcpy'),
    (0x1ea, 0x22fb3f0, None),  # drops of a decoded transaction of the wrong type, same order
    (0x2db, 0x22fb2f0, None),
    (0x39b, 0x230fe00, None),
    (0x4c3, 0x230fec0, None),
    (0xa31, 0x5ea8ff, None),  # "unexpected tx type"
    (0xbd5, 0x23001a0, None),  # drop of the envelope
    (0xda6, 0x29867d0, None),  # encoded_for_signing: legacy, EIP-7702, EIP-1559, EIP-2930
    (0xff2, 0x2986a70, None),
    (0x1082, 0x2986900, None),
    (0x118d, 0x2986660, None),
    (0x1112, 0x2986420, None),  # signature_hash of EIP-4844
    (0xdbb, 0x26746c0, None),  # keccak256::<Vec<u8>>
    (0xe24, 0x64dfa08, 0x1436380),  # secp256k1::recover_signer_unchecked
    (0x1200, 0x63f4e48, None),  # vtable of the recovery error
    (0x1294, 0x64df4a0, 0x635de30),  # sdallocx
    (0x1310, 0x4507f0, None),
    (0x1383, 0x230d060, None),  # drop of the error
    (0x13b2, 0x5eb26c, None),  # message text
    (0x13b9, 0x642de88, None),  # panic location
    (0x13c4, 0x64df6b8, 0x1680e80),
    (0x13fd, 0x63f0a50, None),  # _Unwind_Resume
    (0x1434, 0x64df4c0, 0x1680cab),
)
TEXTS = (
    (0x5ea8ff, b'unexpected tx type'),
    (0x5eb26c, b'internal error: entered unreachable code: invalid Once state'),
)

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'swapped_tables_rejected',
)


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


ARMS = {}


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
    """Return candidate FUNC bodies and named relocations from one ELF object."""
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
    for row in BODIES:
        hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and row[4] in name(s[0])]
        if not hits:
            continue
        require(len(hits) == 1, f'Ambiguous candidate symbol {row[4]}')
        _, _, _, index, value, size = hits[0]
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
        found[row[0]] = (body(index)[value:value + size], relocations)
        ARMS[row[0]] = [jump_table(heads, body, symbols, index, value, field) for field, _ in TABLES]
    return found


def number_symbols(bodies):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups = {}
    out = []
    for raw_body, relocations in bodies:
        new_rels = []
        for r in relocations:
            rc = dict(r)
            short = re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', rc['symbol'])
            short = re.sub(r'\.LCPI\d+_', '.LCPI_', short)
            short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', short))
            seen = groups.setdefault(short, [])
            if rc['symbol'] not in seen:
                seen.append(rc['symbol'])
            rc['symbol'] = f'{short}#{seen.index(rc["symbol"]) + 1}'
            new_rels.append(rc)
        out.append((raw_body, new_rels))
    return out


def cargo(*extra, visit):
    with tempfile.TemporaryDirectory(prefix='evm-raw-tx-recovery-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home',
                   CARGO_TARGET_DIR=tmp + '/out')
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--quiet',
                              '--manifest-path', str(PACKET / 'harness/Cargo.toml'), *extra],
                             check=True, env=env)
        return visit(Path(tmp) / 'out/release/deps')


def rebuild():
    def visit(deps):
        found = {}
        for path in sorted(deps.glob('*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == {row[0] for row in BODIES}, 'Missing candidate body')
        return number_symbols([found[row[0]] for row in BODIES])
    # The linker is a no-op: the `_rjem_*` symbols stay undefined and only objects are compared.
    return cargo('--', '-Csave-temps', '-Clinker=true', visit=visit)


def operands(image, bodies):
    """Across all bodies, every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for row, (_, relocations) in zip(BODIES, bodies, strict=True):
        for r in relocations:
            field = row[2] + r['offset']
            value = struct.unpack('<i', image.read(field, 4))[0] - r['addend']
            destination = field + value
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
    for va, text in TEXTS:
        require(image.read(va, len(text)) == text, 'Message text differs')
    return facts


def check_arms(image, arms):
    """The node's jump tables must select the same arm for every index."""
    node = [[table + v - BODIES[0][2] for v in struct.unpack('<5i', image.read(table, 20))] for _, table in TABLES]
    require(node == arms, 'Jump table differs')


def build_records(image, bodies, arms):
    check_arms(image, arms)
    _, rows = eh_frame_records(image.data, image.sections)
    for site in CALL_SITES:
        call = image.read(site, 5)
        require(call[0] == 0xe8 and site + 5 + struct.unpack('<i', call[1:])[0] == BODIES[0][2], 'Call site differs')
    bound = operands(image, bodies)
    records, offset = [], 0
    for (key, label, start, end, _), (body, relocations) in zip(BODIES, bodies, strict=True):
        require([r['end'] for r in rows if r['start'] == start] == [end], f'{key} is not one complete FDE')
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result['relocation_qualified'], f'{key} differs outside relocations')
        records.append({
            'id': key,
            'label': label,
            'component': 'evm',
            'dependency': 'vendored-crates',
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
        'callee_facts': check_callees(image, bodies[0][1], bound),
        'table_arms': arms,
        'records': records,
    }


def load(recorded):
    data = (PACKET / 'body.bin').read_bytes()
    require(len(data) == sum(r['end'] - r['start'] for r in recorded['records']), 'body.bin length differs')
    return [(data[r['source_offset']:r['source_offset'] + r['end'] - r['start']], r['relocations'])
            for r in recorded['records']]


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, bodies, recorded_arms):
    body, rels = bodies[0]
    start, size = BODIES[0][2], len(body)
    target = image.read(start, size)
    bound = operands(image, bodies)
    split = [dict(r) for r in rels]
    split[0]['symbol'] = next(r['symbol'] for r in rels if r['symbol'] != rels[0]['symbol'])
    arms = recorded_arms
    swapped = [arms[1], arms[0]]
    wrong = dict(bound, **{next(k for k, v in bound.items() if v == '0x2986900'): '0x2986a70'})
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, rels)),
        not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
        not compare(body, target, rels[1:])['relocation_qualified'],
        rejected(lambda: operands(image, [(body, split)])),
        rejected(lambda: check_callees(image, rels, wrong)),
        rejected(lambda: check_arms(image, swapped)),
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rebuild, then write body.bin and records.json')
    ap.add_argument('--rebuild', action='store_true', help='also reproduce the committed bodies from source')
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        bodies = rebuild()
        (PACKET / 'body.bin').write_bytes(b''.join(b for b, _ in bodies))
        arms = ARMS[BODIES[0][0]]
        (PACKET / 'records.json').write_text(json.dumps(build_records(image, bodies, arms), indent=2) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text())
    bodies = load(recorded)
    if args.rebuild:
        require(rebuild() == bodies, 'Rebuild differs from the committed bodies')
        require(ARMS[BODIES[0][0]] == recorded['table_arms'], 'Rebuilt jump table differs')
    require(build_records(image, bodies, recorded['table_arms']) == recorded, 'Recorded comparison differs')
    controls(image, bodies, recorded['table_arms'])
    total_b = sum(r['comparison']['bytes'] for r in recorded['records'])
    total_raw = sum(r['comparison']['raw_equal_bytes'] for r in recorded['records'])
    total_rel = sum(len(r['relocations']) for r in recorded['records'])
    for r in recorded['records']:
        c = r['comparison']
        print(f'PASS {r["start"]:#x}..{r["end"]:#x}: {c["bytes"]} bytes, {c["raw_equal_bytes"]} raw-equal, '
              f'{len(r["relocations"])} relocations, 0 other differences')
    print(f'PASS {len(recorded["records"])} FDEs ({total_b} B, {total_raw} raw-equal, {total_rel} relocations), '
          f'{len(recorded["operand_targets"])} operand bindings, {len(CONTROLS)} controls'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
