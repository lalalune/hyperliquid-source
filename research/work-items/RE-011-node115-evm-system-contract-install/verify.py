#!/usr/bin/env python3
"""Rebuild and compare the node #115 system contract installer, FDE 0x434d2c0."""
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
    ('node115-evm-system-contract-install-434d2c0',
     'Install one system contract in the EVM state, with the wrapped HYPE slots (0x434d2c0)',
     0x434d2c0, 0x434d930, '7install'),
)

# (symbol part, target address or slot, RELATIVE value or import name when it is a slot)
CALLEES = (
    ('9keccak256', 0x467ed80, None),
    ('11get_account', 0x3d48970, None),
    ('8get_code', 0x3d48830, None),
    ('8new_code', 0x4325cd0, None),
    ('12replace_code', 0x3c28a90, None),
    ('15replace_account', 0x3c28d80, None),
    ('14remove_account', 0x3c27ba0, None),
    ('13remove_prefix', 0x3c27d10, None),
    ('11remove_slot', 0x3c27a20, None),
    ('12replace_slot', 0x3c287d0, None),
    ('OnceLock', 0x4350478, None),
    ('drop_slow', 0x64e4fa8, 0x5bde820),
    ('_rjem_sdallocx', 0x64df4a0, 0x635de30),
    ('bcmp', 0x64df9f8, 'bcmp'),
    ('slice_index_fail', 0x64df570, 0x16817e0),
    ('panic_in_cleanup', 0x64df4c0, 0x1680cab),
    ('_Unwind_Resume', 0x63f0a50, None),
)
LOCATION = 0x6485ee0  # panic location of the slice index

KECCAK_EMPTY = bytes.fromhex('c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def short_string(text):
    """A short Solidity string as a little-endian word."""
    return (text.ljust(31, b'\0') + bytes([2 * len(text)]))[::-1]


NAME, SYMBOL = short_string(b'Wrapped HYPE'), short_string(b'WHYPE')
# Constants behind the relocations: target address and content.
CONSTANTS = {
    0x457f80: bytes(32),
    0x4585a0: KECCAK_EMPTY,
    0x4582a0: NAME,
    0x458780: SYMBOL,
    0x450d20: b'\x55' * 16,
    0x4524f0: b'\x55' * 4 + bytes(12),
    0x4513f0: NAME[16:],
    0x45a0b4: NAME[:4],
    0x456540: SYMBOL[16:],
    0x45a120: SYMBOL[:4],
}

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'other_slot_index_rejected',
    'wrong_constant_rejected',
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
    return found


def object_constants(path):
    """Return the defined constants of one object as {symbol name: bytes up to the end of its section}."""
    data = path.read_bytes()
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, _ = struct.unpack_from('<HHH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]
    table = next(h for h in heads if h[1] == 2)
    strings = heads[table[6]][4]
    out = {}
    for at in range(table[4], table[4] + table[5], 24):
        name, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', data, at)
        name = data[strings + name:data.index(b'\0', strings + name)].decode()
        if ('anon.' in name or '.LCPI' in name) and 0 < index < count:
            out[name] = data[heads[index][4] + value:heads[index][4] + heads[index][5]]
    return out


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
    with tempfile.TemporaryDirectory(prefix='evm-system-contract-install-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home',
                   CARGO_TARGET_DIR=tmp + '/out')
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--quiet',
                              '--manifest-path', str(PACKET / 'harness/Cargo.toml'), *extra],
                             check=True, env=env)
        return visit(Path(tmp) / 'out/release/deps')


def check_object_constants(deps, relocations):
    """The constants of the rebuilt objects have the content that the target has at the same operand."""
    target = Image(TARGET.read_bytes())
    # `.LCPI` names repeat between objects, so take those of the object that holds the function.
    local, shared = {}, {}
    for path in sorted(deps.glob('*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            values = object_constants(path)
            shared.update({k: v for k, v in values.items() if 'anon.' in k})
            if path.name.startswith('evm_contract_install-') and object_functions(path):
                local = {k: v for k, v in values.items() if '.LCPI' in k}
    checked = set()
    for r in relocations:
        if 'anon.' not in r['symbol'] and '.LCPI' not in r['symbol']:
            continue
        field = BODIES[0][2] + r['offset']
        va = field + struct.unpack('<i', target.read(field, 4))[0] - r['addend']
        if va != LOCATION:
            value = (local if '.LCPI' in r['symbol'] else shared)[r['symbol']]
            require(value.startswith(CONSTANTS[va]), f'Constant {r["symbol"]} differs')
            checked.add(va)
    require(checked == set(CONSTANTS), 'Not every constant was compared')


def rebuild():
    def visit(deps):
        found = {}
        for path in sorted(deps.glob('evm_contract_install-*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == {row[0] for row in BODIES}, 'Missing candidate body')
        check_object_constants(deps, found[BODIES[0][0]][1])
        return number_symbols([found[row[0]] for row in BODIES])
    # The linker is a no-op: the `_rjem_*` symbols stay undefined and only objects are compared.
    return cargo('--', '-Csave-temps', '-Clinker=true', visit=visit)


def operands(image, bodies):
    """Every symbol selects one target value. Distinct symbols select distinct values, except that the empty
    code hash is one constant in the target and one per compiled module in the harness."""
    bound = {}
    for row, (_, relocations) in zip(BODIES, bodies, strict=True):
        for r in relocations:
            field = row[2] + r['offset']
            value = struct.unpack('<i', image.read(field, 4))[0] - r['addend']
            destination = field + value
            require(bound.setdefault(r['symbol'], destination) == destination,
                    f'{r["symbol"]} selects two target addresses')
    once = [va for va in bound.values() if CONSTANTS.get(va) != KECCAK_EMPTY]
    require(len(set(once)) == len(once), 'Two symbols select one target address')
    return {name: hex(va) for name, va in sorted(bound.items())}


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    facts = {}
    data = {LOCATION, *CONSTANTS}
    require({int(v, 16) for v in bound.values()} == {va for _, va, _ in CALLEES} | data, 'Operand targets differ')
    for va, value in CONSTANTS.items():
        require(image.read(va, len(value)) == value, f'Constant at {va:#x} differs')
    for part, va, selected in CALLEES:
        hits = [int(v, 16) for key, v in bound.items() if part in key and int(v, 16) not in data]
        require(hits == [va], f'Operand {part} differs: {[hex(h) for h in hits]}')
        require(selected is None or image.relative.get(va) == selected, f'Slot of {part} selects another function')
        facts[part] = selected if isinstance(selected, str) else hex(va if selected is None else selected)
    return facts


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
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
        'callee_facts': check_callees(image, bound),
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


def controls(image, bodies):
    body, rels = bodies[0]
    start, size = BODIES[0][2], len(body)
    target = image.read(start, size)
    bound = operands(image, bodies)
    split = [dict(r) for r in rels]
    split[0]['symbol'] = next(r['symbol'] for r in rels if r['symbol'] != rels[0]['symbol'])
    index = bytes.fromhex('48c7042402000000')  # mov qword ptr [rsp], 2
    require(body.count(index) == 1, 'Slot index 2 differs')
    other = body.replace(index, bytes.fromhex('48c7042403000000'))
    account = next(k for k in bound if 'replace_account' in k)
    zero = next(k for k, v in bound.items() if v == hex(0x457f80))
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, rels)),
        not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
        not compare(body, target, rels[1:])['relocation_qualified'],
        rejected(lambda: operands(image, [(body, split)])),
        rejected(lambda: check_callees(image, dict(bound, **{account: hex(0x3c287d0)}))),
        not compare(other, target, rels)['relocation_qualified'],
        rejected(lambda: check_callees(image, dict(bound, **{zero: hex(0x4582a0)}))),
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
        (PACKET / 'records.json').write_text(json.dumps(build_records(image, bodies), indent=2) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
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
          f'{len(recorded["operand_targets"])} operand bindings, {len(CONTROLS)} controls'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
