#!/usr/bin/env python3
"""Rebuild and compare the node #115 sealed block clones with inlined header, FDEs 0x2a1ec90 and 0x430aad0."""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

SYMBOL = ('evm_block_clone_inline_header..SealedBlock$LT$T$C$H$GT$$'
          'u20$as$u20$core..clone..Clone$GT$5clone')
# (id, label, start, end, cargo features)
BODIES = (
    ('node115-evm-block-clone-inline-header-2a1ec90',
     'clone of a sealed block with the header clone inlined (0x2a1ec90)',
     0x2a1ec90, 0x2a1f3a8, ''),
    ('node115-evm-block-clone-inline-header-430aad0',
     'clone of a sealed block with the header clone inlined late (0x430aad0)',
     0x430aad0, 0x430b287, 'late_header'),
)
# The first three are in the unmatched 0x29a6b90, the others in the registered JSON and MessagePack
# block writers 0x4212780 and 0x4212b50.
CALL_SITES = ((0x29a939e, 0x29a95a3, 0x29a95f1), (0x42127a2, 0x4212b6d))
# The two `Vec::clone` symbols differ only by hash; they are numbered by first use.
# (symbol substring, target address or slot in each body, RELATIVE value or imported name of a slot)
CALLEES = (
    ('T$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5cloneE#1', (0x2322710, 0x3da0cd0), None),
    ('T$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5cloneE#2', (0x2322f80, 0x3da2320), None),
    ('Vec$LT$evm_block_clone_inline_header..Tx', (0x29e5db0, 0x4231800), None),
    ('Vec$LT$alloy_consensus..block..header..Header', (0x29f26d0, 0x4234030), None),
    ('_rjem_malloc', (0x64df480, 0x64df480), 0x6355830),
    ('handle_error', (0x64df498, 0x64df498), 0x141e264),
    ('panic_in_cleanup', (0x64df4c0, 0x64df4c0), 0x1680cab),
    ('memcpy', (0x64df508, 0x64df508), 'memcpy'),
    ('_Unwind_Resume', (0x63f0a50, 0x63f0a50), None),
)
CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'other_withdrawal_row_size_rejected',
)


def _strict_object_pairs_224_0234(pairs):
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


def object_function(path):
    """Return the candidate FUNC body and named relocations from one ELF object, if it has them."""
    data = path.read_bytes()
    if data[:4] != b'\x7fELF':
        return None
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from('<HHH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]

    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return None
    strings = body(heads[symtab][6])

    def name(at, table=strings):
        return table[at:table.index(b'\0', at)].decode()

    def raw(symbol):
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))

    symbols = [struct.unpack_from('<IBBHQQ', body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and SYMBOL in name(s[0])]
    if not hits:
        return None
    require(len(hits) == 1, 'Ambiguous candidate symbol')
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
    return body(index)[value:value + size], relocations


def number_symbols(raw_body, relocations):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups, numbered = {}, []
    for r in relocations:
        short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', r['symbol']))
        seen = groups.setdefault(short, [])
        if r['symbol'] not in seen:
            seen.append(r['symbol'])
        numbered.append(dict(r, symbol=f'{short}#{seen.index(r["symbol"]) + 1}'))
    return raw_body, numbered


def cargo(command, *extra, capture=False, visit=None):
    with tempfile.TemporaryDirectory(prefix='evm-block-clone-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home',
                   CARGO_TARGET_DIR=tmp + '/out')
        run = subprocess.run(['cargo', '+1.95.0', command, '--release', '--offline', '--locked', '--quiet',
                              '--manifest-path', str(PACKET / 'harness/Cargo.toml'), *extra],
                             check=True, env=env, stdout=subprocess.PIPE if capture else None, text=True)
        return visit(Path(tmp) / 'out/release/deps') if visit else run.stdout


def rebuild_one(features):
    def visit(deps):
        found = [item for path in sorted(deps.glob('evm_block_clone_inline_header-*.o'))
                 if (item := object_function(path))]
        require(found and all(item == found[0] for item in found), 'Missing or ambiguous candidate body')
        return number_symbols(*found[0])
    # The linker is a no-op: the `_rjem_*` symbols stay undefined and only objects are compared.
    return cargo('rustc', '--features', features, '--', '-Csave-temps', '-Clinker=true', visit=visit)


def rebuild():
    with ThreadPoolExecutor(len(BODIES)) as pool:
        return list(pool.map(rebuild_one, [row[4] for row in BODIES]))


def operands(image, row, relocations):
    """Every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for r in relocations:
        field = row[2] + r['offset']
        destination = field + struct.unpack('<i', image.read(field, 4))[0] - r['addend']
        require(bound.setdefault(r['symbol'], destination) == destination,
                f'{r["symbol"]} selects two target addresses')
    require(len(set(bound.values())) == len(bound), 'Two symbols select one target address')
    return {name: hex(va) for name, va in sorted(bound.items())}


def check_callees(image, which, bound):
    """Check target facts that relocation masks would otherwise hide."""
    require(len(bound) == len(CALLEES), 'Unexpected operand count')
    facts = {}
    for part, places, selected in CALLEES:
        hits = [int(v, 16) for key, v in bound.items() if part in key]
        require(hits == [places[which]], f'Operand {part} differs: {[hex(h) for h in hits]}')
        require(selected is None or image.relative.get(places[which]) == selected,
                f'Slot of {part} selects another function')
        facts[part] = selected if isinstance(selected, str) else hex(selected or places[which])
    return facts


def check_callers(image):
    """Find every direct call in `.text`."""
    text, = [s for s in image.sections if s['name'] == '.text']
    code = image.data[text['offset']:text['offset'] + text['size']]
    sites, at = [[] for _ in BODIES], code.find(b'\xe8')
    starts = [row[2] for row in BODIES]
    while at != -1 and at + 5 <= len(code):
        called = text['address'] + at + 5 + struct.unpack_from('<i', code, at + 1)[0]
        if called in starts:
            sites[starts.index(called)].append(text['address'] + at)
        at = code.find(b'\xe8', at + 1)
    require(tuple(map(tuple, sites)) == CALL_SITES, 'Direct calls differ')
    return [[hex(site) for site in row] for row in sites]


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    call_sites = check_callers(image)
    records, offset = [], 0
    for which, (row, (body, relocations)) in enumerate(zip(BODIES, bodies, strict=True)):
        key, label, start, end, features = row
        require([r['end'] for r in rows if r['start'] == start] == [end], f'{key} is not one complete FDE')
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result['relocation_qualified'], f'{key} differs outside relocations')
        bound = operands(image, row, relocations)
        records.append({
            'id': key,
            'label': label,
            'component': 'evm',
            'start': start,
            'end': end,
            'features': features,
            'source_offset': offset,
            'target_body_sha256': digest(target),
            'source_body_sha256': digest(body),
            'operand_targets': bound,
            'callee_facts': check_callees(image, which, bound),
            'call_sites': call_sites[which],
            'relocations': relocations,
            'comparison': result,
        })
        offset += len(body)
    return {
        'schema_version': 1,
        'packet': PACKET.name,
        'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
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
    for which, (at, (body, rels)) in enumerate(zip(BODIES, bodies, strict=True)):
        start, size = at[2], len(body)
        target = image.read(start, size)
        bound = operands(image, at, rels)
        split = [dict(r) for r in rels]
        split[0]['symbol'] = next(r['symbol'] for r in rels if r['symbol'] != rels[0]['symbol'])
        # The withdrawal row is 48 bytes: length << 4, then times 3. Scale 5 would mean 80 bytes.
        row = bytes.fromhex('4c8d3c40')
        require(body.count(row) == 1, 'Withdrawal row size differs')
        other_row = body.replace(row, bytes.fromhex('4c8d3c80'))
        first = next(k for k in bound if 'T$C$A$GT' in k)
        results = (
            not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
            rejected(lambda: compare(body[:-1], target, rels)),
            not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
            not compare(body, target, rels[1:])['relocation_qualified'],
            rejected(lambda: operands(image, at, split)),
            rejected(lambda: check_callees(image, which, dict(bound, **{first: '0x232a940'}))),
            not compare(other_row, target, rels)['relocation_qualified'],
        )
        for name, ok in zip(CONTROLS, results, strict=True):
            require(ok, f'Control failed: {name} at {start:#x}')


def check_behavior():
    rows = [f'{sealed} {n} {withdrawals} true'
            for sealed in ('false', 'true') for n in (0, 1, 3) for withdrawals in (-1, 0, 2)]
    with ThreadPoolExecutor(len(BODIES)) as pool:
        runs = list(pool.map(lambda row: cargo('run', '--features', f'run,{row[4]}', capture=True).splitlines(), BODIES))
    require(runs == [rows] * len(BODIES), 'Executed clones differ')
    return len(rows) * len(BODIES)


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
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
    bodies = load(recorded)
    if args.rebuild:
        require(rebuild() == bodies, 'Rebuild differs from the committed bodies')
        print(f'PASS {check_behavior()} executed clones equal their source')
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
          f'{sum(len(r["operand_targets"]) for r in recorded["records"])} operand bindings, '
          f'{len(CONTROLS) * len(BODIES)} controls'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
