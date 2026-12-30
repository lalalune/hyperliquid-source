#!/usr/bin/env python3
"""Rebuild and compare the node #115 account store, FDE 0x38c2a40."""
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
    ('node115-evm-account-put-38c2a40',
     'store one account and its code in the EVM state (0x38c2a40)',
     0x38c2a40, 0x38c2df9, 'evm_account_put11put_account'),
)

# (symbol substring, target address or slot, RELATIVE value when it is a slot)
CALLEES = (
    ('8code_key', 0x3d48680, None),
    ('10get_pinned', 0x3d5e960, None),
    ('13destroy_slice', 0x64e61b8, 0x5d35010),
    ('12replace_code', 0x3c28a90, None),
    ('15replace_account', 0x3c28d80, None),
    ('14remove_account', 0x3c27ba0, None),
    ('13remove_prefix', 0x3c27d10, None),
    ('OnceLock$LT$T$GT$10initialize', 0x4350478, None),
    ('Arc$LT$T$C$A$GT$9drop_slow', 0x64e4fa8, 0x5bde820),
    ('_rjem_sdallocx', 0x64df4a0, 0x635de30),
    ('panic_in_cleanup', 0x64df4c0, 0x1680cab),
    ('_Unwind_Resume', 0x63f0a50, None),
    ('.LCPI', 0x452020, None),
    ('.LCPI', 0x4537f0, None),
    ('literal', 0x4585a0, None),
)

# Keccak-256 of the empty string.
KECCAK_EMPTY = bytes.fromhex('c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
LITERALS = ((0x4537f0, KECCAK_EMPTY[:16]), (0x452020, KECCAK_EMPTY[16:]), (0x4585a0, KECCAK_EMPTY))

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'other_slots_offset_rejected',
    'wrong_literal_rejected',
    'write_despite_row_rejected',
)


def _strict_object_pairs_214_2134(pairs):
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
        copies = []
        for _, _, _, index, value, size in hits:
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
            copies.append((body(index)[value:value + size], relocations))
        require(all(c == copies[0] for c in copies), f'Unequal copies of {row[4]}')
        found[row[0]] = copies[0]
    return found


def number_symbols(bodies):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups = {}
    out = []
    for raw_body, relocations in bodies:
        new_rels = []
        for r in relocations:
            rc = dict(r)
            short = re.sub(r'.*anon\.[0-9a-f]{32}\.\d+(\.llvm\.\d+)?$', 'literal', rc['symbol'])
            short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', short))
            seen = groups.setdefault(short, [])
            if rc['symbol'] not in seen:
                seen.append(rc['symbol'])
            rc['symbol'] = f'{short}#{seen.index(rc["symbol"]) + 1}'
            new_rels.append(rc)
        out.append((raw_body, new_rels))
    return out


def cargo(command, *extra, capture=False, visit=None):
    with tempfile.TemporaryDirectory(prefix='evm-account-put-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home',
                   CARGO_TARGET_DIR=tmp + '/out')
        run = subprocess.run(['cargo', '+1.95.0', command, '--release', '--offline', '--locked', '--quiet',
                              '--manifest-path', str(PACKET / 'harness/Cargo.toml'), *extra],
                             check=True, env=env, stdout=subprocess.PIPE if capture else None, text=True)
        return visit(Path(tmp) / 'out/release/deps') if visit else run.stdout


def rebuild():
    def visit(deps):
        found = {}
        for path in sorted(deps.glob('evm_account_put-*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == {row[0] for row in BODIES}, 'Missing candidate body')
        return number_symbols([found[row[0]] for row in BODIES])
    # The linker is a no-op: the `_rjem_*` symbols stay undefined and only objects are compared.
    return cargo('rustc', '--', '-Csave-temps', '-Clinker=true', visit=visit)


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


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    require(len(bound) == len(CALLEES), 'Unexpected operand count')
    facts = {}
    for part, va, selected in CALLEES:
        hits = sorted(int(v, 16) for key, v in bound.items() if part in key)
        want = sorted(v for name, v, _ in CALLEES if name == part)
        require(hits == want, f'Operand {part} differs: {[hex(h) for h in hits]}')
        require(selected is None or image.relative.get(va) == selected, f'Slot of {part} selects another function')
        facts[f'{part} {va:#x}'] = hex(va if selected is None else selected)
    return facts


def check_literals(image, literals=LITERALS):
    for va, value in literals:
        require(image.read(va, len(value)) == value, f'Literal {va:#x} differs')


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    bound = operands(image, bodies)
    check_literals(image)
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
    # Offset of the slot map inside the state.
    field = struct.pack('<I', 0x1210)
    require(body.count(field) == 1, 'Slot map offset differs')
    other = body.replace(field, struct.pack('<I', 0x1218))
    # The jump taken after a present row is released skips the code write. Target the write instead.
    require(body[0x1e2:0x1e4] == b'\xeb\x4a', 'Jump past the code write differs')
    write = body[:0x1e3] + b'\x0f' + body[0x1e4:]
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, rels)),
        not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
        not compare(body, target, rels[1:])['relocation_qualified'],
        rejected(lambda: operands(image, [(body, split)])),
        rejected(lambda: check_callees(image, dict(bound, **{next(k for k in bound if 'remove_prefix' in k): '0x3c27d20'}))),
        not compare(other, target, rels)['relocation_qualified'],
        rejected(lambda: check_literals(image, ((0x4585a0, bytes(32)),))),
        not compare(write, target, rels)['relocation_qualified'],
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def expected():
    """The same store written as a plain model; hashes are named by their first limb."""
    empty = '3c23f7860146d2c5'
    for row in range(3):
        for size in (None, 0, 5):
            for given in ('0', empty, '7'):
                for balance, nonce in ((0, 0), (3, 0), (0, 4)):
                    ops, name = [], given
                    if size:
                        name = '5' if given in ('0', empty) else given
                        ops += [f'key {name}', 'get 33']
                        # Row 1 is present; 0 is missing and 2 is a failed read.
                        if row != 1:
                            ops.append(f'code {name} 5 refs 3')
                    elif given == '0':
                        name = empty
                    if balance == nonce == 0 and name == empty:
                        ops += ['remove 9', 'slots 9 20']
                    else:
                        ops.append(f'put 9 {name} {balance} {nonce}')
                    refs = 0 if size is None else 1
                    yield f'{row} {"; ".join(ops)} | {name} {balance} {nonce} refs {refs}'


def check_behavior():
    rows = list(expected())
    require(cargo('run', '--features', 'run', capture=True).splitlines() == rows, 'Executed stores differ')
    return len(rows)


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
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_214_2134)
    bodies = load(recorded)
    if args.rebuild:
        require(rebuild() == bodies, 'Rebuild differs from the committed bodies')
        print(f'PASS {check_behavior()} executed stores give the operations of a separate model')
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
