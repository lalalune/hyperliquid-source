#!/usr/bin/env python3
"""Rebuild and compare the node #115 checked balance read, FDE 0x5ace330."""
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
    ('node115-evm-checked-balance-5ace330',
     'contract balance of an address, checked against its storage slot (0x5ace330)',
     0x5ace330, 0x5ace708, 'try_trait..Wrapped$LT$T$C$A$C$F$GT$$u20$as$u20$core..ops..function..FnMut'),
)

# (symbol substring, target address or slot, RELATIVE value when it is a slot)
CALLEES = (
    ('read_balance', 0x4345480, None),
    ('KECCAK_ASM_SHA3_absorb', 0x64df7c8, 0x633a380),
    ('KECCAK_ASM_SHA3_squeeze', 0x64df7d0, 0x633a460),
    ('literal#1', 0x457580, None),
    ('literal#2', 0x458560, None),
    ('read_storage', 0x64e6cc8, 0x434cff0),
)
# Address constants of the callers 0x5480650 and 0x5480200, and the literal that holds their slot.
SLOT_OWNERS = ((0x929a78, 0x457580), (0x929a8c, 0x458560))

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'other_mapping_slot_rejected',
)


def _strict_object_pairs_220_0034(pairs):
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
        # The two placeholder callers each get a copy of the closure. The copies must be equal.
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
    with tempfile.TemporaryDirectory(prefix='evm-checked-balance-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home',
                   CARGO_TARGET_DIR=tmp + '/out')
        run = subprocess.run(['cargo', '+1.95.0', command, '--release', '--offline', '--locked', '--quiet',
                              '--manifest-path', str(PACKET / 'harness/Cargo.toml'), *extra],
                             check=True, env=env, stdout=subprocess.PIPE if capture else None, text=True)
        return visit(Path(tmp) / 'out/release/deps') if visit else run.stdout


def rebuild():
    def visit(deps):
        found = {}
        for path in sorted(deps.glob('evm_checked_balance-*.o')):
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


def keccak256(data):
    """Plain Keccak-256, independent of the compared source."""
    mask = 2**64 - 1
    pad = bytearray(136 - len(data) % 136)
    pad[0] ^= 1
    pad[-1] ^= 0x80
    data = bytes(data) + bytes(pad)
    a = [0] * 25

    def rol(v, n):
        return (v << n | v >> (64 - n)) & mask if n else v
    for at in range(0, len(data), 136):
        for i in range(17):
            a[i] ^= int.from_bytes(data[at + 8 * i:at + 8 * i + 8], 'little')
        lfsr = 1
        for _ in range(24):
            c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
            a = [v ^ c[(i + 4) % 5] ^ rol(c[(i + 1) % 5], 1) for i, v in enumerate(a)]
            x, y, lane = 1, 0, a[1]
            for t in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                a[x + 5 * y], lane = rol(lane, (t + 1) * (t + 2) // 2 % 64), a[x + 5 * y]
            a = [a[i] ^ ~a[i - i % 5 + (i + 1) % 5] & a[i - i % 5 + (i + 2) % 5] & mask for i in range(25)]
            for j in range(7):
                if lfsr & 1:
                    a[0] ^= 1 << (1 << j) - 1
                lfsr = lfsr << 1 & 0xff ^ (0x71 if lfsr & 0x80 else 0)
    return b''.join(v.to_bytes(8, 'little') for v in a[:4])


def balance_slot(owner, slot=9):
    return keccak256(bytes(12) + owner + slot.to_bytes(32, 'big'))


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    require(len(bound) == len(CALLEES), 'Unexpected operand count')
    facts = {}
    for part, va, selected in CALLEES:
        hits = [int(v, 16) for key, v in bound.items() if part in key]
        require(hits == [va], f'Operand {part} differs: {[hex(h) for h in hits]}')
        require(selected is None or image.relative.get(va) == selected, f'Slot of {part} selects another function')
        facts[part] = selected if isinstance(selected, str) else hex(va if selected is None else selected)
    for owner, literal in SLOT_OWNERS:
        require(balance_slot(image.read(owner, 20)) == image.read(literal, 32), f'{literal:#x} is not the slot of {owner:#x}')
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
    # `mov byte ptr [rsp+0x1af], 9`: last byte of the hashed key, the mapping's slot number.
    slot = bytes.fromhex('c68424af01000009')
    require(body.count(slot) == 1, 'Mapping slot store differs')
    other = body.replace(slot, slot[:-1] + b'\0')
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, rels)),
        not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
        not compare(body, target, rels[1:])['relocation_qualified'],
        rejected(lambda: operands(image, [(body, split)])),
        rejected(lambda: check_callees(image, dict(bound, **{next(k for k in bound if 'read_storage' in k): '0x64e7060'}))),
        not compare(other, target, rels)['relocation_qualified'],
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def expected(image):
    account = bytes(i * 11 & 0xff for i in range(20))
    yield f'empty {keccak256(b"").hex()}'
    yield f'long {keccak256(bytes([3]) * 300).hex()}'
    yield f'slot {balance_slot(account).hex()}'
    slots = [balance_slot(account)] + [image.read(at, 32) for _, at in SLOT_OWNERS]
    for chain in range(4):
        wanted = slots[max(0, chain - 1)]
        for n, slot in enumerate(slots):
            for m, value in enumerate((None, [1, 2, 3, 4], [1, 2, 3, 5])):
                shown = f'Some({value})' if value else 'None'
                # Another owner is never checked; the account needs the same value in its slot.
                agrees = slot == wanted and m == 1
                yield f'{chain} {n} {m} {shown if agrees else "None"} {shown} {str(agrees).lower()}'


def check_behavior(image):
    rows = list(expected(image))
    require(cargo('run', '--features', 'run', capture=True).splitlines() == rows, 'Executed queries differ')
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
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    bodies = load(recorded)
    if args.rebuild:
        require(rebuild() == bodies, 'Rebuild differs from the committed bodies')
        print(f'PASS {check_behavior(image)} executed checks agree with the Python model')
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
