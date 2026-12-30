#!/usr/bin/env python3
"""Rebuild and compare node #115 EVM state slot store, FDE 0x3d49270..0x3d49a55 (2,021 B)."""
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

# (id, label, start, end, symbol substring, substring of one relocation that selects the instance)
BODIES = (
    ('node115-fp-abci-lthash-store-3d49270', 'store one storage slot row in an EVM state table (0x3d49270)',
     0x3d49270, 0x3d49a55, 'Table$LT$K$GT$5store17h', '..SlotVal$u20$as'),
)

# (symbol substring, target address or GOT slot, selected function or import when it is a GOT slot)
CALLEES = (
    ('11search_tree', 0x35bfa90, None),
    ('14or_insert_with', 0x3704210, None),
    ('drop_in_place$LT$$u5b$alloc..vec..Vec', 0x3d54580, None),
    ('drop_in_place$LT$std..io..error..Error', 0x3d57fc0, None),
    ('5rocks5write', 0x3d5eba0, None),
    ('Concat', 0x3d9e820, None),
    ('..SlotVal$u20$as', 0x43c43a0, None),
    ('SlotKey$u20$as$u20$evm_slot_store..Key$GT$6record', 0x452a5c0, None),
    ('5clock', 0x5c842e0, None),
    ('_Unwind_Resume', 0x63f0a50, None),
    ('_rjem_malloc', 0x64df480, 0x6355830),
    ('7raw_vec12handle_error', 0x64df498, 0x141e264),
    ('_rjem_sdallocx', 0x64df4a0, 0x635de30),
    ('memcpy', 0x64df508, 'memcpy'),
    ('ext_now', 0x64e0990, 0x1629690),
    ('rocksdb_writebatch_destroy', 0x64e6f80, 0x5d3a910),
    ('rocksdb_writebatch_create', 0x64e7390, 0x5d34a00),
    ('rocksdb_writebatch_put', 0x64e7398, 0x5d34a50),
)

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'other_serializer_rejected',
    'box_allocation_error_rejected',
    'moved_mode_group_rejected',
    'swapped_progress_kind_rejected',
    'altered_slot_key_size_rejected',
)


def _strict_object_pairs_212_2034(pairs):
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
            if any(row[5] in r['symbol'] for r in relocations):
                copies.append((body(index)[value:value + size], relocations))
        if not copies:
            continue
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
    with tempfile.TemporaryDirectory(prefix='evm-slot-store-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home',
                   CARGO_TARGET_DIR=tmp + '/out')
        run = subprocess.run(['cargo', '+1.95.0', command, '--release', '--offline', '--locked', '--quiet',
                              '--manifest-path', str(PACKET / 'harness/Cargo.toml'), *extra],
                             check=True, env=env, stdout=subprocess.PIPE if capture else None, text=True)
        return visit(Path(tmp) / 'out/release/deps') if visit else run.stdout


def rebuild():
    def visit(deps):
        found = {}
        for path in sorted(deps.glob('evm_slot_store-*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == {row[0] for row in BODIES}, 'Missing candidate body')
        return number_symbols([found[row[0]] for row in BODIES])
    # The linker is a no-op: the `_rjem_*` symbols stay undefined and only objects are compared.
    return cargo('rustc', '--', '-Csave-temps', '-Clinker=true', visit=visit)


def operands(image, bodies):
    """Every symbol selects one target value and distinct symbols select distinct values."""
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
    require(len(bound) == len(CALLEES), f'Unexpected operand count: {len(bound)} != {len(CALLEES)}')
    facts = {}
    for part, va, selected in CALLEES:
        hits = sorted(int(v, 16) for key, v in bound.items() if part in key)
        want = sorted(v for name, v, _ in CALLEES if name == part)
        require(hits == want, f'Operand {part} differs: {[hex(h) for h in hits]}')
        require(selected is None or image.relative.get(va) == selected, f'Slot of {part} selects another function')
        found = va if selected is None else selected
        facts[f'{part} {va:#x}'] = found if isinstance(found, str) else hex(found)
    return facts


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    bound = operands(image, bodies)
    records, offset = [], 0
    for (key, label, start, end, _, _), (body, relocations) in zip(BODIES, bodies, strict=True):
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

    def bind(part, va):
        return dict(bound, **{next(k for k in bound if part in k): va})

    def edit(old, new):
        require(body.count(old) == 1, f'{old.hex()} is not unique')
        return body.replace(old, new)

    # The bit test `mov ecx, 0x1fffe5` selects the modes that count. Drop mode 20 from it.
    group = edit(b'\xb9' + struct.pack('<I', 0x1fffe5), b'\xb9' + struct.pack('<I', 0x0fffe5))
    # `mov eax, 2; mov [r14], rax` writes the counting kind. Write the fixed kind instead.
    kind = edit(b'\xb8\x02\x00\x00\x00\x49\x89\x06', b'\xb8\x01\x00\x00\x00\x49\x89\x06')
    # `mov edi, 0x34` allocates the 52-byte encoded slot key. Corrupt the first allocation size to 0x20.
    key_sz = body.replace(b'\xbf\x34\x00\x00\x00', b'\xbf\x20\x00\x00\x00', 1)
    require(key_sz != body, 'Expected 0x34 slot-key allocation immediate')
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, rels)),
        not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
        not compare(body, target, rels[1:])['relocation_qualified'],
        rejected(lambda: operands(image, [(body, split)])),
        rejected(lambda: check_callees(image, bind('..SlotVal$u20$as', '0x38c3e70'))),
        rejected(lambda: check_callees(image, bind('12handle_error', '0x64df490'))),
        not compare(group, target, rels)['relocation_qualified'],
        not compare(kind, target, rels)['relocation_qualified'],
        not compare(key_sz, target, rels)['relocation_qualified'],
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def expected():
    """The same slot store written as a plain Python model. Every case stores twice under one key."""
    fixes, named = (1, 3, 4), (23, 26, 27, 28)
    for mode in range(29):
        for track in range(3):
            for start in range(4):
                for value in range(3):
                    addr = bytes([9, start]) + bytes([9]) * 18
                    limbs = (
                        0x3132333435363738,
                        0x2122232425262728,
                        0x1112131415161718,
                        0x0102030405060700 | start,
                    )
                    key = addr + b''.join(struct.pack('>Q', limb) for limb in limbs)
                    ops, state = [], None
                    for _ in range(2):
                        batch = ''
                        if value:
                            if track == 1 and state is None:
                                ops.append('load')
                                state = [('empty',), ('fixed', 7), ('counting', 7), ('counting', 2**64 - 1)][start]
                            if (mode + start) % 3 == 1:
                                ops.append(f'record cc [4, 5, 6] {key.hex()} {5 * value - 5}')
                            data = bytes([5, mode in named]) if value == 2 else b''
                            batch = f'aabb{key.hex()}={data.hex()}'
                            if state == ('empty',):
                                if mode > 20:
                                    ops.append('destroy')
                                    continue
                                state = ('fixed' if mode in fixes else 'counting', 1)
                        ops += [f'write {8 + (mode % 2 == 0)} [{batch}]', 'destroy']
                    shown = '-' if track != 1 else f'{key.hex()}:{" ".join(map(str, state))}' if state else ''
                    yield f'slot {mode} {track} {start} {value}: {"; ".join(ops)} | {shown}'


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
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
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
    print(f'PASS {len(recorded["records"])} FDE ({total_b} B, {total_raw} raw-equal, {total_rel} relocations), '
          f'{len(recorded["operand_targets"])} operand bindings, {len(CONTROLS)} controls'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
