#!/usr/bin/env python3
"""Rebuild and compare the node #115 wire transaction and logs drop glue, FDE 0x43566c0."""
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
    ('node115-evm-tx-logs-drop-43566c0',
     'drop glue of a wire transaction with optional logs (0x43566c0)',
     0x43566c0, 0x4356a47, 'drop_in_place$LT$evm_tx_logs_drop..TxLogs$GT$'),
)
CALL_SITES = (0x434ce85, 0x434cecb, 0x434cf3f)
JUMP_TABLE = (0x7c9ca8, 4)

# (symbol substring, target address or slot, RELATIVE value when it is a slot)
CALLEES = (
    ('.rodata.', 0x7c9ca8, None),
    ('Option$LT$alloc..vec..Vec$LT$alloy_primitives..log..Log', 0x4354570, None),
    ('drop_in_place$LT$alloy_primitives..log..Log$GT$', 0x3d8e8d0, None),
    ('panic_in_cleanup', 0x64df4c0, 0x1680cab),
    ('_Unwind_Resume', 0x63f0a50, None),
    ('_rjem_sdallocx', 0x64df4a0, 0x635de30),
)

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'swapped_jump_table_arms_rejected',
    'other_authorization_row_size_rejected',
)


def _strict_object_pairs_223_0204(pairs):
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
        self.relative = {}
        for at in range(rows[0]['offset'], rows[0]['offset'] + rows[0]['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, at)
            if info & 0xffffffff == 8:
                self.relative[slot] = addend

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
        table, = [i for i, h in enumerate(heads) if h[1] == 1 and '.rodata.' in name(h[0], body(shstrndx))
                  and any(r['symbol'] == name(h[0], body(shstrndx)) for r in relocations)]
        # Each entry is PC-relative to itself; subtracting its offset gives an offset from the table.
        # The arm is the code offset it selects, so it can be compared with the node's table.
        arms = []
        for i, head in enumerate(heads):
            if head[1] == 4 and head[7] == table:
                for at in range(0, len(body(i)), 24):
                    offset, info, addend = struct.unpack_from('<QQq', body(i), at)
                    symbol = symbols[info >> 32]
                    require(symbol[3] == index, 'Jump table entry leaves the function section')
                    arms.append((offset, symbol[4] + addend - offset - value))
        found[row[0]] = (body(index)[value:value + size], relocations, [arm for _, arm in sorted(arms)])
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


def cargo(command, *extra, capture=False, visit=None, stdin=None):
    with tempfile.TemporaryDirectory(prefix='evm-tx-logs-drop-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home',
                   CARGO_TARGET_DIR=tmp + '/out')
        run = subprocess.run(['cargo', '+1.95.0', command, '--release', '--offline', '--locked', '--quiet',
                              '--manifest-path', str(PACKET / 'harness/Cargo.toml'), *extra],
                             check=True, env=env, stdout=subprocess.PIPE if capture else None, text=True, input=stdin)
        return visit(Path(tmp) / 'out/release/deps') if visit else run.stdout


def rebuild():
    def visit(deps):
        found = {}
        for path in sorted(deps.glob('evm_tx_logs_drop-*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == {row[0] for row in BODIES}, 'Missing candidate body')
        arms = found[BODIES[0][0]][2]
        return number_symbols([found[row[0]][:2] for row in BODIES]), arms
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
        hits = [int(v, 16) for key, v in bound.items() if part in key]
        require(hits == [va], f'Operand {part} differs: {[hex(h) for h in hits]}')
        require(selected is None or image.relative.get(va) == selected, f'Slot of {part} selects another function')
        facts[part] = hex(va if selected is None else selected)
    return facts


def check_caller(image):
    """Three unwind paths of one function call this body directly."""
    _, rows = eh_frame_records(image.data, image.sections)
    owner, = [r for r in rows if r['start'] <= CALL_SITES[0] < r['end']]
    code = image.read(owner['start'], owner['end'] - owner['start'])
    sites = [owner['start'] + i for i in range(len(code) - 4) if code[i] == 0xe8
             and owner['start'] + i + 5 + struct.unpack_from('<i', code, i + 1)[0] == BODIES[0][2]]
    require(tuple(sites) == CALL_SITES, 'Direct calls differ')
    return {'function': hex(owner['start']), 'call_sites': [hex(s) for s in sites]}


def check_jump_table(image, arms):
    """The four table entries select the same code offsets in the node and in the rebuild."""
    va, count = JUMP_TABLE
    start = BODIES[0][2]
    target = [va + e - start for e in struct.unpack(f'<{count}i', image.read(va, 4 * count))]
    require(arms == target, 'Jump table arms differ')
    return arms


def build_records(image, bodies, arms):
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
        'caller': check_caller(image),
        'jump_table_arms': check_jump_table(image, arms),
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


def controls(image, bodies, arms):
    body, rels = bodies[0]
    start, size = BODIES[0][2], len(body)
    target = image.read(start, size)
    bound = operands(image, bodies)
    split = [dict(r) for r in rels]
    split[0]['symbol'] = next(r['symbol'] for r in rels if r['symbol'] != rels[0]['symbol'])
    # alloy-eip7702's SignedAuthorization takes 0x88 bytes; the node frees 0x80 per row (shl 7).
    row = bytes.fromhex('48c1e607')
    require(body.count(row) == 1, 'Authorization row size differs')
    other_row = body.replace(row, bytes.fromhex('48c1e608'))
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, rels)),
        not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
        not compare(body, target, rels[1:])['relocation_qualified'],
        rejected(lambda: operands(image, [(body, split)])),
        rejected(lambda: check_callees(image, dict(bound, **{next(k for k in bound if 'sdallocx' in k): '0x64df480'}))),
        rejected(lambda: check_jump_table(image, [arms[1], arms[0], *arms[2:]])),
        not compare(other_row, target, rels)['relocation_qualified'],
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def expected():
    """(variant, list length, log count, frees, live bytes); list length also sizes the access list."""
    for kind in range(5):
        for n in (0, 1, 3):
            for logs in (-1, 0, 2):
                frees = 1                              # shared input buffer
                frees += n if kind else 0              # access list, plus storage keys of all rows but the first
                frees += kind >= 3 and n > 0           # blob hashes or authorizations
                frees += 1 + 2 * logs if logs > 0 else 0
                yield f'{kind} {n} {logs} {frees} 0'


def check_behavior():
    out = cargo('run', '--features', 'run', capture=True)
    rows = list(expected())
    require(out.splitlines() == rows, 'Executed drops differ')
    return len(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rebuild, then write body.bin and records.json')
    ap.add_argument('--rebuild', action='store_true', help='also reproduce the committed bodies from source')
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        bodies, arms = rebuild()
        (PACKET / 'body.bin').write_bytes(b''.join(b for b, _ in bodies))
        (PACKET / 'records.json').write_text(json.dumps(build_records(image, bodies, arms), indent=2) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
    bodies, arms = load(recorded), recorded['jump_table_arms']
    if args.rebuild:
        require(rebuild() == (bodies, arms), 'Rebuild differs from the committed bodies')
        print(f'PASS {check_behavior()} executed drops free every allocation once')
    require(build_records(image, bodies, arms) == recorded, 'Recorded comparison differs')
    controls(image, bodies, arms)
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
