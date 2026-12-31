#!/usr/bin/env python3
"""Rebuild and compare the node #115 chain-spec fork queries, FDEs 0x41f9d50 and 0x47354f0."""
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
    ('node115-chain-spec-next-base-fee-41f9d50',
     'EthChainSpec::next_block_base_fee for ChainSpec (0x41f9d50)',
     0x41f9d50, 0x41fa0a7, 'EthChainSpec19next_block_base_fee'),
    ('node115-spec-id-by-time-and-block-47354f0',
     'alloy-evm spec_by_timestamp_and_block_number::<&Arc<ChainSpec>> (0x47354f0)',
     0x47354f0, 0x4735898, 'spec34spec_by_timestamp_and_block_number'),
)

# (symbol substring, target address or slot, RELATIVE value or imported name when it is a slot)
CALLEES = (
    ('memcmp', 0x64dfb50, 'memcmp'),
    ('_rjem_sdallocx', 0x64df4a0, 0x635de30),
    ('calc_next_block_base_fee', 0x64df860, 0x143e6d0),
    ('_Unwind_Resume', 0x63f0a50, None),
    ('drop_in_place$LT$alloc..boxed..Box$LT$dyn', 0x4234150, None),
    ('panic_in_cleanup', 0x64df4c0, 0x1680cab),
    ('btree6search', 0x35bdb30, None),
    ('is_london_active_at_block', 0x4523c70, None),
    ('is_berlin_active_at_block', 0x4523b40, None),
    ('is_istanbul_active_at_block', 0x4523da0, None),
    ('is_petersburg_active_at_block', 0x4524130, None),
    ('is_byzantium_active_at_block', 0x4523ed0, None),
    ('is_spurious_dragon_active_at_block', 0x4524260, None),
    ('is_tangerine_active_at_block', 0x4524390, None),
    ('is_homestead_active_at_block', 0x4524000, None),
    ('literal#1', 0x45a5c5, None),
    ('literal#2', 0x45a5c0, None),
    ('literal#3', 0x45a5ba, None),
    ('literal#4', 0x45a5b4, None),
    ('literal#5', 0x459b98, None),
    ('literal#6', 0x45a5af, None),
)
# Fork names in source order, read back from the target at the literal addresses.
NAMES = ('Amsterdam', 'Osaka', 'Prague', 'Cancun', 'Shanghai', 'Paris')

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'swapped_fork_names_rejected',
    'other_fork_condition_tag_rejected',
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
    with tempfile.TemporaryDirectory(prefix='chain-spec-fork-queries-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home',
                   CARGO_TARGET_DIR=tmp + '/out')
        run = subprocess.run(['cargo', '+1.95.0', command, '--release', '--offline', '--locked', '--quiet',
                              '--manifest-path', str(PACKET / 'harness/Cargo.toml'), *extra],
                             check=True, env=env, stdout=subprocess.PIPE if capture else None, text=True)
        return visit(Path(tmp) / 'out/release/deps') if visit else run.stdout


def rebuild():
    def visit(deps):
        found = {}
        for path in sorted(deps.glob('chain_spec_fork_queries-*.o')):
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
        hits = [int(v, 16) for key, v in bound.items() if part in key]
        require(hits == [va], f'Operand {part} differs: {[hex(h) for h in hits]}')
        require(selected is None or image.relative.get(va) == selected, f'Slot of {part} selects another function')
        if part.startswith('literal#'):
            name = NAMES[int(part[8:]) - 1]
            require(image.read(va, len(name)) == name.encode(), f'{part} is not {name}')
            facts[part] = name
            continue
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
    bound = operands(image, bodies)
    names = dict(bound)
    first, second = (next(k for k in bound if k == f'literal#{i}') for i in (1, 2))
    names[first], names[second] = bound[second], bound[first]
    for i, (row, (body, rels)) in enumerate(zip(BODIES, bodies, strict=True)):
        start, size = row[2], len(body)
        target = image.read(start, size)
        split = [dict(r) for r in rels]
        split[0]['symbol'] = next(r['symbol'] for r in rels if r['symbol'] != rels[0]['symbol'])
        swapped = list(bodies)
        swapped[i] = (body, split)
        # `cmp rax/rdx, 4`: the tag of `ForkCondition::Timestamp`.
        tag = bytes.fromhex(('4883f804', '4883fa04')[i])
        require(body.count(tag) == (1, 5)[i], 'Timestamp tag tests differ')
        other = body.replace(tag, tag[:3] + b'\x02')
        results = (
            not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
            rejected(lambda: compare(body[:-1], target, rels)),
            not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
            not compare(body, target, rels[1:])['relocation_qualified'],
            rejected(lambda: operands(image, swapped)),
            rejected(lambda: check_callees(image, dict(bound, **{next(k for k in bound if 'btree6search' in k): '0x4523c70'}))),
            rejected(lambda: check_callees(image, names)),
            not compare(other, target, rels)['relocation_qualified'],
        )
        for name, ok in zip(CONTROLS, results, strict=True):
            require(ok, f'Control failed: {name}')


def next_fee(used, limit, fee, denominator, elasticity):
    """EIP-1559, for a parent above its gas target."""
    target = limit // elasticity
    require(used > target, 'Sample parent is not above its target')
    return fee + max(1, fee * (used - target) // target // denominator)


def expected():
    """Sample schedule: eight block forks at 10..80, Paris at 90, five time forks at 100..140."""
    fee = 1_000_000_000
    rows = {'cancun': (10, 3), 'osaka': (250, 6)}
    for kind in range(3):
        for time in (0, 109, 110, 129, 130):
            params = ((50, 3), (8, 2), rows['osaka'] if time >= 130 else rows['cancun'])[kind]
            yield f'fee {kind} {time} None None'
            yield f'fee {kind} {time} Some({fee}) Some({next_fee(25_000_000, 30_000_000, fee, *params)})'
    for time in (*range(89, 151, 10), *range(90, 151, 10)):
        for block in (*range(0, 101, 10), *range(9, 100, 10)):
            spec = min(14, 10 + (time - 100) // 10) if time >= 100 else min(9, block // 10)
            yield f'spec {time} {block} {spec} 0'


def check_behavior():
    rows = list(expected())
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
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
    bodies = load(recorded)
    if args.rebuild:
        require(rebuild() == bodies, 'Rebuild differs from the committed bodies')
        print(f'PASS {check_behavior()} executed queries give the expected fork parameters and spec ids')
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
          f'{len(recorded["operand_targets"])} operand bindings, {len(CONTROLS)} controls per body'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
