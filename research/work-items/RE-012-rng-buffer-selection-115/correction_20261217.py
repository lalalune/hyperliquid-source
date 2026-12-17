#!/usr/bin/env python3
"""Dated correction, 2026-12-17, to the frozen 2026-11-04 oracle of this packet.

oracle.py and freeze.json are original evidence and stay unchanged. When the
checked `base - 256` overflows after a successful seed, they keep the previous
remaining budget. Node #115 does not. On entropy success the reseed helper
stores the base budget as the remaining budget (0x5bb9969 mov rax,[r14+0x30];
0x5bb996d mov [r14+0x38],rax) before the key stores, the epoch store at
0x5bb9990 and the checked `add rax,-0x100` at 0x5bb9994. `jno 0x5bb98c2`
continues to the normal store; otherwise 0x5bb99a0 panics. The failure arm
0x5bb98ae..0x5bb98c2 has no remaining store before its `jo`. The finding comes
from research/work-items/RE-001-node115-rng-reseed-emulation: 127 rows
interpreted from the target bytes with tools/x86_115.py, 7 of them
seed-success overflows.

`correct()` rewrites only the remaining field of the `overflow=` state of rows
whose frozen expectation overflows after a successful seed. `check_target()`
re-reads and decodes the cited instructions from the authenticated ELF, and
`check_emulation()` requires the emulated target rows to follow the same rule.
"""
from pathlib import Path
import hashlib, json, sys

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
DATE = '2026-12-17'
CITES = 'research/work-items/RE-001-node115-rng-reseed-emulation'
TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EMULATION = ROOT / 'src/node115-rng-buffer-selection/tests/target_emulation.tsv'
RULE = ('entropy success followed by base-256 overflow leaves remaining == base '
        '(frozen oracle: previous remaining); failure overflow is unchanged')
# Success arm, then the failure arm and the shared normal store of 0x5bb9850.
ANCHORS = (
    (0x5bb9969, '498b4630', 'mov rax, qword ptr [r14 + 0x30]'),
    (0x5bb996d, '49894638', 'mov qword ptr [r14 + 0x38], rax'),
    (0x5bb9990, '4d897e40', 'mov qword ptr [r14 + 0x40], r15'),
    (0x5bb9994, '480500ffffff', 'add rax, -0x100'),
    (0x5bb999a, '0f8122ffffff', 'jno 0x5bb98c2'),
    (0x5bb98ae, '498b4630', 'mov rax, qword ptr [r14 + 0x30]'),
    (0x5bb98b2, '4d897e40', 'mov qword ptr [r14 + 0x40], r15'),
    (0x5bb98b6, '480500ffffff', 'add rax, -0x100'),
    (0x5bb98bc, '0f80de000000', 'jo 0x5bb99a0'),
    (0x5bb98c2, '49894638', 'mov qword ptr [r14 + 0x38], rax'),
)


def need(value, message):
    if not value:
        raise ValueError(message)


def affected(row, line):
    """A frozen row that overflows after a successful seed."""
    return row[5] == 1 and ' overflow=' in line


def correct(row, line):
    if not affected(row, line):
        return line
    _cursor, remaining, base = row[0], row[1], row[2]
    head, tail = line.split(' overflow=')
    fields = tail.split(',')
    need(fields[1] == str(remaining) and fields[2] == str(base), 'unexpected frozen overflow state')
    fields[1] = str(base)
    return head + ' overflow=' + ','.join(fields)


def check_target(data=None):
    sys.path.insert(0, str(ROOT / 'tools'))
    from elf_index import sections
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    data = TARGET.read_bytes() if data is None else data
    need(hashlib.sha256(data).hexdigest() == TARGET_SHA256, 'wrong capture')
    table = sections(data)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    rows = []
    for va, raw, text in ANCHORS:
        want = bytes.fromhex(raw)
        hit = [s for s in table if s['type'] != 8 and s['address'] <= va and va + len(want) <= s['address'] + s['size']]
        need(len(hit) == 1 and hit[0]['name'] == '.text', 'VA mapping')
        offset = hit[0]['offset'] + va - hit[0]['address']
        got = data[offset:offset + len(want)]
        need(got == want, f'anchor bytes {va:#x}')
        decoded = list(md.disasm(got, va))
        need(len(decoded) == 1 and f'{decoded[0].mnemonic} {decoded[0].op_str}' == text, f'anchor decode {va:#x}')
        rows.append({'va': hex(va), 'raw': raw, 'instruction': text})
    return rows


def check_emulation():
    lines = EMULATION.read_text().splitlines()
    head = lines[0].lstrip('#').split('\t')
    rows = [dict(zip(head, line.split('\t'))) for line in lines[1:] if line]
    success = failure = 0
    for row in rows:
        if row['kind'] != 'overflow':
            continue
        if row['entropy'] == 'ok':
            need(row['remaining_after'] == row['base'], 'emulated success overflow ' + row['case'])
            success += 1
        else:
            need(row['entropy'].startswith('fail:'), 'emulated entropy outcome ' + row['case'])
            need(row['remaining_after'] == row['remaining'], 'emulated failure overflow ' + row['case'])
            failure += 1
    need(success and failure, 'emulated overflow coverage')
    return {'source': 'src/node115-rng-buffer-selection/tests/target_emulation.tsv',
            'rows': len(rows), 'success_overflow_rows': success, 'failure_overflow_rows': failure}


if __name__ == '__main__':
    print(json.dumps({'date': DATE, 'cites': CITES, 'rule': RULE,
                      'target_anchors': check_target(), 'emulation': check_emulation()}, indent=2))
