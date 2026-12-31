"""Offline listener rearm, release and queue checks against node #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u

POLL, DROP, SEND = 0x2af8be0, 0x2aa96b0, 0x2ceda40
FRAMES = {POLL: (4137, 727), DROP: (850, 185), SEND: (525, 109)}
# Selected sites from the connection-teardown and listener-queue traces.
SITES = {
    POLL: {
        0x2af8bfc: 'movzx eax, byte ptr [rdi + 0x3a4]',
        0x2af8c03: 'lea rcx, [rip - 0x24f48a6]',
        0x2af8c0a: 'movsxd rax, dword ptr [rcx + rax*4]',
        0x2af8c0e: 'add rax, rcx',
        0x2af8c11: 'jmp rax',
        0x2af8c57: 'call 0x2b788e0',
        0x2af8d06: 'call 0x27005e0',
        0x2af9323: 'add rax, 4',
        0x2af9327: 'cmp qword ptr [rsp + 0x28], rax',
        0x2af93a0: 'lea rdi, [rbx + 0xf8]',
        0x2af93ae: 'lea rsi, [rsp + 0x280]',
        0x2af96d1: 'call qword ptr [rax]',
        0x2af9712: 'movzx eax, word ptr [rbx + 0x390]',
        0x2af8d64: 'mov bpl, 0x21',
        0x2af9085: 'mov bpl, 0x2e',
        0x2af92cc: 'mov bpl, 0x22',
        0x2af92f5: 'cmp bpl, 0x2e',
        0x2af9313: 'je 0x2af96d5',
        0x2af932c: 'je 0x2af93bb',
        0x2af93b6: 'call 0x2ceda40',
        0x2af93bb: 'movzx ebp, byte ptr [rbx + 0x392]',
        0x2af93c2: 'lea rax, [rbx + 0x393]',
        0x2af9465: 'mov qword ptr [rbx + 0x178], 0xa7d8c0',
        0x2af96b8: 'mov bpl, 0x25',
        0x2af96e7: 'lock cmpxchg byte ptr [r15 + 0x10], cl',
        0x2af97bb: 'cmp rcx, 1',
        0x2af97bf: 'adc rcx, -1',
        0x2af97c3: 'mov qword ptr [rax], rcx',
        0x2af97ca: 'lock cmpxchg byte ptr [r12], cl',
        0x2af97e0: 'call 0x2ab9750',
        0x2af987a: 'mov byte ptr [rbx + 0x3a4], bpl',
        0x2af99ff: 'mov bpl, 0x26',
    },
    DROP: {0x2aa96b7: 'movzx eax, byte ptr [rdi + 0x3a4]'},
    SEND: {
        0x2ceda50: 'lock inc qword ptr [rbx + 0x10]',
        0x2cedc1a: 'lock dec qword ptr [rbx + 0x10]',
    },
}


def need(condition, why):
    if not condition:
        raise ValueError(why)


def inspect(start, body):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm_lite(body, start))
    need((len(body), len(ins)) == FRAMES[start] and
         sum(x[1] for x in ins) == len(body), 'frame extent')
    rows = {pc: (m + ' ' + op).strip() for pc, _, m, op in ins}
    for pc, expected in SITES[start].items():
        need(rows.get(pc) == expected, f'instruction {pc:#x}')
    if start == DROP:
        need(not any('cmpxchg' in op for op in rows.values()), 'unexpected count lock')
    if start == POLL:
        need([pc for pc in rows if 0x2af93b6 <= pc <= 0x2af93c2] ==
             [0x2af93b6, 0x2af93bb, 0x2af93c2], 'send result used')
    return sha256(body).hexdigest()


def check_node(target):
    hashes = {}
    for start, (size, _) in FRAMES.items():
        need(target.frame(start)['range'] == size, 'wrong FDE')
        raw = target.body(start, size)
        hashes[hex(start)] = inspect(start, raw)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        sizes = {pc: n for pc, n, _, _ in md.disasm_lite(raw, start)}
        for pc in SITES[start]:
            changed = bytearray(raw)
            changed[pc - start + sizes[pc] - 1] ^= 1
            try:
                inspect(start, bytes(changed))
            except ValueError:
                continue
            raise ValueError(f'missed control at {pc:#x}')
    base = 0x604364
    offsets = struct.unpack_from('<4i', target.data, target._offset('.rodata', base))
    need([base + n for n in offsets] == [0x2af93bb, 0x2af8c13, 0x2af8c20, 0x2af8c3d],
         'state targets')
    return hashes


def extract(folder):
    matches = []
    for f in folder.glob('main.worker*.rcgu.o.rcgu.o'):
        obj = u.Object(f.read_bytes())
        for names, section, pos, size in obj.functions():
            if any('10connection5serve28_' in name for name in names):
                matches.append((obj, section, pos, size))
    need(len(matches) == 1, 'poll symbol count')
    obj, section, pos, size = matches[0]
    raw, _ = obj.body(section, pos, size)
    roles = {}
    for field, (kind, index, addend) in sorted(obj.relocations(section).items()):
        if not pos <= field < pos + size:
            continue
        text, _, dest, _, _ = obj.syms[index]
        name = (obj.text(text) or obj.section_name(dest)).split('17h')[0]
        for role in ('9poll_read', '13decode_prefix', '11send_status',
                     '10PeerCounts7release', 'Stream$LT$worker..Input$GT$$GT$'):
            if name.endswith(role):
                need(kind in (4, 9) and addend == -4, 'relocation kind')
                roles.setdefault(role, []).append(field - pos)
    return raw, dict(length=size, sha256=sha256(raw).hexdigest(),
                     fields=roles, sites=len(obj.frame(section, pos)['sites']))


def verify(target, source, doc):
    hashes = check_node(target)
    need(hashes == doc['target'], 'reference bodies')
    saved = doc['compiler']
    need(len(source) == saved['length'] == 8328 and
         sha256(source).hexdigest() == saved['sha256'], 'Rust body')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = list(md.disasm_lite(source, 0))
    need(sum(r[1] for r in rows) == len(source), 'complete Rust poll')
    limits = [pc for pc, _, m, op in rows if m == 'mov' and op.endswith(', 0xa7d8c0')]
    need(limits == [0x14b6, 0x14db], 'frame limit')
    need(saved['fields'] == {
        '9poll_read': [2054], '13decode_prefix': [4548], '11send_status': [4930],
        '10PeerCounts7release': [6055], 'Stream$LT$worker..Input$GT$$GT$': [6200, 8290],
    }, 'compiler contacts')
    fields = {pc + n - 4 for pc, n, m, _ in rows if m == 'call' and n in (5, 6)}
    code = {pc: (m, op) for pc, _, m, op in rows}
    need(code[2051] == ('mov', 'r14, qword ptr [rip]') and code[2097] == ('call', 'r14'),
         'scripted read through register')
    need(all(at in fields for role, sites in saved['fields'].items()
             if role != '9poll_read' for at in sites),
         'call instruction fields')
    row, = json.loads((HERE / 'windows.json').read_text())['windows']
    need(row['start'] == POLL and row['end'] == POLL + 4137 and
         row['target_body_sha256'] == hashes[hex(POLL)], 'node extent')
    need(row['source']['length'] == len(source) and row['source']['body_sha256'] == saved['sha256']
         and row['comparison_mode'] == 'extent-mismatch' and row['relocations'] is None,
         'unmatched extent')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    target = u.load_target()
    doc = json.loads((HERE / 'records.json').read_text())
    raw = (HERE / 'object.bin').read_bytes()
    verify(target, raw, doc)
    if args.rebuild:
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(['bash', str(HERE / 'build.sh'), folder], cwd=ROOT, check=True)
            need(extract(Path(folder)) == (raw, doc['compiler']), 'compiler output changed')
    print('Listener loop 8328 vs 4137, release and cancellation checked, no aligned credit')


if __name__ == '__main__':
    main()
