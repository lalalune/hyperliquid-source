"""Inspect the complete timeout handler and resolve typed helper references offline."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u

START = 0x2e08b90
# Guard and cap sites extend the timeout-signer-round trace. Addresses are ELF VAs.
OPS = {
    0x2e08ba7: 'mov eax, dword ptr [rdx + 0x90]',
    0x2e08bb4: 'movups xmm0, xmmword ptr [rdx + 0x80]',
    0x2e08ca3: 'je 0x2e08d28',
    0x2e08d19: 'imul rcx, rdx, 0xf8',
    0x2e08d28: 'mov rax, qword ptr [rbp + 0x30]',
    0x2e08d2c: 'cmp rax, qword ptr [r14 + 0x30]',
    0x2e08d30: 'jbe 0x2e08f18',
    0x2e08dcc: 'jne 0x2e08e13',
    0x2e08f1d: 'mov byte ptr [rax], 0x2e',
    0x2e09079: 'test al, al',
    0x2e0907b: 'je 0x2e090f7',
    0x2e09082: 'mov byte ptr [rax], 0x2e',
    0x2e090f7: 'lea rsi, [r15 + 0x988]',
    0x2e09117: 'mov rcx, qword ptr [rax]',
    0x2e0911a: 'mov rdx, qword ptr [r15 + 0xae0]',
    0x2e09121: 'cmp rdx, r12',
    0x2e09124: 'cmovb r12, rdx',
    0x2e09128: 'cmp r12, rcx',
    0x2e0912b: 'cmovbe r12, rcx',
    0x2e0912f: 'mov qword ptr [rax], r12',
    0x2e0914d: 'mov r14, qword ptr [r15 + 0x818]',
    0x2e09154: 'mov rax, qword ptr [r15 + 0x830]',
    0x2e0916b: 'cmp rax, 0x20',
    0x2e0916f: 'setb dl',
    0x2e09336: 'cmp r14, 0x40',
    0x2e0933a: 'setae sil',
    0x2e09341: 'je 0x2e093b7',
    0x2e093d6: 'je 0x2e09454',
    0x2e0949e: 'jmp 0x2e09605',
    0x2e09619: 'mov edx, 0xe0',
}
# Node call, node callee, Rust callee name fragment.
EDGES = [
    (0x2e08ced, 0x24cbe80, '16binary_search_by'),
    (0x2e08d5e, 0x2786a20, '5admit'),
    (0x2e08f04, 0x2467470, '13clone_subtree'),
    (0x2e08f8b, 0x24ed2b0, '5clone'),
    (0x2e09074, 0x2e08750, '10process_qc'),
    (0x2e09108, 0x2dbab40, '5entry'),
    (0x2e09112, 0x2421f40, '10or_default'),
    (0x2e09324, 0x24cbe80, '16binary_search_by'),
    (0x2e09410, 0x24bab70, '10insert_mut'),
    (0x2e096f6, 0x26da020, '12insert_entry'),
    (0x2e097b2, 0x2e112f0, '5check'),
]
MATCHES = {0x24cbe80, 0x2467470, 0x24ed2b0, 0x24bab70, 0x26da020}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def inspect_node(body):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = list(md.disasm_lite(body, START))
    need(len(rows) == 662 and sum(r[1] for r in rows) == len(body) == 3394, 'frame')
    seen = {pc: mnemonic + ' ' + op for pc, _, mnemonic, op in rows}
    for pc, value in OPS.items():
        need(seen.get(pc) == value, f'site {pc:#x}')
    for pc, va, _ in EDGES:
        need(seen.get(pc) == f'call {va:#x}', f'call {pc:#x}')


def controls(body):
    for pc in list(OPS) + [a for a, _, _ in EDGES]:
        trial = bytearray(body)
        trial[pc - START] ^= 1
        try:
            inspect_node(bytes(trial))
        except ValueError:
            continue
        raise ValueError(f'unchallenged site {pc:#x}')


def compare_helper(helper, dest, target):
    obj, sec, pos, size = helper
    body, fields = obj.body(sec, pos, size)
    frame = target.frame(dest)
    record = dict(size=size, target_size=frame['range'], sha256=digest(body))
    if size == frame['range']:
        reference = target.body(dest, size)
        mask = {i for start, length in fields for i in range(start, start + length)}
        need(all(0 <= i < size for i in mask), 'field extent')
        diff = sum(i not in mask and x != y for i, (x, y) in enumerate(zip(body, reference)))
        record.update(fixed=size-len(mask), different=diff,
                      unwind=u.cause(obj.frame(sec, pos), frame))
    return record


def extract(folder, target):
    symbols = {}
    for path in sorted(folder.glob('main.node*.rcgu.o.rcgu.o')):
        obj = u.Object(path.read_bytes())
        for names, sec, pos, size in obj.functions():
            for name in names:
                symbols.setdefault(name, []).append((obj, sec, pos, size))
    (obj, sec, pos, size), = symbols['receive']
    body, _ = obj.body(sec, pos, size)
    calls = []
    for at, (kind, index, addend) in sorted(obj.relocations(sec).items()):
        if not pos <= at < pos + size or kind != 4:
            continue
        text, _, section, _, _ = obj.syms[index]
        name = (obj.text(text) or obj.section_name(section)).removeprefix('.text.')
        for role in {item[2] for item in EDGES}:
            if name.split('17h')[0].endswith(role):
                need(addend == -4 and body[at-pos-1] == 0xe8, 'direct call')
                calls.append((at-pos-1, name, role))
    need([role for _, _, role in calls] == [role for _, _, role in EDGES], 'call roles')
    edges, helpers = [], {}
    for (offset, name, role), (pc, dest, _) in zip(calls, EDGES):
        edges.append([offset, role, hex(pc), hex(dest)])
        if dest in MATCHES or role in ('5entry', '10or_default'):
            helper, = symbols[name]
            record = compare_helper(helper, dest, target)
            need(helpers.setdefault(hex(dest), record) == record, 'repeated helper')
    return body, dict(length=size, sha256=digest(body), calls=edges, helpers=helpers,
                      sites=len(obj.frame(sec, pos)['sites']))


def verify(body, doc, target, window):
    need(target.frame(START)['range'] == 3394, 'node FDE')
    node = target.body(START, 3394)
    inspect_node(node)
    controls(node)
    need(len(body) == doc['length'] == 3090 and digest(body) == doc['sha256'], 'Rust body')
    need(window['start'] == START and window['end'] == START+3394 and
         window['target_body_sha256'] == digest(node), 'node window')
    need(window['source']['body_sha256'] == digest(body) and window['source']['length'] == len(body)
         and window['comparison_mode'] == 'extent-mismatch' and window['relocations'] is None,
         'no aligned credit')
    need(len(doc['calls']) == len(EDGES), 'role count')
    for (at, role, pc, dest), (va, callee, key) in zip(doc['calls'], EDGES):
        need((role, pc, dest) == (key, hex(va), hex(callee)), 'call label')
        need(0 <= at < len(body)-4 and body[at:at+5] == b'\xe8\0\0\0\0', 'call offset')
    need(doc['sites'] == 22 and len(target.frame(START)['sites']) == 21, 'handler unwind')
    for va in MATCHES:
        record = doc['helpers'][hex(va)]
        need(record['different'] == 0 and record['unwind'] == 'equal'
             and record['size'] == target.frame(va)['range'], 'helper')
    need(doc['helpers']['0x2dbab40']['different'] == 35, 'entry mismatch')
    need(doc['helpers']['0x2421f40']['size'] == 275 and
         doc['helpers']['0x2421f40']['target_size'] == 255, 'default mismatch')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    target = u.load_target()
    body = (HERE / 'object.bin').read_bytes()
    doc = json.loads((HERE / 'records.json').read_text())
    window, = json.loads((HERE / 'windows.json').read_text())['windows']
    verify(body, doc, target, window)
    if args.rebuild:
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(['bash', str(HERE / 'build.sh'), folder], cwd=ROOT, check=True)
            need(extract(Path(folder), target) == (body, doc), 'compiler output changed')
    print('Timeout handler 3090 vs 3394, five helper cross-checks, no aligned credit')


if __name__ == '__main__':
    main()
