#!/usr/bin/env python3
"""RE-012: what validator IP collector 0x3d6dc40 reads, and in what order it emits (node #115).

The pinned ELF is read as data and never executed. tools/x86_115.Machine interprets selected #115
functions over synthetic memory.

Static checks (capstone, linear ranges):
1. FDE 0x3d6dc40..0x3d6e05c. rdi is the result vector and rsi a ten-word iterator.
2. References: a scan of every four-byte displacement in .text finds exactly three sites that reach
   0x3d6dc40, each a direct call that ends an instruction in the linear decode of its FDE: 0x2ade34e
   (FDE 0x2adce40), 0x2b42277 (FDE 0x2b41b70) and 0x2cc2f47 (FDE 0x2cc1120). No relocation has
   0x3d6dc40 as its addend, so no table or vtable holds it.
3. All three callers build that iterator the same way. byte [B+0xb9a] goes to slot 0x64e5be8 (RELATIVE
   to 0x46f3fc0, the per-chain set getter of RE-015-node115-chain-set-selectors). The ten words are
   (some, 0, root, height, some, 0, root, height, length, B+0xd88), from the returned set's
   (root, height, length). In the validator arm B = [[rsp+0x10]+0x90]; in UseLocal B is rbp; in the
   local restore 0x2cc1120 B = [[rsp]+0xe0].
4. The collector takes each key from 0x37c5980, a BTree leaf-order iterator (remaining count at +0x40,
   keys at node+8 with stride 20, len u16 at +0xe6). It looks the key up in the map at
   [iterator+0x48]+0xd0. If that word is i64::MIN the map is a BTreeMap (root +0xd8, height +0xe0;
   node keys at +0x3d0 with stride 0x14, values at +8 with stride 0x58, len u16 at +0x4ae, edges at
   +0x4b0). Otherwise it is a VecDeque (cap, buf, head, len at +0xd0..+0xe8; 0x70-byte rows with the
   value at +0x18) searched by 0x4554cb0. A miss skips the key; a hit pushes dword [value+0x38].
5. The first hit allocates 0x10 bytes and stores capacity 4 and length 1. A push at full capacity
   calls 0x43bd910 with (len, 1, 1, 4). Without a hit the result is (0, 1, 0).

Interpretation: the three set initializers (0x46e7ff0, 0x46e87c0, 0x46e83c0) build each chain's set,
and 0x3d6dc40 then runs over four representations of the same profiles: a ring with head 0, a wrapped
ring, a one-leaf tree and a two-level tree. All four must agree. The results are compared with
cases.jsonl, which src/node-runtime/tests/validator_node_ips.rs replays against the model.

    python3 research/work-items/RE-012-node115-validator-ip-collector/verify.py [--write]
"""
import copy
import json
import re
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402  shared #115 image reader and interpreter, used read-only
from x86_115 import HEAP_BASE, MASK, RAX, RDI, RDX, RSI  # noqa: E402

CASES = HERE / 'cases.jsonl'
MEMCMP, MEMCPY, MEMMOVE = 0x64dfb50, 0x64df508, 0x64df568
ALLOC, ALLOC_FAILED, DEALLOC, PANIC = 0x64df480, 0x64df498, 0x64df4a0, 0x64df6b8
GETTER_SLOT, GETTER = 0x64e5be8, 0x46f3fc0
COLLECTOR, NEXT, SEARCH, GROW = 0x3d6dc40, 0x37c5980, 0x4554cb0, 0x43bd910
INSERT, INSERT_RECURSING = 0x37090e0, 0x34bd400
# Call site -> FDE start of the calling function: the validator arm of the local-state check, UseLocal
# and the local restore.
CALLERS = {0x2ade34e: 0x2adce40, 0x2b42277: 0x2b41b70, 0x2cc2f47: 0x2cc1120}
# Chain byte -> (static, initializer), as RE-015 records them.
SETS = {1: (0x64fdb50, 0x46e7ff0), 2: (0x64fdb70, 0x46e87c0), 3: (0x64fdb30, 0x46e83c0)}
I64_MIN = 1 << 63
FORMS = ('ring', 'ring-wrapped', 'tree-leaf', 'tree-two-level')
OUTSIDERS = (bytes(20), b'\xff' * 20)


class Reject(Exception):
    pass


def require(ok, check, detail=''):
    if not ok:
        raise Reject(f'{check}: {detail}' if detail else check)


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
RIP = re.compile(r'rip ([+-]) (0x[0-9a-f]+)')


def decode(image, start, end):
    """Instructions of [start, end) as {va: text}, with rip-relative operands made absolute."""
    at = image.offset(start)
    rows, stop = {}, start
    for i in MD.disasm(bytes(image.blob[at:at + end - start]), start):
        text = i.op_str
        m = RIP.search(text)
        if m:
            disp = int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
            text = RIP.sub('%#x' % (i.address + i.size + disp), text)
        rows[i.address] = (i.mnemonic + ' ' + text).strip()
        stop = i.address + i.size
    require(stop == end, 'decode', f'{start:#x}..{end:#x} stops at {stop:#x}')
    return rows


def expect(rows, check, pins):
    for va, text in pins.items():
        require(rows.get(va) == text, check, f'{va:#x} is {rows.get(va)!r}, expected {text!r}')


def caller(image, check, start, end, base, root, frame, pins):
    rows = decode(image, start, end)
    expect(rows, check, pins)
    words = {}
    for va, text in rows.items():
        m = re.fullmatch(r'mov qword ptr \[rsp \+ (0x[0-9a-f]+)\], (\w+)', text)
        if m and frame <= int(m.group(1), 16) < frame + 0x50:
            words[int(m.group(1), 16) - frame] = m.group(2)
    want = {0x00: 'rax', 0x08: '0', 0x10: root, 0x20: 'rax', 0x28: '0', 0x30: root, 0x48: base}
    require(words == want, check, f'iterator words {words}')
    stores = {va: t for va, t in rows.items() if t.startswith(('movlps', 'movups'))}
    require(sorted(stores.values()) == sorted([f'movlps qword ptr [rsp + {frame + 0x18:#x}], xmm0',
                                               f'movups xmmword ptr [rsp + {frame + 0x38:#x}], xmm0',
                                               'movups xmm0, xmmword ptr [rax + 8]']), check, f'set words {stores}')
    return rows


def references(image, target):
    """Sites whose last four bytes are a displacement that reaches target, and relocations with that addend.

    Every text offset q whose little-endian dword d satisfies text + q + 4 + d == target is a candidate
    (rel32 calls and jumps, and rip-relative operands without an immediate, end with that field). A
    candidate counts as a reference when the linear decode of its FDE has an instruction ending at q + 4.
    Returns ({va: instruction}, number of candidates that end no instruction, relocation slots)."""
    start, text = image.text_bytes()
    raw = np.frombuffer(text, dtype=np.uint8)
    want = np.uint32((target - start - 4) & 0xffffffff)
    candidates = []
    for align in range(4):
        n = (len(raw) - align) // 4
        disp = raw[align:align + 4 * n].view('<u4')
        where = np.arange(align, align + 4 * n, 4, dtype=np.uint32)
        candidates.extend(int(align + 4 * i) for i in np.flatnonzero(disp + where == want))
    sites, stray, decoded = {}, 0, {}
    for q in sorted(candidates):
        end = start + q + 4
        try:
            low, high = image.fde(end - 1)
        except x.EvidenceError:
            raise Reject(f'references: candidate {start + q:#x} lies outside every FDE') from None
        if low not in decoded:
            at = image.offset(low)
            rows = list(MD.disasm(bytes(image.blob[at:at + high - low]), low))
            stop = rows[-1].address + rows[-1].size if rows else low
            require(stop == high, 'references', f'FDE {low:#x} decodes to {stop:#x}, not {high:#x}')
            decoded[low] = {i.address + i.size: i for i in rows}
        insn = decoded[low].get(end)
        if insn is None:
            stray += 1
            continue
        sites[insn.address] = (insn.mnemonic + ' ' + insn.op_str).strip()
    slots = sorted(slot for slot, _, addend, _ in image.relocations() if addend == target)
    return sites, stray, slots


def derive_static(image):
    facts = {}
    require(image.fde(COLLECTOR) == (COLLECTOR, 0x3d6e05c), 'collector', f'FDE {image.fde(COLLECTOR)}')
    relative = image.relative()

    # 2. Every reference to the collector.
    sites, stray, slots = references(image, COLLECTOR)
    require(sites == {va: f'call {COLLECTOR:#x}' for va in CALLERS}, 'references',
            'code ' + ', '.join(f'{va:#x} {text}' for va, text in sorted(sites.items())))
    require(not slots, 'references', 'relocations ' + ', '.join(map(hex, slots)))
    for va, owner in CALLERS.items():
        require(image.fde(va)[0] == owner, 'references', f'{va:#x} lies in FDE {image.fde(va)}')
    facts['references'] = {f'{va:#x}': f'FDE {owner:#x}' for va, owner in CALLERS.items()}
    facts['unaligned displacement matches'] = stray

    require(relative.get(GETTER_SLOT) == GETTER, 'validator arm', 'getter slot')
    for chain, (static, init) in SETS.items():
        require(relative.get(static) == init, 'sets', f'{static:#x} initializer')

    # 3. The three callers.
    caller(image, 'validator arm', 0x2ade2d0, 0x2ade353, 'r14', 'rcx', 0x20, {
        0x2ade2d5: 'mov r14, qword ptr [rax + 0x90]',
        0x2ade2dc: 'movzx edi, byte ptr [r14 + 0xb9a]',
        0x2ade2e4: f'call qword ptr [{GETTER_SLOT:#x}]',
        0x2ade2ea: 'add r14, 0xd88',
        0x2ade2f1: 'mov rcx, qword ptr [rax]',
        0x2ade33e: 'lea rdi, [rsp + 0xe0]',
        0x2ade346: 'lea r14, [rsp + 0x20]',
        0x2ade34b: 'mov rsi, r14',
        0x2ade34e: f'call {COLLECTOR:#x}',
    })
    caller(image, 'use local', 0x2b421f4, 0x2b4227c, 'rcx', 'rdx', 0x70, {
        0x2b421f4: 'movzx edi, byte ptr [rbp + 0xb9a]',
        0x2b421fb: f'call qword ptr [{GETTER_SLOT:#x}]',
        0x2b42201: 'lea rcx, [rbp + 0xd88]',
        0x2b42208: 'mov rdx, qword ptr [rax]',
        0x2b4226a: 'lea rdi, [rsp + 0x430]',
        0x2b42272: 'lea rsi, [rsp + 0x70]',
        0x2b42277: f'call {COLLECTOR:#x}',
    })
    caller(image, 'local restore', 0x2cc2ead, 0x2cc2f4c, 'rbx', 'rcx', 0x140, {
        0x2cc2ead: 'mov rax, qword ptr [rsp]',
        0x2cc2eb1: 'mov rbx, qword ptr [rax + 0xe0]',
        0x2cc2eb8: 'movzx edi, byte ptr [rbx + 0xb9a]',
        0x2cc2ebf: f'call qword ptr [{GETTER_SLOT:#x}]',
        0x2cc2ec5: 'add rbx, 0xd88',
        0x2cc2ecc: 'mov rcx, qword ptr [rax]',
        0x2cc2f34: 'lea rdi, [rsp + 0xec0]',
        0x2cc2f3c: 'lea rbx, [rsp + 0x140]',
        0x2cc2f44: 'mov rsi, rbx',
        0x2cc2f47: f'call {COLLECTOR:#x}',
    })

    # 4-5. The collector body.
    body = decode(image, COLLECTOR, 0x3d6e05c)
    expect(body, 'collector', {
        0x3d6dc51: 'mov r13, rsi',
        0x3d6dc54: 'mov qword ptr [rsp + 0x30], rdi',
        0x3d6dc5c: f'call {NEXT:#x}',
        0x3d6dc94: 'mov rbx, qword ptr [r13 + 0x48]',
        0x3d6dc98: 'mov r15, qword ptr [rbx + 0xd0]',
        0x3d6dc9f: 'movabs rax, 0x8000000000000000',
        0x3d6dcac: 'jne 0x3d6dd70',
        0x3d6dcb2: 'mov r12, qword ptr [rbx + 0xd8]',
        0x3d6dcbe: 'mov rax, qword ptr [rbx + 0xe0]',
        0x3d6dcc9: 'lea rsi, [r12 + 0x3d0]',
        0x3d6dcd1: 'movzx eax, word ptr [r12 + 0x4ae]',
        0x3d6dcda: 'lea rbp, [r12 - 0x50]',
        0x3d6dd09: 'mov edx, 0x14',
        0x3d6dd11: f'call qword ptr [{MEMCMP:#x}]',
        0x3d6dd24: 'add rbp, 0x58',
        0x3d6dd2b: 'add rbx, -0x14',
        0x3d6dd5c: 'mov r12, qword ptr [r12 + r15*8 + 0x4b0]',
        0x3d6dd70: 'lea rdi, [rbx + 0xd0]',
        0x3d6dd7a: f'call {SEARCH:#x}',
        0x3d6dd87: 'cmp rdx, qword ptr [rbx + 0xe8]',
        0x3d6dd94: 'add rdx, qword ptr [rbx + 0xe0]',
        0x3d6dda7: 'mov rax, qword ptr [rbx + 0xd8]',
        0x3d6ddae: 'imul rcx, rdx, 0x70',
        0x3d6ddb6: 'add rbp, 0x18',
        0x3d6ddba: 'mov ebx, dword ptr [rbp + 0x38]',
        0x3d6ddbd: 'mov edi, 0x10',
        0x3d6ddc2: f'call qword ptr [{ALLOC:#x}]',
        0x3d6ddd1: 'mov dword ptr [rax], ebx',
        0x3d6ddd3: 'mov qword ptr [rsp + 0x18], 4',
        0x3d6dde6: 'mov qword ptr [rsp + 0x28], 1',
        0x3d6de39: 'mov dword ptr [rax + r14*4], ebx',
        0x3d6de4f: f'call {NEXT:#x}',
        0x3d6dfa0: 'mov ebx, dword ptr [r14 + 0x38]',
        0x3d6dfa9: 'cmp r14, qword ptr [rsp + 0x18]',
        0x3d6dfb9: 'mov edx, 1',
        0x3d6dfbe: 'mov ecx, 1',
        0x3d6dfc3: 'mov r8d, 4',
        0x3d6dfd1: f'call {GROW:#x}',
        0x3d6dfe5: 'mov qword ptr [rcx + 0x10], rax',
        0x3d6dff1: 'movups xmmword ptr [rcx], xmm0',
        0x3d6dffb: 'mov qword ptr [rax], 0',
        0x3d6e002: 'mov qword ptr [rax + 8], 1',
        0x3d6e00a: 'mov qword ptr [rax + 0x10], 0',
    })
    calls = sorted({t for t in body.values() if t.startswith('call')})
    require(calls == [f'call {NEXT:#x}', f'call {GROW:#x}', f'call {SEARCH:#x}', 'call 0x63f0a50',
                      f'call qword ptr [{ALLOC:#x}]', f'call qword ptr [{ALLOC_FAILED:#x}]',
                      f'call qword ptr [{DEALLOC:#x}]', f'call qword ptr [{MEMCMP:#x}]'], 'collector',
            f'callees {calls}')
    loads = sorted(t for t in body.values() if re.search(r'dword ptr \[\w+ \+ 0x[0-9a-f]+\]$', t))
    require(loads == ['mov ebx, dword ptr [r14 + 0x38]', 'mov ebx, dword ptr [rbp + 0x38]'], 'collector',
            f'value loads {loads}')

    # The iterator and the ring search.
    step = decode(image, NEXT, 0x37c5b96)
    expect(step, 'iterator', {
        0x37c5981: 'mov rax, qword ptr [rdi + 0x40]',
        0x37c598a: 'dec rax',
        0x37c59ab: 'movzx edx, word ptr [rcx + 0xe6]',
        0x37c5a80: 'mov rdx, qword ptr [rcx]',
        0x37c5a8f: 'movzx eax, word ptr [rcx + 0xe4]',
        0x37c5b41: 'lea rax, [rax + rax*4]',
        0x37c5b45: 'lea rax, [rdx + rax*4]',
        0x37c5b49: 'add rax, 8',
    })
    search = decode(image, SEARCH, 0x4554e77)
    strides = sorted({t.split(', ')[-1] for t in search.values() if t.startswith('imul')})
    require(strides == ['0x70'], 'ring search', f'strides {strides}')
    widths = sorted({t for t in search.values() if t.startswith('mov edx')})
    require(widths == ['mov edx, 0x14'], 'ring search', f'compare widths {widths}')
    facts['collector'] = f'{COLLECTOR:#x}..0x3d6e05c'
    return facts


class Run:
    """One interpreter instance with libc and allocator hooks."""

    def __init__(self, image):
        self.m = x.Machine(image)
        self.mem = self.m.memory
        self.cursor = HEAP_BASE + 0x1000
        self.next = HEAP_BASE + 0x200000
        self.allocations = []
        self.panics = []
        for slot in (MEMCMP, MEMCPY, MEMMOVE, ALLOC, ALLOC_FAILED, DEALLOC, PANIC):
            self.mem.statics[slot] = slot
        self.m.slots = {MEMCMP: self.compare, MEMCPY: self.move, MEMMOVE: self.move, ALLOC: self.alloc,
                        ALLOC_FAILED: self.halt, DEALLOC: self.halt, PANIC: self.panic}
        self.m.real = frozenset({NEXT, SEARCH, INSERT, INSERT_RECURSING})

    def compare(self, m):
        a = self.mem.bytes_at(m.regs[RDI], m.regs[RDX])
        b = self.mem.bytes_at(m.regs[RSI], m.regs[RDX])
        m.regs[RAX] = 0 if a == b else 1 if a > b else MASK[8]

    def move(self, m):
        if m.regs[RDX]:
            self.mem.put_bytes(m.regs[RDI], self.mem.bytes_at(m.regs[RSI], m.regs[RDX]))
        m.regs[RAX] = m.regs[RDI]

    def alloc(self, m):
        size = m.regs[RDI]
        self.allocations.append(size)
        m.regs[RAX] = self.next
        self.next += (size + 15) & ~15

    def halt(self, m):
        raise x.Halt('unexpected allocator call')

    def panic(self, m):
        self.panics.append((m.regs[RDI], m.regs[RSI]))
        raise x.Halt('panic')

    def place(self, data):
        at = self.cursor
        self.mem.put_bytes(at, data)
        self.cursor += (len(data) + 15) & ~15
        return at

    def words(self, addr, n):
        return [self.mem.read(addr + 8 * i, 8) for i in range(n)]


def words(*values):
    return b''.join(v.to_bytes(8, 'little') for v in values)


def build_set(run, chain):
    out = run.place(bytes(0x18))
    run.m.run(SETS[chain][1], {RDI: out})
    root, height, length = run.words(out, 3)
    require(height == 0 and run.mem.read(root + 0xe6, 2) == length, 'sets', f'chain {chain} shape')
    keys = [run.mem.bytes_at(root + 8 + 20 * i, 20) for i in range(length)]
    return (root, height, length), keys


def ring(run, rows, wrapped):
    if not rows:
        return words(0, 8, 0, 0)
    cap = len(rows) + 2 if wrapped else len(rows)
    head = len(rows) - 1 if wrapped else 0
    buf = run.place(bytes(0x70 * cap))
    for i, (key, ip) in enumerate(rows):
        row = buf + 0x70 * ((head + i) % cap)
        run.mem.put_bytes(row, key)
        run.mem.put_bytes(row + 0x18 + 0x38, ip)
    return words(cap, buf, head, len(rows))


def node(run, rows, edges=()):
    at = run.place(bytes(0x4b0 + 8 * len(edges)))
    for i, (key, ip) in enumerate(rows):
        run.mem.put_bytes(at + 0x3d0 + 20 * i, key)
        run.mem.put_bytes(at + 8 + 0x58 * i + 0x38, ip)
    run.mem.write(at + 0x4ae, 2, len(rows))
    for i, edge in enumerate(edges):
        run.mem.write(at + 0x4b0 + 8 * i, 8, edge)
        run.mem.write(edge, 8, at)
        run.mem.write(edge + 0x4ac, 2, i)
    return at


def tree(run, rows, two_level):
    if not rows:
        return words(I64_MIN, 0, 0, 0)
    if two_level and len(rows) >= 3:
        mid = len(rows) // 2
        root = node(run, rows[mid:mid + 1], (node(run, rows[:mid]), node(run, rows[mid + 1:])))
        return words(I64_MIN, root, 1, len(rows))
    return words(I64_MIN, node(run, rows), 0, len(rows))


def collect(image, chain, profiles, form):
    run = Run(image)
    (root, height, length), keys = build_set(run, chain)
    rows = sorted(profiles.items())
    if form.startswith('ring'):
        table = ring(run, rows, form == 'ring-wrapped')
    else:
        table = tree(run, rows, form == 'tree-two-level')
    payload = run.place(bytes(0xd0) + table)
    iterator = run.place(words(1, 0, root, height, 1, 0, root, height, length, payload))
    out = run.place(bytes(0x18))
    before = len(run.allocations)
    run.m.run(COLLECTOR, {RDI: out, RSI: iterator})
    cap, ptr, n = run.words(out, 3)
    ips = [run.mem.bytes_at(ptr + 4 * i, 4) for i in range(n)]
    require(n or (cap, ptr) == (0, 1), 'replay', f'empty result ({cap}, {ptr:#x})')
    return keys, cap, ips, run.allocations[before:]


def dotted(ip):
    return '.'.join(map(str, ip))


def case_inputs(keys_by_chain):
    for chain in (1, 2, 3):
        keys = keys_by_chain[chain]
        yield chain, 'empty', {}
        for mask in range(16):
            for pattern in ('distinct', 'shared'):
                profiles = {key: bytes((203, 0, 113, i + 1)) for i, key in enumerate(OUTSIDERS)}
                near = bytes(keys[1][:19] + bytes([keys[1][19] ^ 1]))
                profiles[near] = bytes((203, 0, 113, 9))
                for i, key in enumerate(keys):
                    if mask >> i & 1:
                        profiles[key] = bytes((10, chain, mask, i + 1)) if pattern == 'distinct' \
                            else bytes((10, chain, 0, 7))
                yield chain, f'{pattern}-{mask:04b}', profiles


def replay(image, only=None):
    keys_by_chain = {chain: build_set(Run(image), chain)[1] for chain in SETS}
    out = []
    for chain, label, profiles in case_inputs(keys_by_chain):
        if only is not None and (chain, label) not in only:
            continue
        results = []
        for form in FORMS:
            keys, cap, ips, allocations = collect(image, chain, profiles, form)
            require(allocations == ([0x10] if ips else []), 'replay', f'{chain} {label} {form} {allocations}')
            results.append((cap, ips))
        require(all(r == results[0] for r in results), 'replay', f'{chain} {label} forms disagree {results}')
        cap, ips = results[0]
        out.append({'chain': chain, 'case': label, 'keys': [k.hex() for k in keys_by_chain[chain]],
                    'profiles': [[k.hex(), dotted(v)] for k, v in sorted(profiles.items())],
                    'forms': list(FORMS), 'capacity': cap, 'ips': [dotted(ip) for ip in ips]})
    return keys_by_chain, out


def getter(image):
    mapping = {}
    for tag in range(4):
        run = Run(image)
        for static, _ in SETS.values():
            run.mem.statics[static + 0x18] = 0  # Once state COMPLETE
        try:
            mapping[tag] = hex(run.m.run(GETTER, {RDI: tag}))
        except x.Halt:
            require(run.panics == [(0x7de6a6, 13 << 1 | 1)], 'getter', f'tag {tag} {run.panics}')
            mapping[tag] = 'panic (0x7de6a6, 13 << 1 | 1)'
    want = {0: 'panic (0x7de6a6, 13 << 1 | 1)', 1: '0x64fdb50', 2: '0x64fdb70', 3: '0x64fdb30'}
    require(mapping == want, 'getter', f'{mapping}')
    return mapping


def committed():
    return [json.loads(line) for line in CASES.read_text().splitlines()]


def derive(image, only=None, write=False):
    facts = derive_static(image)
    facts['getter'] = getter(image)
    keys_by_chain, cases = replay(image, only)
    for chain, keys in keys_by_chain.items():
        require(keys == sorted(keys) and len(set(keys)) == 4, 'sets', f'chain {chain} order')
        facts[f'chain {chain} keys'] = [k.hex() for k in keys]
    for case in cases:
        member = {k: v for k, v in case['profiles'] if k in case['keys']}
        want = [member[k] for k in case['keys'] if k in member]
        require(case['ips'] == want, 'replay', f"{case['chain']} {case['case']} is not ascending-key order")
    if write:
        CASES.write_text(''.join(json.dumps(c, separators=(',', ':'), sort_keys=True) + '\n' for c in cases))
    stored = committed()
    if only is not None:
        stored = [c for c in stored if (c['chain'], c['case']) in only]
    require(cases == stored, 'replay', 'results differ from cases.jsonl')
    facts['cases'] = len(cases)
    facts['capacities'] = sorted({c['capacity'] for c in cases})
    return facts


def rela_entry(image, slot):
    rela = image.named['.rela.dyn']
    for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
        if int.from_bytes(image.blob[at:at + 8], 'little') == slot:
            return at
    raise Reject(f'no relocation for {slot:#x}')


def mutated(image, patches):
    blob = bytearray(image.blob)
    for va, raw in patches:
        at = va if va < 0 else image.offset(va)
        blob[abs(at):abs(at) + len(raw)] = raw
    out = copy.copy(image)
    out.blob = bytes(blob)
    out.relative_map = None
    return out


SUBSET = {(3, 'distinct-1111'), (3, 'distinct-1010'), (3, 'distinct-0101'), (1, 'shared-0110')}


def controls(image):
    """(name, patches, check expected to reject). A negative address is a file offset."""
    first_key = next(va for va, t in decode(image, 0x46e83c0, 0x46e8788).items()
                     if t.startswith('mov dword ptr [rsp + 0x58], '))
    # The direct call 0x2add88f (to 0x2ac3a80, in the validator arm's FDE) retargeted to the collector.
    retarget = (COLLECTOR - (0x2add88f + 5)).to_bytes(4, 'little', signed=True)
    # The addend of the first .rela.dyn entry (RELATIVE 0x63f36c0 -> 0x14193a0), unrelated to the collector.
    first_addend = image.named['.rela.dyn']['offset'] + 16
    return [
        ('a fourth call reaches the collector', [(0x2add890, retarget)], 'references'),
        ('a relocation addend names the collector', [(-first_addend, COLLECTOR.to_bytes(8, 'little'))],
         'references'),
        ('local restore reads +0xb9b', [(0x2cc2ebb, b'\x9b')], 'local restore'),
        ('profile value read at +0x3c', [(0x3d6ddbc, b'\x3c')], 'collector'),
        ('first allocation 0x20 bytes', [(0x3d6ddbe, b'\x20')], 'collector'),
        ('payload capture at iterator +0x40', [(0x3d6dc97, b'\x40')], 'collector'),
        ('ring row stride 0x78', [(0x3d6ddb1, b'\x78')], 'collector'),
        ('validator arm reads +0xb9b', [(0x2ade2e0, b'\x9b')], 'validator arm'),
        ('UseLocal captures +0xd80', [(0x2b42204, b'\x80')], 'use local'),
        ('getter slot redirected', [(-(rela_entry(image, GETTER_SLOT) + 16), (GETTER + 1).to_bytes(8, 'little'))],
         'validator arm'),
        ('iterator key stride 12', [(0x37c5b44, b'\x40')], 'iterator'),
        ('ring search takes the wrong half', [(0x4554d9e, b'\x4c')], 'replay'),
        ('Mainnet initializer key byte', [(first_key + 7, b'\x00')], 'replay'),
        ('later tree values at stride 0x60', [(0x3d6def7, b'\x60')], 'replay'),
    ]


def main():
    image = x.load_image()
    facts = derive(image, write='--write' in sys.argv)
    print(json.dumps(facts, indent=1, sort_keys=True))
    rejected = 0
    for name, patches, check in controls(image):
        try:
            derive(mutated(image, patches), only=SUBSET)
        except (Reject, x.Halt) as err:
            text = str(err) if isinstance(err, Reject) else f'replay: halt {err}'
            require(text.startswith(check), 'control', f'{name} rejected by {text}')
            print(f'control rejected: {name}: {text[:160]}')
            rejected += 1
            continue
        raise Reject(f'control accepted: {name}')
    print(f'VERIFIED: validator IP collector, {facts["cases"]} cases, {rejected} corruption controls rejected')


if __name__ == '__main__':
    try:
        main()
    except (Reject, x.EvidenceError, x.Halt) as err:
        print(f'FAIL: {err}')
        sys.exit(1)
