#!/usr/bin/env python3
"""RE-010 #3920: what does node #115 check before a raw 11 (setSubDeployers) action reaches the deploy adapter 0x29467e0, on the central route 0x2c1c680 and on the MultiSig route 0x2c12690 -> 0x2bdbaa0?

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed.

Two static paths reach the adapter (RE-010-node115-set-sub-deployers-adapter):

- central: 0x2c1c680 calls it at 0x2c1c9e1;
- MultiSig: 0x2c12690 calls the router 0x2bdbaa0 at 0x2c129f7, and the router's
  arm 68 (0x60a360[68] = 0x2bdca61) calls it at 0x2bdca84.

Three modes run on the same 23 vectors, each from its entry, with every check
body run from its bytes and the adapter call hooked (the hook records the
arguments and stops the run):

- central: 0x2c1c680 with rcx = the Hip3DeployAction value;
- multisig: 0x2c12690 with rcx = a payload whose +0x18 points to an Action with
  variant word 0xca (0x86 + 68) and the same value at +8;
- router: 0x2bdbaa0 from its own entry on that payload (no wrapper).

routes.tsv holds one record per vector and mode: the calls made in order with
their results, the user each check and the adapter receive, the outcome, and
the account record byte +0x3d after the run.

Modelled: malloc, free, memcmp and the panic slots (the insert packet's
models), the clock call 0x5c842e0 in the router prologue (returns 0, 0). The
index map's control bytes are placed with the binary's own hash 0x4717440,
run from its bytes on the state's two key words. The account map holds at most
one element (the count-1 path of 0x2b6e750).

    python3 research/work-items/RE-010-node115-deploy-route-checks/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ADAPTER_PACKET = ROOT / 'research' / 'work-items' / 'RE-010-node115-set-sub-deployers-adapter' / 'verify.py'
_spec = importlib.util.spec_from_file_location('set_sub_deployers_adapter', ADAPTER_PACKET)
ad = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ad)
act, ins, x = ad.act, ad.ins, ad.x

ROUTES_TSV = HERE / 'routes.tsv'
CENTRAL, MULTISIG, ROUTER, ADAPTER = 0x2c1c680, 0x2c12690, 0x2bdbaa0, 0x29467e0
SELECT, INNER_SELECT, CLASSIFIER, CLOCK = 0x2947ff0, 0x2bdb5b0, 0x36c30f0, 0x5c842e0
CHECK1, CHECK2, OVERRIDE, HASH, PROBE = 0x2c202b0, 0x2c206b0, 0x2a8ab70, 0x4717440, 0x3ed25b0
HIP3_DEPLOY_WORD = 0xca                  # Action variant word of arm 68 (0x86 + 68)
STATE_SIZE = 0x4000
K0, K1 = 0x0706050403020100, 0x0f0e0d0c0b0a0908   # hasher key words at state +0x3cd8, +0x3ce0
NONE1 = act.NONE + 1                     # row +0x408 value that makes the selection flag 0

# Bodies run from their bytes: start -> (FDE end, role).
BODIES = {
    CENTRAL: (0x2c1cbc9, 'central deploy caller (calls the adapter at 0x2c1c9e1)'),
    MULTISIG: (0x2c12c09, 'MultiSig caller (calls the router at 0x2c129f7)'),
    ROUTER: (0x2bdcb65, 'MultiSig inner-action router; arm 68 calls the adapter at 0x2bdca84'),
    OVERRIDE: (0x2a8ae55, 'two-hop address map at state +0xa18'),
    HASH: (0x47175ab, 'keyed hash of a 20-byte address (state +0x3cd8, +0x3ce0)'),
    0x45927a0: (0x4592977, 'hash write (from 0x47174b4)'),
    PROBE: (0x3ed26d2, 'index map probe at state +0x3ca0'),
    SELECT: (0x29486f9, 'Hip3DeployAction selection'),
    INNER_SELECT: (0x2bdb911, 'inner Action selection by variant word (table 0x60a080)'),
    CLASSIFIER: (0x36c3175, 'inner Action reduction classifier (GOT 0x64e7a78, table 0x79afb0)'),
    0x26d5bb0: (0x26d5cbb, 'selection set insert'),
    CHECK1: (0x2c206ab, 'first check, borrows the selection (table 0x60a730)'),
    CHECK2: (0x2c20a84, 'second check, owns the selection (table 0x60a744)'),
    0x2443a40: (0x2443dea, 'selection set IntoIter next'),
    0x4200710: (0x42009c2, 'system-address test (GOT 0x64e7a98)'),
    0x4200a50: (0x4200d89, 'system address by index (GOT 0x64e7140)'),
    0x4200d90: (0x4200e89, 'system-address range tail'),
    0x2b6e750: (0x2b6e825, 'account map lookup at state +0x968'),
    0x2c94f00: (0x2c9524a, 'status drop (0x36 temporary)'),
}
GOT = {0x64e7a98: 0x4200710, 0x64e7140: 0x4200a50, 0x64e7a78: CLASSIFIER}
# Slots only checked, not run: the first check's tag 1 test (raw 11 never builds a tag 1 element).
STATIC_GOT = {0x64e7a88: 0x3c48920}

# Table entries: (table, index, target, what).
TABLE_ENTRIES = [
    (0x5fe5ac, 11, 0x294801b, 'selection arm of raw 11: name bound, row by name'),
    (0x60a080, 68, 0x2bdb67f, 'inner selection arm of variant word 0xca: calls 0x2947ff0'),
    (0x79afb0, 68, 0x36c3115, 'classifier arm of 0xca: returns 0 (xor eax, eax at 0x36c3103)'),
    (0x60a360, 68, 0x2bdca61, 'router arm 68: calls the adapter'),
    (0x60a730, 4, 0x2c20320, 'first check, element tag 6: no test'),
    (0x60a744, 4, 0x2c2081e, 'second check, element tag 6: class = not flag'),
    (0x60a080, 52, 0x2bdb5d9, 'inner selection arm of 0xba (MultiSig): re-dispatch on Action +0x20'),
    (0x79afb0, 52, 0x36c3120, 'classifier arm of 0xba: re-dispatch on Action +0x20'),
    (0x60a360, 52, 0x2bdc831, 'router arm 52: calls the router on the nested payload (0x2bdc843)'),
    (0x60a730, 1, 0x2c20518, 'first check, element tags 0, 1 and 3: tests only tag 1 (0x3c48920 on state +0x90)'),
    (0x60a730, 2, 0x2c20572, 'first check, element tag 4: set in the 0x158-byte records at state +0xb0'),
]

# (VA, capstone text, RIP-relative address or None, what it shows)
ANCHORS = [
    (0x2c1c6a2, 'call 0x2a8ab70', None, 'central: two-hop map, rdi = rsp+0x40, rsi = state, rdx = identity'),
    (0x2c1c6e8, 'mov r13, qword ptr [r14 + 0x3cb0]', None, 'central: index map count'),
    (0x2c1c74e, 'call 0x4717440', None, 'central: hash (count >= 2)'),
    (0x2c1c761, 'call 0x3ed25b0', None, 'central: probe'),
    (0x2c1c795, 'mov rax, qword ptr [r14 + 0xb78]', None, 'central: address set root'),
    (0x2c1c80e, 'mov rdi, r12', None, 'central: first set search key is the identity'),
    (0x2c1c89e, 'mov rdi, rsp', None, 'central: second set search key is the effective user'),
    (0x2c1c916, 'mov word ptr [rax + 0x10], 0x120', None, 'central: set hit -> status 0x120'),
    (0x2c1c92f, 'call 0x2947ff0', None, 'central: selection'),
    (0x2c1c939, 'cmp eax, 0x1a2', None, 'central: selection status'),
    (0x2c1c963, 'mov rdx, rsp', None, 'central: first check gets the effective user'),
    (0x2c1c971, 'call 0x2c202b0', None, 'central: first check'),
    (0x2c1c999, 'lea rdx, [rsp + 0x20]', None, 'central: second check gets the effective user copy'),
    (0x2c1c9a9, 'xor r8d, r8d', None, 'central: reduction byte 0'),
    (0x2c1c9ac, 'call 0x2c206b0', None, 'central: second check'),
    (0x2c1c9be, 'mov eax, dword ptr [r12 + 0x10]', None, 'central: adapter gets the original identity'),
    (0x2c1c9e1, 'call 0x29467e0', None, 'central: adapter'),
    (0x2c1ca4b, 'mov word ptr [rbx + 0x10], ax', None, 'central: selection error status'),
    (0x2c1ca4f, 'mov byte ptr [rbx], 0xf', None, 'central: error result tag'),
    (0x2c127a3, 'mov rdi, qword ptr [rbp + 0x18]', None, 'MultiSig: inner Action pointer at payload +0x18'),
    (0x2c127af, 'call qword ptr [rip + 0x38d52c3]', 0x64e7a78, 'MultiSig: reduction classifier'),
    (0x2c127bb, 'jne 0x2c12944', None, 'MultiSig: a reducing inner action skips the address set'),
    (0x2c12a78, 'mov word ptr [rax + 0x10], 0x120', None, 'MultiSig: set hit -> status 0x120'),
    (0x2c12954, 'call 0x2bdb5b0', None, 'MultiSig: inner selection'),
    (0x2c12998, 'call 0x2c202b0', None, 'MultiSig: first check'),
    (0x2c129be, 'movzx r8d, byte ptr [rsp + 0xf]', None, 'MultiSig: reduction byte = classifier result'),
    (0x2c129d9, 'call 0x2c206b0', None, 'MultiSig: second check'),
    (0x2c129f7, 'call 0x2bdbaa0', None, 'MultiSig: router with the payload and the original identity'),
    (0x2bdbaba, 'mov r12, qword ptr [rsi + 0x18]', None, 'router: inner Action pointer at payload +0x18'),
    (0x2bdbafb, 'call 0x5c842e0', None, 'router prologue: clock (modelled)'),
    (0x2bdca84, 'call 0x29467e0', None, 'router arm 68: adapter'),
    (0x2bdb686, 'call 0x2947ff0', None, 'inner selection arm 0xca: the same selection'),
    (0x2bdb5d9, 'mov rsi, qword ptr [rsi + 0x20]', None, 'inner selection arm 0xba: nested Action pointer'),
    (0x36c3120, 'mov rdi, qword ptr [rdi + 0x20]', None, 'classifier arm 0xba: nested Action pointer'),
    (0x2bdc843, 'call 0x2bdbaa0', None, 'router arm 52: the router on the nested payload'),
    (0x2948029, 'cmp rcx, 0x64', None, 'selection: name longer than 100 bytes -> 0x158'),
    (0x2948208, 'call qword ptr [rip + 0x3b9e85a]', 0x64e6a68, 'selection: row by name'),
    (0x29482ef, 'cmp r14, qword ptr [r15 + r12 + 0x378]', None, 'selection: Main row -> flag 0'),
    (0x294830d, 'cmp qword ptr [r15 + 0x408], rax', None, 'selection: flag = row +0x408 != i64::MIN+1'),
    (0x294839b, 'mov qword ptr [rsp], 6', None, 'selection: one element, tag 6'),
    (0x2c2081e, 'not dl', None, 'second check: class = not flag'),
    (0x2c208ca, 'mov word ptr [rax], 0x19f', None, 'second check: two classes -> 0x19f'),
    (0x2c2093a, 'call qword ptr [rip + 0x38c7158]', 0x64e7a98, 'second check: system address passes'),
    (0x2c20967, 'add rdi, 0x968', None, 'second check: account map'),
    (0x2c209ac, 'mov word ptr [rax], 0x36', None, 'second check: no account -> 0x36'),
    (0x2c20997, 'mov byte ptr [rbx + 0x3d], r12b', None, 'second check: unset byte 2 takes the class'),
    (0x2c209bb, 'lea eax, [rcx*2 + 0x1a0]', None, 'second check: other class -> 0x1a0, same -> 0x1a2'),
    (0x2c204ac, 'sub rsi, 2', None, 'first check: table 0x60a730 index = element tag - 2'),
    (0x2c204b5, 'cmovb rsi, rdx', None, 'first check: tags 0 and 1 take index 1'),
    (0x2c20518, 'cmp rax, 1', None, 'first check, entry 1: only tag 1 is tested'),
    (0x2c20540, 'call qword ptr [rip + 0x38c7542]', 0x64e7a88, 'first check, tag 1: test on state +0x90 (true -> 0x16e)'),
    (0x2c2057f, 'mov rax, qword ptr [r14 + 0xb0]', None, 'first check, tag 4: records at state +0xb0'),
    (0x2c20586, 'imul rcx, rdx, 0x158', None, 'first check, tag 4: 0x158-byte records'),
    (0x2c20687, 'mov bp, 0x16e', None, 'first check, tag 1: test true -> 0x16e'),
    (0x2c2066d, 'mov bp, 0x16e', None, 'first check, tag 4: key found -> 0x16e (not reached by tag 6)'),
]
STRINGS = {0x120: 'Can only send reduce-only orders.', 0x158: 'Invalid input length',
           0x156: 'Invalid perp DEX', 0x36: 'User does not exist.', 0x1a0: 'User cannot trade the specified asset',
           0x19f: 'Action cannot trade the specified assets together', 0x16e: 'User actions frozen for token'}

USERS = dict(ins.USERS)
USERS['S'] = bytes([0x20] + [0] * 18 + [5])     # in [0x20 00.., 0x20 ..01869f) of 0x4200710
USERS['0'] = bytes(20)
NAMES = {v: k for k, v in USERS.items()}

DEXES = [('main', '""', 0), ('hip3', 'abc', 0), ('hip3', 'xyz', NONE1), ('hip3', 'N*101', 0)]

# (name, caller, DEX name, account {user: byte +0x3d}, alias map, two-hop map, address set)
VECTORS = [
    ('unset-class', 'Z', 'abc', {'Z': 2}, {}, {}, ()),
    ('same-class', 'Z', 'abc', {'Z': 0}, {}, {}, ()),
    ('other-class', 'Z', 'abc', {'Z': 1}, {}, {}, ()),
    ('flag0-dex-class1', 'Z', 'xyz', {'Z': 1}, {}, {}, ()),
    ('flag0-dex-class0', 'Z', 'xyz', {'Z': 0}, {}, {}, ()),
    ('flag0-dex-unset', 'Z', 'xyz', {'Z': 2}, {}, {}, ()),
    ('main-dex-unset', 'Z', '""', {'Z': 2}, {}, {}, ()),
    ('no-account', 'Z', 'abc', {}, {}, {}, ()),
    ('system-user', 'S', 'abc', {}, {}, {}, ()),
    ('zero-user', '0', 'abc', {}, {}, {}, ()),
    ('set-caller', 'Z', 'abc', {'Z': 2}, {}, {}, ('Z',)),
    ('set-other', 'Z', 'abc', {'Z': 2}, {}, {}, ('B',)),
    ('alias-1', 'Z', 'abc', {'A': 2}, {'Z': 'A'}, {}, ()),
    ('alias-1-account-of-caller', 'Z', 'abc', {'Z': 2}, {'Z': 'A'}, {}, ()),
    ('alias-2', 'Z', 'abc', {'A': 2}, {'B': 'C', 'Z': 'A'}, {}, ()),
    ('alias-set', 'Z', 'abc', {'A': 2}, {'Z': 'A'}, {}, ('A',)),
    ('two-hop-1', 'Z', 'abc', {'A': 2}, {}, {'Z': 'A'}, ()),
    ('two-hop-2', 'Z', 'abc', {'B': 2}, {}, {'Z': 'A', 'A': 'B'}, ()),
    ('two-hop-before-alias', 'Z', 'abc', {'A': 2}, {'Z': 'C'}, {'Z': 'A'}, ()),
    ('name-101', 'Z', 'N*101', {'Z': 2}, {}, {}, ()),
    ('unknown-dex', 'Z', 'qqq', {'Z': 2}, {}, {}, ()),
    ('set-and-name-101', 'Z', 'N*101', {'Z': 2}, {}, {}, ('Z',)),
    ('no-account-unknown-dex', 'Z', 'qqq', {}, {}, {}, ()),
]

# Per mode: call sites (VA -> label) and the instruction after a call (VA -> (label, kind, offset)).
SITES = {
    'central': {0x2c1c6a2: 'two-hop', 0x2c1c74e: 'hash', 0x2c1c761: 'probe', 0x2c1c811: 'set:identity',
                0x2c1c8a1: 'set:user', 0x2c1c92f: 'select', 0x2c1c971: 'check1', 0x2c1c9ac: 'check2',
                0x2c1c9e1: 'adapter'},
    'multisig': {0x2c126b2: 'two-hop', 0x2c1275b: 'hash', 0x2c1276e: 'probe', 0x2c127af: 'classifier',
                 0x2c12841: 'set:identity', 0x2c128d3: 'set:user', 0x2c12954: 'select', 0x2c12998: 'check1',
                 0x2c129d9: 'check2', 0x2c129f7: 'router', 0x2bdbafb: 'clock', 0x2bdca84: 'adapter'},
    'router': {0x2bdbafb: 'clock', 0x2bdca84: 'adapter'},
}
SITES['nested'] = {**SITES['multisig'], 0x2bdc843: 'router'}
AFTER = {
    'central': {0x2c1c6a7: ('two-hop', 'byte', 0x40), 0x2c1c766: ('probe', 'al', 0), 0x2c1c934: ('select', 'word', 0x40),
                0x2c1c976: ('check1', 'word', 0x40), 0x2c1c9b1: ('check2', 'word', 0x40)},
    'multisig': {0x2c126b7: ('two-hop', 'byte', 0x50), 0x2c12773: ('probe', 'al', 0), 0x2c127b5: ('classifier', 'al', 0),
                 0x2c12959: ('select', 'word', 0x50), 0x2c1299d: ('check1', 'word', 0x50),
                 0x2c129de: ('check2', 'word', 0x50)},
    'router': {},
}
AFTER['nested'] = AFTER['multisig']
USER_ARG = {'check1', 'check2', 'adapter'}
MODES = ('central', 'multisig', 'nested', 'router')
MULTISIG_WORD = 0x86 + 52                # Action variant word of central entry 52 and router arm 52

# Controls: (modes, code patches {VA: byte}, data overrides {VA: dword}, what).
CONTROLS = [
    (('central',), {0x2c1c91a: 0x21}, {}, 'central set status 0x120 -> 0x121 (0x2c1c916)'),
    (('multisig',), {0x2c12a7c: 0x21}, {}, 'MultiSig set status 0x120 -> 0x121 (0x2c12a78)'),
    (('central', 'multisig'), {0x2c209b9: 0x95}, {}, 'second check sete -> setne (0x2c209b8)'),
    (('central', 'multisig'), {0x294802c: 0x65}, {}, 'selection name bound 0x64 -> 0x65 (0x2948029)'),
    (('central', 'multisig'), {0x2c209af: 0x37}, {}, 'second check status 0x36 -> 0x37 (0x2c209ac)'),
    (('multisig',), {0x2c127bc: 0x84}, {}, 'MultiSig classifier test jne -> je (0x2c127bb)'),
    (('multisig',), {}, {0x79afb0 + 4 * 68: (0x36c313d - 0x79afb0) & 0xffffffff},
     'classifier entry 68 -> 0x36c313d (mov al, 1: reducing)'),
    (('multisig', 'nested'), {}, {0x60a080 + 4 * 68: (0x2bdb5f5 - 0x60a080) & 0xffffffff},
     'inner selection entry 68 -> 0x2bdb5f5 (empty selection)'),
    (('nested',), {}, {0x60a080 + 4 * 52: (0x2bdb5f5 - 0x60a080) & 0xffffffff},
     'inner selection entry 52 -> 0x2bdb5f5 (no re-dispatch to the nested action)'),
]


class Reached(Exception):
    """The adapter call was reached; args holds its registers."""


# Every static reference (byte scan of the adapter packet): the adapter from the
# router's arm 68 and the central caller; the router from the MultiSig caller and
# its own arm 52; the inner selection only from the MultiSig caller; the selection
# from the inner selection's arm 0xca and the central caller; each caller once,
# from the central switch function.
REFERENCES = {
    ADAPTER: [('call', 0x2bdca84), ('call', 0x2c1c9e1)],
    ROUTER: [('call', 0x2bdc843), ('call', 0x2c129f7)],
    INNER_SELECT: [('call', 0x2c12954)],
    SELECT: [('call', 0x2bdb686), ('call', 0x2c1c92f)],
    CENTRAL: [('call', 0x2bdb134)],
    MULTISIG: [('call', 0x2bdb08a)],
}


def entry(image, table, k):
    return table + struct.unpack_from('<i', image.blob, image.offset(table) + 4 * k)[0]


def status_text(image, status):
    """The text the action-error Display arm of a status writes: its first
    RIP-relative lea and its `mov edx, length` before the first jump or call."""
    va = handler = entry(image, ad.DISPLAY_TABLE, status)
    lea = length = None
    for _ in range(8):
        text, size, rip = ad.decode_at(image, va)
        if text.startswith('lea ') and rip is not None and lea is None:
            lea = rip
        if text.startswith('mov edx, ') and length is None:
            length = int(text.split(', ')[1], 0)
        if text.startswith(('jmp', 'call', 'ret')):
            break
        va += size
    if lea is None or length is None:
        return handler, None
    return handler, bytes(image.blob[image.offset(lea):image.offset(lea) + length])


class Routes:
    def __init__(self, image, patches=None, data=None):
        self.h = act.Harness(image, patches)
        m = self.h.m
        relative = image.relative()
        for slot, target in GOT.items():
            if relative.get(slot) != target:
                raise x.EvidenceError('GOT %#x does not relocate to %#x' % (slot, target))
            m.memory.statics[slot] = target
        m.memory.statics.update(data or {})
        m.real = frozenset(set(act.BODIES) | set(BODIES))
        m.calls = {ADAPTER: self.adapter, CLOCK: self.clock}
        self.mode, self.trace, self.users = None, [], {}
        step = m.step

        def traced(row):
            if self.mode is not None:
                va = row.va
                label = SITES[self.mode].get(va)
                if label is not None:
                    if label in USER_ARG:
                        self.users[label] = m.memory.bytes_at(m.regs[x.RDX], 20)
                    if self.trace and self.trace[-1][0] == label and label.startswith('set:'):
                        self.trace[-1][1] += 1
                    else:
                        self.trace.append([label, 1, None])
                after = AFTER[self.mode].get(va)
                if after is not None:
                    label, kind, off = after
                    rsp = m.regs[x.RSP]
                    if kind == 'word':
                        value = '%#x' % self.h.get(rsp + off, 2)
                    elif kind == 'byte':
                        value = 'some' if self.h.get(rsp + off, 1) == 1 else 'none'
                    else:
                        value = '%d' % (m.regs[x.RAX] & 1)
                    for item in reversed(self.trace):
                        if item[0] == label:
                            item[2] = value
                            break
            return step(row)
        m.step = traced

    def adapter(self, m):
        raise Reached({'rdi': m.regs[x.RDI], 'rsi': m.regs[x.RSI], 'rdx': m.memory.bytes_at(m.regs[x.RDX], 20),
                       'rcx': m.regs[x.RCX]})

    def clock(self, m):
        m.regs[x.RAX] = 0
        m.regs[x.RDX] = 0
        m.keep_rdx = True

    def key_hash(self, key):
        buf = self.h.zeroed(0x18)
        self.h.m.memory.put_bytes(buf, key)
        return self.h.m.run(HASH, {x.RDI: K0, x.RSI: K1, x.RDX: buf})

    def build(self, vector):
        name, caller, dex, account, alias, hops, addr_set = vector
        h, m = self.h, self.h.m
        m.memory.reset()
        h.top = x.HEAP_BASE + 0x40
        h.events = []
        state = h.zeroed(STATE_SIZE)
        table = h.zeroed(0x510 * len(DEXES), 8)
        for i, (kind, text, flag_word) in enumerate(DEXES):
            row = table + 0x510 * i
            h.put(row + 0x378, act.NONE if kind == 'main' else 0)
            h.put(row + 0x408, flag_word)
            h.put(row + 0x50, i)
            schema = h.zeroed(0x90, 8)
            h.put(row + 0x4a0, schema)
            h.string(schema, act.expand(text))
            h.ring(schema + 0x50, None, [])
            m.memory.put_bytes(schema + 0x70, USERS['Z'])
        for j, value in enumerate((len(DEXES), table, len(DEXES))):
            h.put(state + 0x7c0 + 8 * j, value)
        record = None
        if account:
            (user, byte), = account.items()
            ad.identity_table(h, state, USERS[user], 0, 0x968)
            record = h.get(state + 0x970) + 8
            h.put(record + 0x3d, byte, 1)
        h.put(state + 0xa18, act.NONE)            # two-hop map: B-tree variant
        if hops:
            node = h.zeroed(0x8d0, 8)              # leaf: vals +8 (0xb8 each, target +0xa0), keys +0x7f0, len +0x8ce
            for i, (k, v) in enumerate(sorted((USERS[k], USERS[v]) for k, v in hops.items())):
                m.memory.put_bytes(node + 0x7f0 + 20 * i, k)
                m.memory.put_bytes(node + 8 + 0xb8 * i + 0xa0, v)
            h.put(node + 0x8ce, len(hops), 2)
            h.put(state + 0xa20, node)
            h.put(state + 0xa30, len(hops))
        if addr_set:
            node = h.zeroed(0xe8, 8)               # leaf: keys +8 (20 each), len +0xe6
            for i, k in enumerate(sorted(USERS[k] for k in addr_set)):
                m.memory.put_bytes(node + 8 + 20 * i, k)
            h.put(node + 0xe6, len(addr_set), 2)
            h.put(state + 0xb78, node)
            h.put(state + 0xb88, len(addr_set))
        h.put(state + 0x3cd8, K0)
        h.put(state + 0x3ce0, K1)
        if alias:
            items = [(USERS[k], USERS[v]) for k, v in alias.items()]
            entries = h.zeroed(0x30 * len(items), 8)
            for i, (k, v) in enumerate(items):
                m.memory.put_bytes(entries + 0x30 * i + 8, k)
                m.memory.put_bytes(entries + 0x30 * i + 0x1c, v)
            h.put(state + 0x3ca0, len(items))
            h.put(state + 0x3ca8, entries)
            h.put(state + 0x3cb0, len(items))
            if len(items) >= 2:
                base = h.zeroed(16 * 8 + 32, 16)
                ctrl = base + 16 * 8
                m.memory.put_bytes(ctrl, b'\xff' * 32)
                for i, (k, v) in enumerate(items):
                    hashed = self.key_hash(k)
                    h.put(entries + 0x30 * i, hashed)
                    pos = hashed & 15
                    slot = (pos + m.memory.bytes_at(ctrl + pos, 16).index(0xff)) & 15
                    h.put(ctrl + slot, hashed >> 57, 1)
                    h.put(ctrl + 16 + slot, hashed >> 57, 1)
                    h.put(ctrl - 8 * (slot + 1), i)
                h.put(state + 0x3cb8, ctrl)
                h.put(state + 0x3cc0, 15)
                h.put(state + 0x3cd0, len(items))
        value = h.zeroed(0xa0, 8)
        h.put(value, 11, 1)
        h.string(value + 8, act.expand(dex))
        data = h.zeroed(22, 1)
        m.memory.put_bytes(data, bytes([1, 9]) + USERS['B'])
        for j, word in enumerate((1, data, 1)):
            h.put(value + 0x20 + 8 * j, word)
        inner = h.zeroed(0xa8, 8)
        h.put(inner, HIP3_DEPLOY_WORD)
        m.memory.put_bytes(inner + 8, m.memory.bytes_at(value, 0xa0))
        payload = h.zeroed(0x40, 8)
        h.put(payload + 0x18, inner)
        outer = h.zeroed(0x60, 8)                  # a MultiSig Action whose payload (+8) holds the inner pointer at +0x18
        h.put(outer, MULTISIG_WORD)
        h.put(outer + 0x20, inner)
        nested = h.zeroed(0x40, 8)
        h.put(nested + 0x18, outer)
        who = h.zeroed(0x18)
        m.memory.put_bytes(who, USERS[caller])
        out = h.zeroed(0x100)
        return dict(state=state, value=value, inner=inner, payload=payload, nested=nested, who=who, out=out,
                    record=record)

    def run(self, mode, vector):
        w = self.build(vector)
        h, m = self.h, self.h.m
        before = m.memory.bytes_at(w['state'], STATE_SIZE)
        self.mode, self.trace, self.users = mode, [], {}
        # central (out, state, identity, value); MultiSig (out, state, identity, payload), the
        # payload's +0x18 pointing to the 0xca Action, or (nested) to a 0xba Action whose own
        # payload points to it; router (out, payload, identity, state), as 0x2c12690 calls it.
        if mode == 'router':
            entry_va, args = ROUTER, {x.RDI: w['out'], x.RSI: w['payload'], x.RDX: w['who'], x.RCX: w['state']}
        else:
            entry_va = CENTRAL if mode == 'central' else MULTISIG
            args = {x.RDI: w['out'], x.RSI: w['state'], x.RDX: w['who'],
                    x.RCX: {'central': w['value'], 'multisig': w['payload'], 'nested': w['nested']}[mode]}
        reached = None
        try:
            m.run(entry_va, args)
        except Reached as hit:
            reached = hit.args[0]
        finally:
            self.mode = None
        if reached is not None:
            names = {w['out']: 'out', w['value']: 'value', w['inner'] + 8: 'inner+8', w['state']: 'state'}
            rdi = names.get(reached['rdi'], 'router frame' if mode != 'central' else '%#x' % reached['rdi'])
            outcome = 'adapter: rdi=%s rsi=%s rdx=%s rcx=%s' % (
                rdi, names.get(reached['rsi'], '%#x' % reached['rsi']), NAMES.get(reached['rdx'], reached['rdx'].hex()),
                names.get(reached['rcx'], '%#x' % reached['rcx']))
        else:
            res = m.memory.bytes_at(w['out'], 0x20)
            if res[0] != 0xf:
                raise x.Halt('%s returned without the adapter and without tag 0xf (%#x)' % (mode, res[0]))
            outcome = '0xf:%#x' % struct.unpack_from('<H', res, 0x10)[0]
        calls = ' '.join(label + ('*%d' % n if n > 1 else '') + ('=%s' % v if v is not None else '')
                         for label, n, v in self.trace)
        users = ' '.join('%s=%s' % (k, NAMES.get(self.users[k], self.users[k].hex()))
                         for k in ('check1', 'check2') if k in self.users) or '-'
        after = '-' if w['record'] is None else '%d' % h.get(w['record'] + 0x3d, 1)
        changed = sorted(o for o in range(STATE_SIZE) if before[o] != m.memory.bytes_at(w['state'] + o, 1)[0])
        return [calls, users, outcome, after, ','.join('+%#x' % o for o in changed) or 'none']


def describe(vector):
    name, caller, dex, account, alias, hops, addr_set = vector
    parts = ['caller %s' % caller, 'DEX %s' % dex,
             'account ' + (','.join('%s:+0x3d=%d' % kv for kv in account.items()) or 'none')]
    if alias:
        parts.append('alias ' + ','.join('%s>%s' % kv for kv in alias.items()))
    if hops:
        parts.append('two-hop ' + ','.join('%s>%s' % kv for kv in hops.items()))
    if addr_set:
        parts.append('set ' + ','.join(addr_set))
    return '; '.join(parts)


def derive(image, patches=None, data=None, modes=MODES, safe=False):
    routes = Routes(image, patches, data)
    rows = []
    for vector in VECTORS:
        for mode in modes:
            try:
                row = routes.run(mode, vector)
            except x.Halt as err:
                if not safe:
                    raise
                row = ['halt: %s' % err, '-', '-', '-', '-']
            rows.append([vector[0], describe(vector), mode] + row)
    return rows, routes


def render(rows):
    head = ('# vector\tsetup (raw 11 on the DEX; items 1:9:B)\tmode\tcalls in order (=result: two-hop some/none, '
            'probe found, classifier reducing, status word; set:*n = n memcmp calls)\tuser given to the two checks'
            '\toutcome (adapter registers, or out +0 tag 0xf and +0x10 status)\taccount byte +0x3d after'
            '\tstate bytes written')
    return '\n'.join([head] + ['\t'.join(r) for r in rows]) + '\n'


def check_static(image, failures):
    for start, (end, role) in BODIES.items():
        got = image.exact_fde(start)
        if got != (start, end):
            failures.append('FDE %#x: %s, expected end %#x (%s)' % (start, got, end, role))
        else:
            body = bytes(image.blob[image.offset(start):image.offset(end)])
            print('FDE %#x..%#x %6d B sha256 %s  %s' % (start, end, end - start, hashlib.sha256(body).hexdigest(), role))
    relative = image.relative()
    for slot, target in sorted(STATIC_GOT.items()):
        fde = image.exact_fde(target)
        print('GOT %#x -> %#x (FDE %s)  checked, not run' % (slot, relative.get(slot, 0),
                                                           fde and '%#x..%#x' % fde))
        if relative.get(slot) != target or fde is None:
            failures.append('GOT %#x does not relocate to the FDE %#x' % (slot, target))
    for table, k, target, what in TABLE_ENTRIES:
        got = entry(image, table, k)
        print('table %#x[%d] = %#x  %s' % (table, k, got, what))
        if got != target:
            failures.append('table %#x[%d] = %#x, expected %#x' % (table, k, got, target))
    for va, text, want_rip, what in ANCHORS:
        got, _, rip = ad.decode_at(image, va)
        print('anchor %#x %-44s %s' % (va, got + ('' if rip is None else ' -> %#x' % rip), what))
        if got != text or (want_rip is not None and rip != want_rip):
            failures.append('anchor %#x: %r (%s), expected %r' % (va, got, rip and hex(rip), text))
    for status, text in sorted(STRINGS.items()):
        handler, got = status_text(image, status)
        print('status %#x (%d): Display arm %#x writes %r' % (status, status, handler, got))
        if got != text.encode():
            failures.append('status %#x text %r, expected %r' % (status, got, text))
    refs = ad.static_references(image, [CENTRAL, MULTISIG, ROUTER, ADAPTER, INNER_SELECT, SELECT, CHECK1, CHECK2])
    for target in (ADAPTER, ROUTER, INNER_SELECT, SELECT, CENTRAL, MULTISIG):
        got = sorted(refs[target], key=lambda r: r[1])
        print('references to %#x: %s' % (target, ', '.join('%s %#x (fn %#x)' % (k, a, image.fde(a)[0])
                                                         for k, a in got) or 'none'))
        if got != REFERENCES[target]:
            failures.append('references to %#x: %s' % (target, got))
    for target in (CHECK1, CHECK2):
        got = refs[target]
        fns = sorted({image.fde(a)[0] for _, a in got})
        print('references to %#x: %d calls in %d functions, %s' % (target, len(got), len(fns),
                                                                  'all in 0x2c03xxx..0x2c20xxx' if all(
                                                                      0x2c03000 <= f < 0x2c20000 for f in fns) else fns))
        if not ({CENTRAL, MULTISIG} <= set(fns)):
            failures.append('the two checks are not called from both wrappers')
    return refs


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--write', action='store_true', help='rewrite routes.tsv')
    args = ap.parse_args()
    image = x.load_image()
    failures = []
    refs = check_static(image, failures)
    rows, routes = derive(image)
    text = render(rows)
    m = routes.h.m
    covered = {}
    for va in m.seen:
        start = image.fde(va)[0]
        covered[start] = covered.get(start, 0) + 1
    print('steps %d; instructions executed per body: %s' % (m.steps, ', '.join(
        '%#x:%d' % kv for kv in sorted(covered.items()))))
    for row in rows:
        print('%-26s %-8s %s | %s' % (row[0], row[2], row[5], row[3]))
    by = {}
    for row in rows:
        by.setdefault(row[0], {})[row[2]] = row
    for mode in ('multisig', 'nested'):
        same = sum(1 for v in by.values() if v['central'][5].split(' rdi=')[0] == v[mode][5].split(' rdi=')[0]
                   and v['central'][4] == v[mode][4] and v['central'][6] == v[mode][6])
        print('central and %s outcomes, check users and +0x3d equal on %d/%d vectors' % (mode, same, len(by)))
        if same != len(by):
            failures.append('central and %s differ' % mode)
    reached = sum(1 for v in by.values() if v['router'][5].startswith('adapter'))
    print('router from its own entry reaches the adapter on %d/%d vectors' % (reached, len(by)))
    if reached != len(by):
        failures.append('the router alone refused a vector')
    for modes, patches, data, what in CONTROLS:
        other, _ = derive(image, patches, data, modes, safe=True)
        base = [r for r in rows if r[2] in modes]
        changed = sum(1 for a, b in zip(base, other) if a != b)
        print('control %-62s %d/%d records change' % (what, changed, len(base)))
        if not changed:
            failures.append('control not detected: %s' % what)
    if args.write:
        ROUTES_TSV.write_text(text)
    elif ROUTES_TSV.exists() and ROUTES_TSV.read_text() != text:
        failures.append('routes.tsv differs from the derived records')
    if failures:
        print('FAIL')
        for f in failures:
            print('  ' + f)
        return 1
    print('OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
