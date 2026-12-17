#!/usr/bin/env python3
"""RE-010 #3920: how does the node #115 adapter 0x29467e0 build the raw 11 (setSubDeployers) action image, and is the dispatcher's out pointer its own rdi?

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed.

0x2c1c680 calls the adapter 0x29467e0 at 0x2c1c9e1 with rdi = its out pointer
(rbx), rsi = the Hip3DeployAction value (rbp), rdx = a 20-byte identity copy
([rsp+0x40]) and rcx = the exchange state (r14). The adapter looks the identity
up (0x2a8a770), tests the record's byte +0x3c against state +0x7b8/+0x7b9
(0xf with status 0x185 on failure), then jumps on the value's byte 0 through
table 0x5fe548. Entry 11 is 0x2946ad2: it clones the DEX name and the item Vec
into a stack image at [rsp+0x20] and joins 0x294766f, which calls the deploy
dispatcher 0x2c47660 at 0x294767d with rdi = r13, rsi = state, rdx = identity
and rcx = the image.

Both modes start at the adapter's entry:

- capture: the call at 0x294767d is a hook that records rdi, rsi, rdx and the
  0x38-byte image at rcx with the bytes its two buffers hold. The adapter, the
  identity lookup 0x2a8a770 (count-1 path) and the allocator models run. The
  bytes of the Hip3DeployAction value that the adapter reads are tracked. The
  records must equal records.tsv.
- chain: the dispatcher and the 30 bodies of RE-010-node115-set-sub-deployers-action
  run from their own bytes after the adapter. Each of that packet's 29 vectors
  passes its action image to the adapter as the Hip3DeployAction value (the
  serializer 0x28c25c0 gives variant 11 the same layout: dex at +8,
  subDeployers at +0x20). The records must reproduce its oracle.tsv exactly.

Modelled: malloc, free, realloc, memcpy, memmove, memcmp/bcmp and the panic
slots (the insert packet's models); the identity table at state +0x970/+0x978
(count 1, one 96-byte element whose key at +0x48 is the caller and whose
record is element +8); and the Once word of the lazy fallback record
(0x64fd9b0 +0x40, through GOT 0x64e71a8), read as 0, the completed state. The
file holds 3 there; the lazy initializer is not run.

Two more copies of the deploy stack exist (review of a20847b348): the timed
wrapper 0x52563e0 and the recording wrapper 0x52562e0 (both listed in
RE-010-node115-class-gated-wrappers). Each inlines the same account gate on
its own account map (state +0x968, or +0x14d8 in the recording layout) through
the generic lookup 0x4ef4480, clones the value with 0x5201f30 and calls its own
dispatcher copy (0x55b2720, 0x55aca20). The twin mode runs each wrapper, the
lookup and the clone from their bytes with the dispatcher copy hooked, on the
capture vectors and the gate grid; twins.tsv holds the records. The two
dispatcher copies are only decoded, not run against oracle.tsv.

    python3 research/work-items/RE-010-node115-set-sub-deployers-adapter/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ACTION = ROOT / 'research' / 'work-items' / 'RE-010-node115-set-sub-deployers-action' / 'verify.py'
_spec = importlib.util.spec_from_file_location('set_sub_deployers_action', ACTION)
act = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(act)
ins, x = act.ins, act.x

RECORDS = HERE / 'records.tsv'
ADAPTER, LOOKUP, DISPATCH = 0x29467e0, 0x2a8a770, act.DISPATCH
CALLER, SERIALIZER = 0x2c1c680, 0x28c25c0
CALL_SITE = 0x294767d
ARM_TABLE, SER_TABLE, NESTED_TABLE = 0x5fe548, 0x5fbdf4, 0x5fe590
ARM11, ARM14, ARM17 = 0x2946ad2, 0x2946a93, 0x2946ff9
NESTED = (0x294759c, 0x2947605)          # arm 17's block ending in jmp rax at 0x2947603
FALLBACK_GOT, FALLBACK = 0x64e71a8, 0x64fd9b0
STATE_SIZE, VALUE_SIZE, IMAGE_SIZE = 0xa00, 0xa0, 0x38
MARK = 0xee                              # filler of value bytes no field uses

# Bodies that run (FDE end, role); the caller and the serializer are only decoded.
BODIES = {
    ADAPTER: (0x2947ff0, 'Hip3DeployAction -> deploy dispatcher adapter'),
    LOOKUP: (0x2a8a8df, 'identity record lookup (from 0x2946814)'),
}
DECODED = {
    CALLER: (0x2c1cbc9, 'caller of the adapter (0x2c1c9e1)'),
    SERIALIZER: (0x28c34c3, 'Hip3DeployAction serializer (variant table 0x5fbdf4)'),
    0x2bdbaa0: (0x2bdcb65, 'router whose arm 68 calls the adapter (0x2bdca84)'),
    DISPATCH: (0x2c4d2e9, 'deploy dispatcher (central and direct stack)'),
    0x55b2720: (0x55b841b, 'deploy dispatcher copy of the timed stack'),
    0x55aca20: (0x55b271b, 'deploy dispatcher copy of the recording stack'),
    0x55f99b0: (0x55faa79, 'timed router, arm 68 calls 0x52563e0 (0x55fa998)'),
    0x55faa80: (0x55fbb49, 'recording router, arm 68 calls 0x52562e0 (0x55fba68)'),
    0x551dcf0: (0x551e559, 'calls 0x52563e0 at 0x551e333 after a 0x1a2 test'),
    0x550b430: (0x550bc99, 'calls 0x52562e0 at 0x550ba73 after a 0x1a2 test'),
    0x51f5970: (0x51f6cbe, 'Action clone, calls 0x5201f30 at 0x51f6beb'),
}

# The timed and recording copies of the deploy stack. RE-010-node115-class-gated-wrappers
# lists both wrappers; RE-010-node115-dispatch-switches arms.tsv has the timed router's arm
# 68. Each wrapper inlines the account gate on its own account map through the generic
# lookup 0x4ef4480, clones the value with 0x5201f30 into [rsp+0x10] and calls its own copy
# of the dispatcher with rdi = out, rsi = state, rdx = identity pointer, rcx = the clone.
# controls: (patch VA, byte, what) on the wrapper's gate, as GATE_CONTROLS on the adapter.
TWIN_LOOKUP, CONVERTER = 0x4ef4480, 0x5201f30
TWINS = [
    dict(copy='timed', wrapper=0x52563e0, end=0x52564d8, map=0x968, dispatch=0x55b2720,
         call=0x52564be, callers=[('call', 0x551e333), ('call', 0x55fa998)],
         controls=[({0x5256494: 0x02}, 'bound 3 -> 2 (cmp al, 3 at 0x5256493)'),
                   ({0x5256436: 0x05}, 'byte 4 -> 5 (cmp al, 4 at 0x5256435)'),
                   ({0x525648c: 0xb8}, 'second test reads +0x7b8 (0x5256489, disp 0x7b9 -> 0x7b8)')]),
    dict(copy='recording', wrapper=0x52562e0, end=0x52563d8, map=0x14d8, dispatch=0x55aca20,
         call=0x52563be, callers=[('call', 0x550ba73), ('call', 0x55fba68)],
         controls=[({0x5256394: 0x02}, 'bound 3 -> 2 (cmp al, 3 at 0x5256393)'),
                   ({0x5256336: 0x05}, 'byte 4 -> 5 (cmp al, 4 at 0x5256335)'),
                   ({0x525638c: 0xb8}, 'second test reads +0x7b8 (0x5256389, disp 0x7b9 -> 0x7b8)')]),
]
TWIN_BODIES = {
    0x52563e0: (0x52564d8, 'timed deploy wrapper: gate, clone, 0x55b2720'),
    0x52562e0: (0x52563d8, 'recording deploy wrapper: gate, clone, 0x55aca20'),
    TWIN_LOOKUP: (0x4ef4555, 'generic account-map lookup (map, key)'),
    CONVERTER: (0x52037d0, 'Hip3DeployAction clone'),
}
TWIN_STATE_SIZE = 0x1600
TWINS_TSV = HERE / 'twins.tsv'
CLONE_CONTROLS = [
    ({0x5203220: 0x0c}, 'clone image tag 0xb -> 0xc (mov byte at 0x520321e)'),
    ({0x52029d3: 0x15}, 'clone item source stride 0x16 -> 0x15 (add r14 at 0x52029d0)'),
]

# (VA, capstone text, RIP-relative address or None, what it shows)
ANCHORS = [
    (0x29467f1, 'mov r15, rcx', None, 'state kept in r15'),
    (0x29467f4, 'mov r14, rdx', None, 'identity pointer kept in r14'),
    (0x29467f7, 'mov r12, rsi', None, 'Hip3DeployAction value kept in r12'),
    (0x29467fa, 'mov r13, rdi', None, 'out pointer kept in r13'),
    (0x2946807, 'movaps xmmword ptr [rsp + 0x20], xmm0', None, 'identity bytes 0..15 copied to [rsp+0x20]'),
    (0x2946814, 'call 0x2a8a770', None, 'identity record lookup'),
    (0x2946819, 'movzx eax, byte ptr [rax + 0x3c]', None, 'record byte +0x3c'),
    (0x2946821, 'cmp byte ptr [r15 + 0x7b8], 0', None, 'byte 4: state +0x7b8 must be set'),
    (0x294683c, 'cmp al, 3', None, 'otherwise: byte below 3 passes'),
    (0x2946841, 'or al, byte ptr [r15 + 0x7b9]', None, 'or state +0x7b9 set'),
    (0x294682b, 'mov word ptr [r13 + 0x10], 0x185', None, 'refusal: status 0x185 at out +0x10'),
    (0x2946832, 'mov byte ptr [r13], 0xf', None, 'refusal: out +0 = 0xf'),
    (0x294684a, 'movzx eax, byte ptr [r12]', None, 'value byte 0 selects the arm'),
    (0x294684f, 'lea rcx, [rip - 0x234830e]', ARM_TABLE, 'arm table'),
    (0x294685d, 'jmp rax', None, 'arm dispatch'),
    (0x2946ad2, 'mov rbx, qword ptr [r12 + 0x18]', None, 'arm 11: name length, value +0x18'),
    (0x2946ae6, 'mov rax, qword ptr [r12 + 0x10]', None, 'name pointer, value +0x10 (length not 0)'),
    (0x2946af2, 'call qword ptr [rip + 0x3b98988]', 0x64df480, 'malloc(name length)'),
    (0x2946b10, 'call qword ptr [rip + 0x3b989f2]', 0x64df508, 'memcpy(new, name pointer, length)'),
    (0x2946b1b, 'mov qword ptr [rsp], r13', None, 'out pointer saved at [rsp]'),
    (0x2946b1f, 'mov r13, qword ptr [r12 + 0x30]', None, 'item count, value +0x30'),
    (0x2946b3a, 'mov rbx, qword ptr [r12 + 0x28]', None, 'item pointer, value +0x28 (count not 0)'),
    (0x2946b3f, 'lea rax, [r13*4]', None, '4n'),
    (0x2946b47, 'add rax, r13', None, '5n'),
    (0x2946b4a, 'lea r12, [rax*4]', None, '20n'),
    (0x2946b52, 'add r12, r13', None, '21n'),
    (0x2946b55, 'add r12, r13', None, '22n'),
    (0x2946b5b, 'call qword ptr [rip + 0x3b9891f]', 0x64df480, 'malloc(22 * count)'),
    (0x2946b85, 'movzx edx, word ptr [rbx]', None, 'item bytes 0..1'),
    (0x2946b94, 'movups xmm0, xmmword ptr [rbx + 2]', None, 'item bytes 2..17'),
    (0x2946b8d, 'mov edx, dword ptr [rbx + 0x12]', None, 'item bytes 18..21'),
    (0x2946b98, 'add rbx, 0x16', None, 'source stride 22'),
    (0x2946ba1, 'add rax, 0x16', None, 'destination stride 22'),
    (0x2946bb7, 'mov qword ptr [rsp + 0x40], r13', None, 'image +0x20 = item count'),
    (0x2946bbc, 'mov qword ptr [rsp + 0x48], rbp', None, 'image +0x28 = item buffer'),
    (0x2946bc1, 'mov qword ptr [rsp + 0x50], r13', None, 'image +0x30 = item count'),
    (0x2946bc6, 'mov qword ptr [rsp + 0x28], rbx', None, 'image +8 = name length'),
    (0x2946bcb, 'mov qword ptr [rsp + 0x30], rax', None, 'image +0x10 = name buffer'),
    (0x2946bd0, 'mov qword ptr [rsp + 0x38], rbx', None, 'image +0x18 = name length'),
    (0x2946bd5, 'mov byte ptr [rsp + 0x20], 0xb', None, 'image +0 = 11'),
    (0x2946bda, 'mov r13, qword ptr [rsp]', None, 'out pointer restored'),
    (0x2946bde, 'jmp 0x294766f', None, 'join, past its mov r13, rbx'),
    (0x294766c, 'mov r13, rbx', None, 'join entry of other arms (skipped by arm 11)'),
    (0x294766f, 'lea rcx, [rsp + 0x20]', None, 'rcx = image'),
    (0x2947674, 'mov rdi, r13', None, 'rdi = out'),
    (0x2947677, 'mov rsi, r15', None, 'rsi = state'),
    (0x294767a, 'mov rdx, r14', None, 'rdx = identity pointer'),
    (0x294767d, 'call 0x2c47660', None, 'deploy dispatcher'),
    (0x2947682, 'mov rax, r13', None, 'returns out'),
    (0x2947008, 'je 0x294759c', None, 'arm 17 -> nested block'),
    (0x294703a, 'jmp 0x29475a1', None, 'arm 17 -> nested block'),
    (0x29475f5, 'lea rcx, [rip - 0x234906c]', NESTED_TABLE, 'nested table of arm 17'),
    (0x2947603, 'jmp rax', None, 'nested dispatch of arm 17'),
    (0x2bdca61, 'add r12, 8', None, 'router 0x2bdbaa0: value = Action+8'),
    (0x2bdca72, 'movaps xmmword ptr [rsp], xmm0', None, 'router: identity bytes 0..15 at rsp'),
    (0x2bdca76, 'lea rdi, [rsp + 0x70]', None, 'router: out'),
    (0x2bdca7b, 'mov rdx, rsp', None, 'router: identity copy'),
    (0x2bdca7e, 'mov rsi, r12', None, 'router: Hip3DeployAction value'),
    (0x2bdca81, 'mov rcx, r15', None, 'router: state'),
    (0x2bdca84, 'call 0x29467e0', None, 'router -> adapter'),
    (0x2c4693c, 'cmp al, 2', None, 'registration gate in 0x2c46270: byte below 2 passes'),
    (0x46f1c4b, 'lea rsi, [rip - 0x3f139c3]', 0x7de28f, 'Display arm of status 0x185: text'),
    (0x46f1c52, 'mov edx, 0x2e', None, 'its length 46'),
    (0x2c1c9d3, 'lea rdx, [rsp + 0x40]', None, 'caller: identity copy'),
    (0x2c1c9d8, 'mov rdi, rbx', None, 'caller: out'),
    (0x2c1c9db, 'mov rsi, rbp', None, 'caller: Hip3DeployAction value'),
    (0x2c1c9de, 'mov rcx, r14', None, 'caller: state'),
    (0x2c1c9e1, 'call 0x29467e0', None, 'caller -> adapter'),
    (0x28c25ce, 'movzx eax, byte ptr [rdi]', None, 'serializer: variant byte 0'),
    (0x28c25d1, 'lea rcx, [rip - 0x22c67e4]', SER_TABLE, 'serializer: variant table'),
    (0x28c2852, 'lea rdx, [rip - 0x246d3e9]', 0x455470, 'variant 11: type name'),
    (0x28c2859, 'lea r9, [rip - 0x22c395f]', 0x5fef01, 'variant 11: variant name'),
    (0x28c286a, 'mov r8d, 0xb', None, 'variant index 11'),
    (0x28c2870, 'push 2', None, 'two fields'),
    (0x28c2872, 'push 0xf', None, 'variant name length 15'),
    (0x28c288e, 'lea rcx, [rbx + 8]', None, 'field dex = value +8'),
    (0x28c28bf, 'lea rsi, [rip - 0x22c4266]', 0x5fe660, 'field name dex'),
    (0x28c28cb, 'mov edx, 3', None, 'its length 3'),
    (0x28c28dd, 'add rbx, 0x20', None, 'field subDeployers = value +0x20'),
    (0x28c28e1, 'lea rsi, [rip - 0x22c3b96]', 0x5fed52, 'field name subDeployers'),
    (0x28c28ed, 'mov edx, 0xc', None, 'its length 12'),
    # The timed copy of the stack: wrapper 0x52563e0.
    (0x525640c, 'lea rdi, [rcx + 0x968]', None, 'timed: account map at state +0x968'),
    (0x5256418, 'call 0x4ef4480', None, 'timed: account lookup'),
    (0x525641d, 'mov r13, qword ptr [rip + 0x1290d84]', FALLBACK_GOT, 'timed: lazy fallback record'),
    (0x5256431, 'movzx eax, byte ptr [rax + 0x3c]', None, 'timed: record byte +0x3c'),
    (0x5256435, 'cmp al, 4', None, 'timed: byte 4'),
    (0x5256439, 'cmp byte ptr [r15 + 0x7b8], 0', None, 'timed: needs state +0x7b8'),
    (0x5256489, 'cmp byte ptr [r15 + 0x7b9], 0', None, 'timed: other bytes: state +0x7b9 set'),
    (0x5256493, 'cmp al, 3', None, 'timed: or byte below 3'),
    (0x5256497, 'mov word ptr [rbx + 0x10], 0x185', None, 'timed: refusal status 0x185'),
    (0x525649d, 'mov byte ptr [rbx], 0xf', None, 'timed: refusal out +0 = 0xf'),
    (0x52564a2, 'lea r13, [rsp + 0x10]', None, 'timed: clone destination'),
    (0x52564ad, 'call 0x5201f30', None, 'timed: Hip3DeployAction clone'),
    (0x52564b2, 'mov rdi, rbx', None, 'timed: rdi = out'),
    (0x52564b5, 'mov rsi, r15', None, 'timed: rsi = state'),
    (0x52564b8, 'mov rdx, r14', None, 'timed: rdx = identity pointer'),
    (0x52564bb, 'mov rcx, r13', None, 'timed: rcx = the clone'),
    (0x52564be, 'call 0x55b2720', None, 'timed: dispatcher copy'),
    # The recording copy: wrapper 0x52562e0.
    (0x525630c, 'lea rdi, [rcx + 0x14d8]', None, 'recording: account map at state +0x14d8'),
    (0x5256318, 'call 0x4ef4480', None, 'recording: account lookup'),
    (0x525631d, 'mov r13, qword ptr [rip + 0x1290e84]', FALLBACK_GOT, 'recording: lazy fallback record'),
    (0x5256331, 'movzx eax, byte ptr [rax + 0x3c]', None, 'recording: record byte +0x3c'),
    (0x5256335, 'cmp al, 4', None, 'recording: byte 4'),
    (0x5256339, 'cmp byte ptr [r15 + 0x7b8], 0', None, 'recording: needs state +0x7b8'),
    (0x5256389, 'cmp byte ptr [r15 + 0x7b9], 0', None, 'recording: other bytes: state +0x7b9 set'),
    (0x5256393, 'cmp al, 3', None, 'recording: or byte below 3'),
    (0x5256397, 'mov word ptr [rbx + 0x10], 0x185', None, 'recording: refusal status 0x185'),
    (0x525639d, 'mov byte ptr [rbx], 0xf', None, 'recording: refusal out +0 = 0xf'),
    (0x52563a2, 'lea r13, [rsp + 0x10]', None, 'recording: clone destination'),
    (0x52563ad, 'call 0x5201f30', None, 'recording: Hip3DeployAction clone'),
    (0x52563b2, 'mov rdi, rbx', None, 'recording: rdi = out'),
    (0x52563b5, 'mov rsi, r15', None, 'recording: rsi = state'),
    (0x52563b8, 'mov rdx, r14', None, 'recording: rdx = identity pointer'),
    (0x52563bb, 'mov rcx, r13', None, 'recording: rcx = the clone'),
    (0x52563be, 'call 0x55aca20', None, 'recording: dispatcher copy'),
    # The clone 0x5201f30, arm 11 (table 0x91dfb4[11] = 0x520217c): the image fields.
    (0x5201f47, 'movzx eax, byte ptr [rsi]', None, 'clone: value byte 0 selects the arm'),
    (0x5201f4a, 'lea rcx, [rip - 0x48e3f9d]', 0x91dfb4, 'clone: arm table'),
    (0x520217c, 'mov r15, qword ptr [r14 + 0x18]', None, 'clone arm 11: name length, value +0x18'),
    (0x5202953, 'mov r13, qword ptr [r14 + 0x30]', None, 'clone arm 11: item count, value +0x30'),
    (0x5202988, 'mov r14, qword ptr [r14 + 0x28]', None, 'clone arm 11: item pointer, value +0x28'),
    (0x52029d0, 'add r14, 0x16', None, 'clone arm 11: source stride 22'),
    (0x520321e, 'mov byte ptr [rbx], 0xb', None, 'clone arm 11: image +0 = 11'),
    # The generic lookup: map +8 element pointer, +0x10 count, key at element +0x48.
    (0x4ef448b, 'mov rbx, qword ptr [rdi + 0x10]', None, 'lookup: element count, map +0x10'),
    (0x4ef449e, 'mov r12, qword ptr [rdi + 8]', None, 'lookup: element pointer, map +8'),
    (0x4ef44a6, 'movdqu xmm1, xmmword ptr [r12 + 0x48]', None, 'lookup: key at element +0x48'),
    # The three dispatchers: tag table, arm 11's length test and the state field it passes.
    (0x2c47699, 'lea rax, [rip - 0x263cef8]', 0x60a7a8, 'dispatcher 0x2c47660: tag table'),
    (0x55b2759, 'lea rax, [rip - 0x4c8b4c4]', 0x92729c, 'dispatcher 0x55b2720: tag table'),
    (0x55aca59, 'lea rax, [rip - 0x4c85e58]', 0x926c08, 'dispatcher 0x55aca20: tag table'),
    (0x2c4799d, 'cmp rcx, 0x64', None, '0x2c47660 arm 11: name length above 100'),
    (0x2c479a3, 'mov r13w, 0x158', None, '0x2c47660 arm 11: status 0x158'),
    (0x55b2a5d, 'cmp rcx, 0x64', None, '0x55b2720 arm 11: name length above 100'),
    (0x55b2a63, 'mov r13w, 0x158', None, '0x55b2720 arm 11: status 0x158'),
    (0x55acd5d, 'cmp rcx, 0x64', None, '0x55aca20 arm 11: name length above 100'),
    (0x55acd63, 'mov r13w, 0x158', None, '0x55aca20 arm 11: status 0x158'),
    (0x2c479cb, 'add rsi, 0x7c0', None, '0x2c47660 arm 11: state +0x7c0'),
    (0x55b2a8b, 'add rsi, 0x7c0', None, '0x55b2720 arm 11: state +0x7c0'),
    (0x55acd8b, 'add rsi, 0x1330', None, '0x55aca20 arm 11: state +0x1330 (recording layout)'),
    # Routers and the other callers of the wrappers.
    (0x2bdbb1f, 'lea rax, [rip - 0x25d17c6]', 0x60a360, 'direct router 0x2bdbaa0: arm table'),
    (0x55f9a1b, 'lea rax, [rip - 0x4cd1f1a]', 0x927b08, 'timed router 0x55f99b0: arm table'),
    (0x55faaeb, 'lea rax, [rip - 0x4cd2e7a]', 0x927c78, 'recording router 0x55faa80: arm table'),
    (0x55fa998, 'call 0x52563e0', None, 'timed router arm 68 -> timed wrapper'),
    (0x55fba68, 'call 0x52562e0', None, 'recording router arm 68 -> recording wrapper'),
    (0x551e2fd, 'cmp word ptr [rsp + 0x70], 0x1a2', None, '0x551dcf0: 0x1a2 test before the call'),
    (0x551e333, 'call 0x52563e0', None, '0x551dcf0 -> timed wrapper'),
    (0x550ba3d, 'cmp word ptr [rsp + 0x70], 0x1a2', None, '0x550b430: 0x1a2 test before the call'),
    (0x550ba73, 'call 0x52562e0', None, '0x550b430 -> recording wrapper'),
    (0x51f6beb, 'call 0x5201f30', None, 'Action clone 0x51f5970: Hip3DeployAction clone'),
    (0x51f6c02, 'mov qword ptr [rbx], 0xca', None, 'Action clone: variant word 0xca, no dispatcher'),
]
STRINGS = [(0x455470, b'Hip3DeployAction'), (0x5fef01, b'setSubDeployers'), (0x5fe660, b'dex'),
           (0x5fed52, b'subDeployers'), (0x7de28f, b'Action disabled when unified account is active')]
DISPLAY_TABLE = 0x7d8c1c                 # action-error Display (status-text packet)
TABLE_ENTRIES = [(ARM_TABLE, 11, ARM11), (ARM_TABLE, 14, ARM14), (ARM_TABLE, 17, ARM17),
                 (SER_TABLE, 11, 0x28c2852), (DISPLAY_TABLE, 0x185, 0x46f1c40),
                 (0x60a360, 68, 0x2bdca61), (0x927b08, 68, 0x55fa975), (0x927c78, 68, 0x55fba45),
                 (0x60a7a8, 11, 0x2c47994), (0x92729c, 11, 0x55b2a54), (0x926c08, 11, 0x55acd54),
                 (0x91dfb4, 11, 0x520217c)]
ARM_COUNT = 18                           # arm-table entries 0..17 (the serializer's variants)

IDENTITY = bytes(range(0x30, 0x44))      # capture-mode caller: 20 distinct bytes


# Capture vectors: (name, DEX name, name capacity, items, item capacity,
# (record byte +0x3c, state +0x7b8, state +0x7b9)). Capacities differ from
# lengths so the image shows which word it takes.
OPEN = (0, 0, 0)
VECTORS = [
    ('abc-one-item', b'abc', 10, [(1, 9, 'B')], 4, OPEN),
    ('empty-name-no-items', b'', 0, [], 0, OPEN),
    ('three-items', b'xyz', 3, [(1, 9, 'B'), (0, 10, 'C'), (1, 22, 'D')], 7, OPEN),
    ('name-100-items-100', b'N' * 100, 128, act.refuse(100), 100, OPEN),
    ('name-101-items-101', b'N' * 101, 101, act.refuse(101), 200, OPEN),
    ('gate-4-7b8', b'abc', 3, [(1, 9, 'B')], 1, (4, 1, 0)),
    ('gate-4-7b9-only', b'abc', 3, [(1, 9, 'B')], 1, (4, 0, 1)),
    ('gate-3-7b9', b'abc', 3, [(1, 9, 'B')], 1, (3, 0, 1)),
    ('gate-3-7b8-only', b'abc', 3, [(1, 9, 'B')], 1, (3, 1, 0)),
    ('gate-2', b'abc', 3, [(1, 9, 'B')], 1, (2, 0, 0)),
]
CAP_WORDS = [0, 0xffffffffffffffff, 0x4142434445464748]

# Account-gate grid on the abc-one-item value: every record byte +0x3c below
# with every pair of state bytes +0x7b8, +0x7b9 below. gate.tsv holds the
# records; src/dex-registry/tests/deploy_account_gate_emulated.rs replays them
# against registry::deploy_account_gate_allows.
GATE = HERE / 'gate.tsv'
GATE_BYTES = [0, 1, 2, 3, 4, 5, 0x80, 0xff]
GATE_FLAGS = [0, 1, 0x80]
GATE_CONTROLS = [
    ({0x294683d: 0x02}, 'bound 3 -> 2 (cmp al, 3 at 0x294683c)'),
    ({0x294681e: 0x05}, 'byte 4 -> 5 (cmp al, 4 at 0x294681d)'),
    ({0x2946844: 0xb8}, 'second test reads +0x7b8 (or al at 0x2946841, disp 0x7b9 -> 0x7b8)'),
]


def code_controls():
    """(patches {VA: byte}, data overrides {VA: dword}, what changes)."""
    return [
        ({0x2946bd9: 0x0c}, {}, 'image tag 0xb -> 0xc (mov byte at 0x2946bd5)'),
        ({0x2946bdf: 0x89}, {}, 'arm 11 jmp 0x294766f -> 0x294766c (rdi = rbx)'),
        ({0x2946b9b: 0x15}, {}, 'item source stride 0x16 -> 0x15 (add rbx at 0x2946b98)'),
        ({}, {ARM_TABLE + 4 * 11: (ARM14 - ARM_TABLE) & 0xffffffff}, 'arm table 0x5fe548 entry 11 -> arm 14 0x2946a93'),
    ]


CHAIN_CONTROLS = [
    ({0x2946bd9: 0x0c}, 'image tag 0xb -> 0xc (mov byte at 0x2946bd5)'),
    ({0x2946bdf: 0x89}, 'arm 11 jmp 0x294766f -> 0x294766c (rdi = rbx)'),
]


def decode_at(image, va):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    md.detail = True
    raw = bytes(image.blob[image.offset(va):image.offset(va) + 16])
    insn = next(md.disasm(raw, va))
    rip = None
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            rip = va + insn.size + op.mem.disp
    return ('%s %s' % (insn.mnemonic, insn.op_str)).strip(), insn.size, rip


def entry(image, table, k):
    return table + struct.unpack_from('<i', image.blob, image.offset(table) + 4 * k)[0]


def check_static(image, failures):
    relative = image.relative()
    for start, (end, role) in sorted({**BODIES, **DECODED, **TWIN_BODIES}.items()):
        s, e = image.exact_fde(start)
        if (s, e) != (start, end):
            failures.append('%s FDE %#x..%#x != %#x..%#x' % (role, s, e, start, end))
        body = bytes(image.blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-56s %#x..%#x %5d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))
    print('anchors:')
    for va, want, want_rip, what in ANCHORS:
        got, _, rip = decode_at(image, va)
        note = '' if rip is None else ' -> %#x' % rip
        print('  %#x  %-42s %s' % (va, got + note, what))
        if got != want:
            failures.append('%#x: %r != %r' % (va, got, want))
        if want_rip is not None and rip != want_rip:
            failures.append('%#x: RIP-relative %s != %#x' % (va, rip, want_rip))
    for va, text in STRINGS:
        got = bytes(image.blob[image.offset(va):image.offset(va) + len(text)])
        print('string %#x %r' % (va, got))
        if got != text:
            failures.append('string %#x %r' % (va, got))
    for table, k, want in TABLE_ENTRIES:
        got = entry(image, table, k)
        print('table %#x[%d] = %#x' % (table, k, got))
        if got != want:
            failures.append('table %#x[%d] = %#x != %#x' % (table, k, got, want))
    # The GOT slot of the lazy fallback record and the file's Once word.
    slot = relative.get(FALLBACK_GOT)
    once = struct.unpack_from('<I', image.blob, image.offset(FALLBACK + 0x40))[0]
    print('GOT %#x relocates to %s; file dword at +0x40 = %d' % (FALLBACK_GOT, slot and '%#x' % slot, once))
    if slot != FALLBACK:
        failures.append('GOT %#x does not relocate to %#x' % (FALLBACK_GOT, FALLBACK))
    for slot, name in ((0x64df480, 'malloc'), (0x64df508, 'memcpy')):
        if slot not in ins.SLOTS or ins.SLOTS[slot] != name:
            failures.append('slot %#x is not the %s model' % (slot, name))
    check_nested(image, failures)
    found = static_references(image, list(REFERENCES))
    for target, want in REFERENCES.items():
        got = sorted(found[target], key=lambda r: r[1])
        print('static references to %#x: %s' % (target, ', '.join('%s at %#x (fn %#x)' % (
            kind, at, image.fde(at)[0] if kind != 'relocation' else 0) for kind, at in got) or 'none'))
        if got != want:
            failures.append('references to %#x: %s' % (target, got))


def check_nested(image, failures):
    """Only arm 17 reaches the nested block that ends in jmp rax at 0x2947603:
    no arm-table entry lands in it, the instruction before it is an
    unconditional jmp, and a linear sweep of the adapter finds exactly two
    direct branches into it, both in arm 17."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    end = BODIES[ADAPTER][0]
    code = bytes(image.blob[image.offset(ADAPTER):image.offset(ADAPTER) + (end - ADAPTER)])
    sweep = list(md.disasm(code, ADAPTER))
    covered = sum(i.size for i in sweep)
    into, before = [], None
    for insn in sweep:
        if insn.address + insn.size == NESTED[0]:
            before = '%s %s' % (insn.mnemonic, insn.op_str)
        if (insn.mnemonic.startswith('j') or insn.mnemonic == 'call') \
                and not NESTED[0] <= insn.address < NESTED[1]:
            try:
                target = int(insn.op_str, 16)
            except ValueError:
                continue
            if NESTED[0] <= target < NESTED[1]:
                into.append((insn.address, target))
    arms = [entry(image, ARM_TABLE, k) for k in range(ARM_COUNT)]
    in_body = all(ADAPTER <= a < end for a in arms)
    landing = [k for k, a in enumerate(arms) if NESTED[0] <= a < NESTED[1]]
    print('linear sweep of the adapter: %d instructions, %d of %d bytes' % (len(sweep), covered, len(code)))
    print('arm table entries 0..%d: %s' % (ARM_COUNT - 1, ' '.join('%#x' % a for a in arms)))
    print('direct branches from outside into the nested block %#x..%#x: %s; instruction before it: %s; '
          'arm entries in it: %s'
          % (NESTED[0], NESTED[1], ', '.join('%#x->%#x' % p for p in into), before, landing or 'none'))
    if covered != len(code) or not in_body:
        failures.append('adapter sweep incomplete or arm entry outside the body')
    if into != [(0x2947008, 0x294759c), (0x294703a, 0x29475a1)] or landing or not (before or '').startswith('jmp '):
        failures.append('the nested block is reachable other than from arm 17')
    if not (ARM17 < 0x2947008 < 0x294703a < entry(image, ARM_TABLE, 5)):
        failures.append('the two branches are not in arm 17 (0x2946ff9..0x294703f)')


def buffer_bytes(m, ptr, count):
    """The bytes an image buffer holds, or None when the words cannot be a buffer."""
    if count == 0:
        return b''
    if count > 0x10000:
        return None
    try:
        return m.memory.bytes_at(ptr, count)
    except x.Halt:
        return None


def static_references(image, targets):
    """Byte scan of .text for every rel32 call, jmp or jcc and every RIP-relative
    lea (REX.W 8d /r, mod 00, r/m 101) that resolves to a target, plus every
    R_X86_64_RELATIVE slot holding it. The scan does not follow instruction
    boundaries, so it finds a superset of the aligned references."""
    import re
    lo, data = image.text_bytes()
    found = {t: [] for t in targets}
    for m in re.finditer(rb'[\xe8\xe9]', data):
        i = m.start()
        t = lo + i + 5 + int.from_bytes(data[i + 1:i + 5], 'little', signed=True)
        if t in found:
            found[t].append(('call' if data[i] == 0xe8 else 'jmp', lo + i))
    for m in re.finditer(rb'\x0f[\x80-\x8f]', data):
        i = m.start()
        t = lo + i + 6 + int.from_bytes(data[i + 2:i + 6], 'little', signed=True)
        if t in found:
            found[t].append(('jcc', lo + i))
    for m in re.finditer(rb'[\x48\x4c]\x8d', data):
        i = m.start()
        if i + 7 <= len(data) and data[i + 2] & 0xc7 == 0x05:
            t = lo + i + 7 + int.from_bytes(data[i + 3:i + 7], 'little', signed=True)
            if t in found:
                found[t].append(('lea', lo + i))
    for slot, value in image.relative().items():
        if value in found:
            found[value].append(('relocation', slot))
    return found


# Every static reference. Three copies of the deploy stack: the dispatcher
# 0x2c47660 only from the adapter's call, the adapter from 0x2c1c680 and from
# the direct router 0x2bdbaa0; each dispatcher copy only from its own wrapper,
# and each wrapper from its router's arm 68 and one other caller. The clone
# 0x5201f30 is called by the two wrappers and the Action clone 0x51f5970.
REFERENCES = {
    DISPATCH: [('call', CALL_SITE)],
    ADAPTER: [('call', 0x2bdca84), ('call', 0x2c1c9e1)],
    CONVERTER: [('call', 0x51f6beb), ('call', 0x52563ad), ('call', 0x52564ad)],
}
for _twin in TWINS:
    REFERENCES[_twin['dispatch']] = [('call', _twin['call'])]
    REFERENCES[_twin['wrapper']] = list(_twin['callers'])


def spans(offsets):
    out, start, prev = [], None, None
    for o in sorted(offsets):
        if start is None:
            start = prev = o
        elif o == prev + 1:
            prev = o
        else:
            out.append((start, prev))
            start = prev = o
    if start is not None:
        out.append((start, prev))
    return ','.join('+%#x' % a if a == b else '+%#x..+%#x' % (a, b) for a, b in out) or 'none'


def lazy_fallback(image, memory):
    """GOT 0x64e71a8 holds 0x64fd9b0 after relocation; its Once word (+0x40) reads 0."""
    if image.relative().get(FALLBACK_GOT) != FALLBACK:
        raise x.EvidenceError('GOT %#x does not relocate to %#x' % (FALLBACK_GOT, FALLBACK))
    memory.statics[FALLBACK_GOT] = FALLBACK
    memory.statics[FALLBACK + 0x40] = 0


def identity_table(h, state, key, record_byte, base=0x968):
    """The account map at state + base: +8 (element pointer; +0x970 for the
    adapter) and +0x10 (count 1; +0x978): one 96-byte element whose key (+0x48,
    20 bytes) is the caller; the returned record is element +8, so the gate's
    byte +0x3c is element +0x44. The recording copy's map is at base 0x14d8."""
    element = h.zeroed(0x60, 8)
    h.m.memory.put_bytes(element + 0x48, key)
    h.put(element + 0x44, record_byte, 1)
    h.put(state + base + 8, element)
    h.put(state + base + 0x10, 1)


class Capture:
    """The adapter (or, with twin, a timed or recording wrapper) from its entry
    with the dispatcher call hooked."""

    def __init__(self, image, patches=None, data=None, twin=None):
        self.h = act.Harness(image, patches)
        m = self.h.m
        if twin is None:
            self.entry, self.map_base, self.state_size = ADAPTER, 0x968, STATE_SIZE
            m.real = frozenset(BODIES)
            m.calls = {DISPATCH: self.hook}
        else:
            self.entry, self.map_base, self.state_size = twin['wrapper'], twin['map'], TWIN_STATE_SIZE
            m.real = frozenset((twin['wrapper'], TWIN_LOOKUP, CONVERTER))
            m.calls = {twin['dispatch']: self.hook}
        lazy_fallback(image, m.memory)
        m.memory.statics.update(data or {})
        self.mallocs = []
        plain_malloc = self.h.malloc

        def malloc(machine):
            plain_malloc(machine)
            self.mallocs.append((machine.regs[x.RDI], machine.regs[x.RAX]))
        m.slots[m.memory.statics[0x64df480]] = malloc
        self.window, self.reads = None, None
        memory = m.memory
        plain = memory.bytes_at

        def bytes_at(addr, count):
            if self.reads is not None:
                lo, hi = self.window
                for a in range(max(addr, lo), min(addr + count, hi)):
                    self.reads.add(a - lo)
            return plain(addr, count)
        memory.bytes_at = bytes_at

    def hook(self, m):
        self.reads, reads = None, self.reads
        rcx = m.regs[x.RCX]
        image = m.memory.bytes_at(rcx, IMAGE_SIZE)
        q = [struct.unpack_from('<Q', image, o)[0] for o in range(0, IMAGE_SIZE, 8)]
        self.call = {
            'rdi': m.regs[x.RDI], 'rsi': m.regs[x.RSI], 'rdx': m.regs[x.RDX], 'rcx': rcx, 'image': image,
            'name': buffer_bytes(m, q[2], q[3]), 'items': buffer_bytes(m, q[5], 22 * q[6]),
        }
        self.reads = reads

    def run(self, name, cap, items, item_cap, gate, caps=None):
        h, m = self.h, self.h.m
        m.memory.reset()
        h.top = x.HEAP_BASE + 0x40
        h.events, self.mallocs, self.call = [], [], None
        state = h.zeroed(self.state_size)
        record_byte, b8, b9 = gate
        h.put(state + 0x7b8, b8, 1)
        h.put(state + 0x7b9, b9, 1)
        identity_table(h, state, IDENTITY, record_byte, self.map_base)
        who = h.zeroed(0x18)
        m.memory.put_bytes(who, IDENTITY)
        name_buf = h.zeroed(len(name), 1) if name else 1
        if name:
            m.memory.put_bytes(name_buf, name)
        data = b''.join(bytes([allowed, action]) + ins.USERS[user] for allowed, action, user in items)
        item_buf = h.zeroed(len(data), 1) if data else 1
        if data:
            m.memory.put_bytes(item_buf, data)
        value = h.zeroed(VALUE_SIZE, 8)
        m.memory.put_bytes(value, bytes([11]) + bytes([MARK]) * (VALUE_SIZE - 1))
        name_cap, items_cap = caps if caps else (cap, item_cap)
        for off, word in ((8, name_cap), (0x10, name_buf), (0x18, len(name)),
                          (0x20, items_cap), (0x28, item_buf), (0x30, len(items))):
            h.put(value + off, word)
        out = h.zeroed(0x80)
        before = m.memory.bytes_at(value, VALUE_SIZE)
        self.window, self.reads = (value, value + VALUE_SIZE), set()
        rax = m.run(self.entry, {x.RDI: out, x.RSI: value, x.RDX: who, x.RCX: state})
        reads, self.reads = self.reads, None
        if m.memory.bytes_at(value, VALUE_SIZE) != before:
            raise x.Halt('the adapter wrote its input value')
        return dict(out=out, state=state, who=who, value=value, name=name, data=data, name_buf=name_buf,
                    item_buf=item_buf, rax=rax, reads=reads, result=m.memory.bytes_at(out, 0x80))


def describe_buffer(ptr, length, source, want, mallocs, got):
    if got is None:
        return 'unreadable %#x' % ptr
    if length == 0:
        return 'dangling %#x' % ptr if ptr == 1 else 'unexpected %#x' % ptr
    if ptr == source:
        return 'the input buffer'
    fresh = (length, ptr) in mallocs
    return '%s(%d)%s' % ('malloc' if fresh else 'unknown', length, ', same bytes' if got == want else ', DIFFERENT bytes')


def capture_row(cap, vector, caps=None):
    name, text, ncap, items, icap, gate = vector
    r = cap.run(text, ncap, items, icap, gate, caps)
    who = 'out' if r['rax'] == r['out'] else '%#x' % r['rax']
    head = [name, 'tag 11; name %d (cap %d); items %d (cap %d)' % (len(text), ncap, len(items), icap),
            'byte %d; +0x7b8 %d; +0x7b9 %d' % gate]
    if cap.call is None:
        res = r['result']
        status = struct.unpack_from('<H', res, 0x10)[0]
        outcome = 'no call; out +0 %#x, +0x10 %#x' % (res[0], status) if res[0] == 0xf else 'no call; out +0 %#x' % res[0]
        calls = ';'.join(e for e in cap.h.events if e.startswith(('malloc:', 'free:'))) or 'none'
        return head + [outcome, '-', '-', '-', '-', calls, spans(r['reads']), 'rax ' + who]
    c = cap.call
    names = {r['out']: 'out', r['state']: 'state', r['who']: 'identity'}
    args = 'rdi=%s rsi=%s rdx=%s' % tuple(names.get(c[k], '%#x' % c[k]) for k in ('rdi', 'rsi', 'rdx'))
    img = c['image']
    q = {o: struct.unpack_from('<Q', img, o)[0] for o in range(8, IMAGE_SIZE, 8)}
    pad = img[1:8]
    pad_text = 'identity bytes 1..7' if pad == IDENTITY[1:8] else pad.hex()
    name_desc = 'cap %d, %s, len %d' % (q[8], describe_buffer(q[0x10], q[0x18], r['name_buf'], r['name'],
                                                               cap.mallocs, c['name']), q[0x18])
    item_desc = 'cap %d, %s, len %d' % (q[0x20], describe_buffer(q[0x28], 22 * q[0x30], r['item_buf'], r['data'],
                                                                  cap.mallocs, c['items']), q[0x30])
    allocs = ';'.join(e for e in cap.h.events if e.startswith(('malloc:', 'free:'))) or 'none'
    return head + ['call 0x2c47660; out untouched' if r['result'] == bytes(0x80) else 'call; out written',
                   args, '%#x' % img[0], pad_text, name_desc, item_desc, allocs, spans(r['reads']), 'rax ' + who]


def derive_capture(image, patches=None, data=None, safe=False, twin=None):
    cap = Capture(image, patches, data, twin)
    rows = []
    for vector in VECTORS:
        try:
            row = capture_row(cap, vector)
            if cap.call is not None:
                same = []
                for word in CAP_WORDS:
                    other = capture_row(cap, vector, caps=(word, word))
                    same.append(other[3:12] == row[3:12])
                row.append('%d/%d' % (sum(same), len(same)))
            else:
                row.append('-')
        except x.Halt as err:
            if not safe:
                raise
            row = [vector[0], 'halt: %s' % err] + ['-'] * 11
        rows.append(row)
    return rows, cap


def derive_gate(image, patches=None, twin=None):
    cap = Capture(image, patches, twin=twin)
    rows = []
    for byte in GATE_BYTES:
        for b8 in GATE_FLAGS:
            for b9 in GATE_FLAGS:
                r = cap.run(b'abc', 3, [(1, 9, 'B')], 1, (byte, b8, b9))
                if cap.call is not None:
                    same = cap.call['rdi'] == r['out'] and cap.call['image'][0] == 11
                    outcome = 'call' if same else 'call, other arguments'
                else:
                    res = r['result']
                    outcome = '%#x:%#x' % (res[0], struct.unpack_from('<H', res, 0x10)[0])
                rows.append(['%d' % byte, '%d' % b8, '%d' % b9, outcome])
    return rows


def render_gate(rows):
    head = ('# record byte +0x3c\tstate byte +0x7b8\tstate byte +0x7b9\tadapter 0x29467e0 (call: the '
            'dispatcher is called with rdi = out and a tag-11 image; 0xf:0x185: out +0 and +0x10, no call)')
    return '\n'.join([head] + ['\t'.join(r) for r in rows]) + '\n'


def render(rows):
    head = ('# vector\tHip3DeployAction value\tidentity record byte +0x3c; state bytes\tadapter result'
            '\tdispatcher arguments at 0x294767d\timage +0\timage +1..+7\timage name (+8 cap, +0x10 buffer, +0x18 len)'
            '\timage items (+0x20 cap, +0x28 buffer, +0x30 len)\tmalloc and free calls\tvalue bytes read'
            '\treturned rax\tcapacity words 0, ~0, 0x4142434445464748: same image')
    return '\n'.join([head] + ['\t'.join(r) for r in rows]) + '\n'


class Chain:
    """The action packet's 29 vectors entered at the adapter instead of the dispatcher."""

    def __init__(self, image, patches=None):
        self.h = act.Harness(image, patches)
        m = self.h.m
        m.real = frozenset(set(m.real) | set(BODIES))
        lazy_fallback(image, m.memory)
        self.problems = []
        inner = m.run

        def run(entry_va, args, stack=()):
            if entry_va != DISPATCH:
                return inner(entry_va, args, stack)
            out, ctx, who, value = args[x.RDI], args[x.RSI], args[x.RDX], args[x.RCX]
            state = self.h.zeroed(STATE_SIZE)
            m.memory.put_bytes(state, m.memory.bytes_at(ctx, 0x800))
            identity_table(self.h, state, m.memory.bytes_at(who, 20), 0)
            self.call = None
            rax = inner(ADAPTER, {x.RDI: out, x.RSI: value, x.RDX: who, x.RCX: state}, stack)
            if self.call is None:
                self.problems.append('the adapter did not call the dispatcher')
                return rax
            rdi, rsi, rdx, img, name, items = self.call
            q = [struct.unpack_from('<Q', img, o)[0] for o in range(0, IMAGE_SIZE, 8)]
            want_name = m.memory.bytes_at(self.h.get(value + 0x10), self.h.get(value + 0x18)) \
                if self.h.get(value + 0x18) else b''
            want_items = m.memory.bytes_at(self.h.get(value + 0x28), 22 * self.h.get(value + 0x30)) \
                if self.h.get(value + 0x30) else b''
            checks = [rax == out, rdi == out, rsi == state, rdx == who, img[0] == 11,
                      name == want_name, items == want_items, q[1] == q[3] == len(want_name),
                      q[4] == q[6] == len(want_items) // 22]
            if not all(checks):
                self.problems.append('call or image differs: %s' % checks)
            return rax
        m.run = run
        step = m.step

        def traced(row):
            if row.va == CALL_SITE:
                img = m.memory.bytes_at(m.regs[x.RCX], IMAGE_SIZE)
                q = [struct.unpack_from('<Q', img, o)[0] for o in range(0, IMAGE_SIZE, 8)]
                self.call = (m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], img,
                             buffer_bytes(m, q[2], q[3]), buffer_bytes(m, q[5], 22 * q[6]))
            return step(row)
        m.step = traced


def derive_chain(image, patches=None, safe=False):
    chain = Chain(image, patches)
    out = []
    for name, rows, caller, dex, items in act.VECTORS:
        spec, items = items if isinstance(items, tuple) else (ins.fmt_items(items), items)
        try:
            result, after = chain.h.run(rows, caller, dex, items)
            maps = '; '.join(ins.fmt_map(mp) for mp in after) if result == '0xe' else 'unchanged'
        except x.Halt as err:
            if not safe:
                raise
            result, maps = 'halt: %s' % err, '-'
        out.append((name, act.fmt_rows(rows), caller, dex, spec, result, maps))
    return out, chain


def coverage(image, machine):
    covered = {}
    for va in machine.seen:
        start = image.fde(va)[0]
        covered[start] = covered.get(start, 0) + 1
    return covered


def derive_twins(image, rows, gate_rows, failures):
    """Run the timed and recording wrappers (with the lookup 0x4ef4480 and the
    clone 0x5201f30 from their bytes, the dispatcher copy hooked) on the capture
    vectors and the gate grid. Each record must equal the adapter's. Controls:
    the wrapper's three gate patches, the account map at the other copy's
    offset, and two patches of the clone's arm 11. Returns twins.tsv."""
    lines = ['# copy\tkind\trecord: the columns of records.tsv (capture) or gate.tsv (gate), from the '
             'wrapper entry with the lookup 0x4ef4480 and the clone 0x5201f30 run and the dispatcher copy hooked']
    for twin in TWINS:
        name = '%s %#x' % (twin['copy'], twin['wrapper'])
        trows, tcap = derive_capture(image, twin=twin)
        covered = coverage(image, tcap.h.m)
        print('twin %s: capture steps %d; instructions executed per body: %s' % (
            name, tcap.h.m.steps, ', '.join('%#x:%d' % kv for kv in sorted(covered.items()))))
        if set(covered) != {twin['wrapper'], TWIN_LOOKUP, CONVERTER}:
            failures.append('twin %s: bodies run %s' % (name, sorted('%#x' % s for s in covered)))
        same = sum(a == b for a, b in zip(rows, trows))
        print('twin %s: %d/%d capture records equal the adapter records (dispatcher copy %#x hooked at %#x)'
              % (name, same, len(rows), twin['dispatch'], twin['call']))
        if trows != rows:
            failures.append('twin %s: capture records differ from the adapter records' % name)
        tgate = derive_gate(image, twin=twin)
        same = sum(a == b for a, b in zip(gate_rows, tgate))
        print('twin %s: %d/%d gate records equal gate.tsv' % (name, same, len(gate_rows)))
        if tgate != gate_rows:
            failures.append('twin %s: gate grid differs from gate.tsv' % name)
        other_map = 0x968 if twin['map'] != 0x968 else 0x14d8
        map_control = ({}, dict(twin, map=other_map), 'account map at +%#x instead of +%#x' % (other_map, twin['map']))
        for patches, variant, what in [(p, twin, w) for p, w in twin['controls']] + [map_control]:
            try:
                other = derive_gate(image, patches, twin=variant)
            except x.Halt as err:
                other = [['halt: %s' % err]]
            changed = sum(1 for k, a in enumerate(tgate) if k >= len(other) or other[k] != a)
            print('twin %s gate control %-58s %d/%d records change' % (name, what, changed, len(tgate)))
            if not changed:
                failures.append('twin %s gate control %s not detected' % (name, what))
            if variant is not twin and any(r[-1] != 'call' for r in other):
                # The lookup misses; the fallback record's byte +0x3c (0 in the file) passes.
                failures.append('twin %s: with the map at the other offset not every run calls' % name)
        for patches, what in CLONE_CONTROLS:
            other, _ = derive_capture(image, patches, twin=twin, safe=True)
            changed = sum(1 for a, b in zip(trows, other) if a != b)
            print('twin %s clone control %-56s %d/%d records change' % (name, what, changed, len(trows)))
            if not changed:
                failures.append('twin %s clone control %s not detected' % (name, what))
        lines += ['\t'.join([twin['copy'], 'capture'] + r) for r in trows]
        lines += ['\t'.join([twin['copy'], 'gate'] + r) for r in tgate]
    return '\n'.join(lines) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--target', default=str(x.BINARY))
    ap.add_argument('--write', action='store_true', help='rewrite records.tsv and gate.tsv')
    args = ap.parse_args()
    try:
        image = x.load_image(args.target)
    except x.EvidenceError as err:
        sys.exit('refusing input: %s' % err)
    failures = []
    check_static(image, failures)

    rows, cap = derive_capture(image)
    for r in rows:
        print('%-20s %-24s %-44s %s' % (r[0], r[3][:24], r[4][:44], ' | '.join(r[5:])))
    covered = coverage(image, cap.h.m)
    print('capture: steps %d; instructions executed per body: %s' % (
        cap.h.m.steps, ', '.join('%#x:%d' % kv for kv in sorted(covered.items()))))
    if set(covered) != set(BODIES):
        failures.append('capture: bodies run %s' % sorted('%#x' % s for s in covered))
    nested = [va for va in cap.h.m.seen if NESTED[0] <= va < NESTED[1]]
    print('capture: instructions executed in the nested block %#x..%#x: %d' % (NESTED[0], NESTED[1], len(nested)))
    if nested:
        failures.append('the nested block ran')
    for r in rows:
        if r[3].startswith('call'):
            if r[4] != 'rdi=out rsi=state rdx=identity' or r[5] != '0xb' or r[-2] != 'rax out' \
                    or r[-1] != '%d/%d' % (len(CAP_WORDS), len(CAP_WORDS)) or 'DIFFERENT' in r[7] + r[8]:
                failures.append('%s: dispatcher call or image differs' % r[0])
    for patches, data, what in code_controls():
        other, _ = derive_capture(image, patches, data, safe=True)
        changed = [(a, b) for a, b in zip(rows, other) if a != b]
        print('control %-60s %d/%d records change' % (what, len(changed), len(rows)))
        for a, b in changed[:2]:
            diff = [k for k in range(len(a)) if a[k] != b[k]]
            print('    %-20s %s' % (a[0], '; '.join('%r -> %r' % (a[k], b[k]) for k in diff[:2])))
        if not changed:
            failures.append('control %s not detected' % what)

    chain_rows, chain = derive_chain(image)
    text = act.render(chain_rows)
    same = text == act.ORACLE.read_text()
    print('chain: %d vectors from the adapter entry; oracle.tsv of the action packet %s (sha256 %s)' % (
        len(chain_rows), 'reproduced byte for byte' if same else 'DIFFERS', hashlib.sha256(text.encode()).hexdigest()))
    if not same:
        failures.append('chain records differ from the action packet oracle.tsv')
    for problem in chain.problems:
        failures.append('chain: ' + problem)
    covered = coverage(image, chain.h.m)
    missing = [s for s in set(act.BODIES) | set(BODIES) if s not in covered]
    extra = [s for s in covered if s not in act.BODIES and s not in BODIES]
    print('chain: steps %d; bodies run %d (the adapter %d, the lookup %d instructions); missing %s; other %s' % (
        chain.h.m.steps, len(covered), covered.get(ADAPTER, 0), covered.get(LOOKUP, 0),
        missing or 'none', extra or 'none'))
    if missing or extra:
        failures.append('chain coverage: missing %s, other %s' % (missing, extra))
    for patches, what in CHAIN_CONTROLS:
        other, _ = derive_chain(image, patches, safe=True)
        changed = [(a, b) for a, b in zip(chain_rows, other) if a != b]
        print('chain control %-50s %d/%d records change' % (what, len(changed), len(chain_rows)))
        for a, b in changed[:2]:
            print('    %-22s %s -> %s' % (a[0], a[5][:40], b[5][:60]))
        if not changed:
            failures.append('chain control %s not detected' % what)

    gate_rows = derive_gate(image)
    summary = {}
    for byte, b8, b9, outcome in gate_rows:
        summary.setdefault(byte, []).append('%s/%s:%s' % (b8, b9, 'call' if outcome == 'call' else outcome))
    for byte in summary:
        print('gate byte %-4s %s' % (byte, ' '.join(summary[byte])))
    if any(o not in ('call', '0xf:0x185') for *_, o in gate_rows):
        failures.append('gate grid: an outcome other than call or 0xf:0x185')
    for patches, what in GATE_CONTROLS:
        other = derive_gate(image, patches)
        changed = [a for a, b in zip(gate_rows, other) if a != b]
        print('gate control %-48s %d/%d records change (%s)' % (
            what, len(changed), len(gate_rows), ', '.join('%s/%s/%s' % tuple(r[:3]) for r in changed[:4])))
        if not changed:
            failures.append('gate control %s not detected' % what)
    gate_text = render_gate(gate_rows)

    twin_text = derive_twins(image, rows, gate_rows, failures)

    out = render(rows)
    if args.write:
        RECORDS.write_text(out)
        GATE.write_text(gate_text)
        TWINS_TSV.write_text(twin_text)
    else:
        if not RECORDS.exists() or RECORDS.read_text() != out:
            failures.append('records.tsv differs from the re-derived records')
        if not GATE.exists() or GATE.read_text() != gate_text:
            failures.append('gate.tsv differs from the re-derived records')
        if not TWINS_TSV.exists() or TWINS_TSV.read_text() != twin_text:
            failures.append('twins.tsv differs from the re-derived records')
    print('records.tsv sha256 %s' % hashlib.sha256(out.encode()).hexdigest())
    print('gate.tsv sha256 %s' % hashlib.sha256(gate_text.encode()).hexdigest())
    print('twins.tsv sha256 %s' % hashlib.sha256(twin_text.encode()).hexdigest())
    if failures:
        print('\n'.join('FAIL ' + f for f in failures))
        sys.exit(1)
    print('OK: records.tsv, gate.tsv and twins.tsv re-derived and oracle.tsv reproduced from the adapter entry on #115 bytes')


if __name__ == '__main__':
    main()
