#!/usr/bin/env python3
"""Pin the node 115 element-argument window for RE-006 (static only).

PR #2564 pinned the four insert-or-assign drivers of the
sibling-search node layout (caller_a 0x2dc3900, caller_b1 0x3ce15b0,
caller_b2 0x3f1a150, caller_c 0x4dd2ca0) and showed they only forward
or wholesale-copy the 0xb0-byte element they receive as an argument;
its boundary census left the drivers' 13 direct E8 call sites in 11
FDEs untraced.  This extractor answers the next question: who fills
that element argument at each of the 13 boundary sites?

Per-site verdicts (all machine-checked below):

* six sites are (c) incoming-argument boundaries: the three
  join-consumer clones (0x2a89500, 0x55a07e0, 0x55a12e0) pass a cursor
  into a 0xb0-stride array received as their own 5th argument, and
  the three small adapters pass their 3rd (0x369a3d0), 4th (0x369b650)
  or 1st (0x3f10ac0) argument unchanged.  No store through the cursor
  register exists in any of the six FDEs.
* one site is (a) a per-field construction: FDE 0x36a1330 builds the
  element on its own stack at [rsp+0x1c8] immediately before calling
  caller_b2, storing all eight join-callee fields (+0x40 = 0,
  +0x58 = 10^14, +0x60 = 0, +0x78 = 10^14, and +0x80/+0x88/+0x90/+0x98
  copied from the FDE's 4th-argument element at +0x8..+0x28).  This is
  the first per-field writer of the eight fields found in the chain.
* six sites are (b) wholesale copies: FDE 0x2c62590 stages the result
  record of its lookup helper 0x2762570 into the element (tag store
  plus two memcpys); FDEs 0x2c64870 and 0x55e3770 (two sites each)
  memcpy 0xf8 bytes from the record pointer held in r12 immediately
  before each driver call; FDE 0x55defd0 stores a tag and one byte
  and memcpys element bytes [9, 0xb0) from the record staged at
  [rsp+0x410].  Earlier decode fills of the same stack buffers in
  0x2c64870 / 0x55e3770 are superseded by the r12 memcpy on the
  driver path.

One signature refinement of #2564 falls out: caller_a, caller_b1 and
caller_c take the element as the 4th argument (rcx), but caller_b2
takes it as the 3rd argument (rdx) -- its call site in 0x36a1330
passes the element in rdx, and caller_b2's pinned body copies 0xb0
bytes from rdx on its miss arm.
"""
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from artifacts import ROOT
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export as _foundation_decode

PACKET_ID = 'RE-006-node115-element-argument'
ARTIFACT_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ARTIFACT_SIZE = 105896032

MEMCPY_SLOT = 0x64DF508
ELEMENT_SIZE = 0xB0
EIGHT = (0x40, 0x58, 0x60, 0x78, 0x80, 0x88, 0x90, 0x98)
SCALE_1E14 = 0x5AF3107A4000

DRIVERS = {
    'caller_a': {'range': (0x2dc3900, 0x2dc3dda), 'sha256': 'ef31f8404f187a290a687c149ba3d3a05c3427274bc9ccabc2735008eb693720',
        'role': 'insert-or-assign driver pinned by PR #2564 (boundary anchor); element = 4th argument (rcx)'},
    'caller_b1': {'range': (0x3ce15b0, 0x3ce1711), 'sha256': '2462c10c151e3eb8e3a5af9d077104b722cb234e2b4f1444dc9ec1c410073e58',
        'role': 'insert-or-assign driver pinned by PR #2564 (boundary anchor); element = 4th argument (rcx)'},
    'caller_b2': {'range': (0x3f1a150, 0x3f1a1f4), 'sha256': 'd049f95c5ad500b3cb695059448545bd118c7fc08803745172b0d5079a468755',
        'role': 'insert-or-assign driver pinned by PR #2564 (boundary anchor); element = 3rd argument (rdx)'},
    'caller_c': {'range': (0x4dd2ca0, 0x4dd317a), 'sha256': '03ee628fc1427fcc089c3a745d9b92a128afe42e8151d998177e629a30aef7cb',
        'role': 'insert-or-assign driver pinned by PR #2564 (boundary anchor); element = 4th argument (rcx)'},
}

BODIES = {
    'jc1': {'range': (0x2a89500, 0x2a8a000), 'sha256': 'd33c9906f43bb0c54ab7cf6a21f3b8cd465f135cb9716ea7e4991eefafbb2aa0',
        'role': 'join-consumer FDE, clone 1 (#2558): update path calls caller_b1 with its 5th-argument array cursor'},
    'jc2': {'range': (0x55a07e0, 0x55a12e0), 'sha256': '41e588d7db79f90108f6981acc95af94e2534e68a0aa570c5f0270ece139ec5d',
        'role': 'join-consumer FDE, clone 2 (#2558): same shape as jc1'},
    'jc3': {'range': (0x55a12e0, 0x55a1de0), 'sha256': '1c2af67af44f5fe0dcb0eb706c5b9c2db8d4793c5ac01475387cfe160a6cf0ba',
        'role': 'join-consumer FDE, clone 3 (#2558): same shape as jc1'},
    'ca': {'range': (0x2c62590, 0x2c6281a), 'sha256': 'fc17db535dc2531e7a0f6148da56ad4eede1fe361159a35e29358d2ed6390bad',
        'role': 'caller_a boundary FDE: stages the lookup helper result record into the element'},
    'helper_ca': {'range': (0x2762570, 0x2762876), 'sha256': 'b4af5ad1c0b1454353bc30fbe30dce5968cc6dbe15366e79cab54ddd384abec1',
        'role': 'lookup helper called by ca with the query record in rdx; writes a 0x118-byte result record through rdi and never stores through rdx'},
    'cb2': {'range': (0x36a1330, 0x36a1c1b), 'sha256': 'ab78ca7680da5b655a1c31cb296e4cd8f16702220552b4cee1e1da496b4caddd',
        'role': 'caller_b2 boundary FDE: builds the element per-field on its stack at [rsp+0x1c8]'},
    's1': {'range': (0x369a3d0, 0x369a47f), 'sha256': '768501712fcc2479fdf53b139682ea2b3469821304c8462889121e15aa51a6b0',
        'role': 'caller_b1 boundary adapter: forwards its 3rd argument as the element'},
    's2': {'range': (0x369b650, 0x369b76c), 'sha256': '8c20fb08970a99a8a734d575806160e0fbf3799dd4614a0d757ac8c5b81ac7f4',
        'role': 'caller_b1 boundary adapter: forwards its 4th argument (element = head of the argument struct)'},
    's3': {'range': (0x3f10ac0, 0x3f10c10), 'sha256': 'd7c86cd56d991a055f838ca5f34dff560da20e906b0841985493f08f3fadca66',
        'role': 'caller_b1 boundary adapter: forwards its 1st argument as the element'},
    'big1': {'range': (0x2c64870, 0x2c6597a), 'sha256': '329dab1fd2ec234b39ab7fd55495231baeb0bb6168dfb986e02cfc2b1431e936',
        'role': 'caller_b1 boundary FDE (two sites): element stack buffer [rsp+0x2f0] filled by a 0xf8 memcpy from the r12 record before each call'},
    'big2': {'range': (0x55e3770, 0x55e4ad0), 'sha256': '8bbad0402c82e8a7f4cff483782d653a7c4f7dec7254d13e8f2ddc6cbafca03d',
        'role': 'caller_b1 boundary FDE (two sites): element stack buffer [rsp+0x360] filled by a 0xf8 memcpy from the r12 record before each call'},
    'big3': {'range': (0x55defd0, 0x55e16ca), 'sha256': '33773d4f76f1b5f3cb9790d204e74484410ba56dedeb90451221ee829c785c64',
        'role': 'caller_c boundary FDE: element stack buffer [rsp+0x798] rebuilt as tag store + byte store + 0xa7 memcpy from [rsp+0x410]'},
}

# FDEs exported in full in the packet (<= ~4 KB); the three large
# boundary FDEs are pinned by digest + selected rows only.
EXPORTED = ('jc1', 'jc2', 'jc3', 'ca', 'helper_ca', 'cb2', 's1', 's2', 's3')

# Binary-wide E8 callers of the four drivers: (site, caller FDE start),
# identical to PR #2564's boundary census.
EXPECTED_CALLERS = {'caller_a': [(46540744, 46540176)], 'caller_b1': [(44603285, 44602624), (46552044, 46549104), (46552492, 46549104), (57254929, 57254864), (57259667, 57259600), (66128841, 66128576), (89786997, 89786336), (89789813, 89789152), (90064108, 90060656), (90064556, 90060656)], 'caller_b2': [(57285479, 57283376)], 'caller_c': [(90052011, 90042320)]}

# Site table: one entry per boundary call site.
#   kind 'c': element register is bound to an incoming argument.
#   kind 'a': element built per-field in the FDE (cb2 only).
#   kind 'b': element staged by wholesale copy in the FDE.
SITES = [
    {'fde': 'jc1', 'driver': 'caller_b1', 'site': 0x2a89795, 'kind': 'c',
     'element': 'rcx = rbp, the cursor register bound to the 5th argument (r8) at 0x2a89516; advanced by 0xb0 after the call at 0x2a8979a',
     'boundary': 'the 0xb0-stride element array passed as jc1 argument 5 (r8)'},
    {'fde': 'jc2', 'driver': 'caller_b1', 'site': 0x55a0a75, 'kind': 'c',
     'element': 'rcx = rbp, bound to the 5th argument (r8) at 0x55a07f6; advanced by 0xb0 after the call',
     'boundary': 'the 0xb0-stride element array passed as jc2 argument 5 (r8)'},
    {'fde': 'jc3', 'driver': 'caller_b1', 'site': 0x55a1575, 'kind': 'c',
     'element': 'rcx = rbp, bound to the 5th argument (r8) at 0x55a12f6; advanced by 0xb0 after the call',
     'boundary': 'the 0xb0-stride element array passed as jc3 argument 5 (r8)'},
    {'fde': 's1', 'driver': 'caller_b1', 'site': 0x369a411, 'kind': 'c',
     'element': 'rcx = rdx, the 3rd argument itself, moved at 0x369a3dc and never stored through',
     'boundary': 'the 0xb0-stride record array passed as s1 argument 3 (rdx)'},
    {'fde': 's2', 'driver': 'caller_b1', 'site': 0x369b693, 'kind': 'c',
     'element': 'rcx is never written before the call: the element is the incoming 4th argument itself (the FDE reads its tail fields at +0xb0/+0xb8/+0xc0)',
     'boundary': 'the struct passed as s2 argument 4 (rcx); its first 0xb0 bytes are the element'},
    {'fde': 's3', 'driver': 'caller_b1', 'site': 0x3f10bc9, 'kind': 'c',
     'element': 'rcx = r15 = rdi, the 1st argument itself, bound at the prologue',
     'boundary': 'the record passed as s3 argument 1 (rdi)'},
    {'fde': 'ca', 'driver': 'caller_a', 'site': 0x2c627c8, 'kind': 'b',
     'element': 'rcx = [rsp+0x218], a stack staging of the lookup helper result record at [rsp+0x100]: tag qword stored at 0x2c62697, then memcpy([rsp+0x220], S, 0xa8) at 0x2c626b4 where S was itself filled by memcpy(S, [rsp+0x108], 0xe0) at 0x2c62678',
     'boundary': 'the 0x118-byte result record written by helper 0x2762570 through its rdi argument (its own staging at [rsp+0x100] in ca)'},
    {'fde': 'cb2', 'driver': 'caller_b2', 'site': 0x36a1b67, 'kind': 'a',
     'element': 'rdx = [rsp+0x1c8], a stack buffer built per-field at 0x36a19f2..0x36a1ac1 (caller_b2 takes the element in rdx)',
     'boundary': 'none: this FDE is itself the per-field writer (see field_attribution)'},
    {'fde': 'big1', 'driver': 'caller_b1', 'site': 0x2c653ec, 'kind': 'b',
     'element': 'rcx = [rsp+0x2f0], filled by memcpy([rsp+0x2f0], r12, 0xf8) at 0x2c652ba immediately before the driver-call phase',
     'boundary': 'the record pointed to by r12 (the lookup-phase record: the found record, or the staging record at [rsp+0x140] on the miss arm)'},
    {'fde': 'big1', 'driver': 'caller_b1', 'site': 0x2c655ac, 'kind': 'b',
     'element': 'rcx = [rsp+0x2f0], filled by memcpy([rsp+0x2f0], r12, 0xf8) at 0x2c65485 immediately before the driver-call phase',
     'boundary': 'the record pointed to by r12 (the lookup-phase record: the found record, or the staging record at [rsp+0x140] on the miss arm)'},
    {'fde': 'big2', 'driver': 'caller_b1', 'site': 0x55e44ec, 'kind': 'b',
     'element': 'rcx = [rsp+0x360], filled by memcpy([rsp+0x360], r12, 0xf8) at 0x55e43ba immediately before the driver-call phase',
     'boundary': 'the record pointed to by r12 (the lookup-phase record: the found record, or the staging record at [rsp+0x150] on the miss arm)'},
    {'fde': 'big2', 'driver': 'caller_b1', 'site': 0x55e46ac, 'kind': 'b',
     'element': 'rcx = [rsp+0x360], filled by memcpy([rsp+0x360], r12, 0xf8) at 0x55e4585 immediately before the driver-call phase',
     'boundary': 'the record pointed to by r12 (the lookup-phase record: the found record, or the staging record at [rsp+0x150] on the miss arm)'},
    {'fde': 'big3', 'driver': 'caller_c', 'site': 0x55e15ab, 'kind': 'b',
     'element': 'rcx = [rsp+0x798]: tag qword stored at 0x55e13fa, byte at +8 stored at 0x55e1406, bytes [9, 0xb0) filled by memcpy([rsp+0x7a1], [rsp+0x410], 0xa7) at 0x55e1425',
     'boundary': 'the record staged at [rsp+0x410] in big3 (itself assembled from the serialised-record scratch earlier in the FDE)'},
]

# Per-FDE stack element buffers (rsp displacement of element byte 0).
STACK_BUFFERS = {'ca': 0x218, 'cb2': 0x1c8, 'big1': 0x2f0, 'big2': 0x360,
                 'big3': 0x798}
# Element-pointer register per (c)-kind FDE.
POINTER_REG = {'jc1': 'rbp', 'jc2': 'rbp', 'jc3': 'rbp', 's1': 'rcx',
               's2': 'rcx', 's3': 'r15'}

# cb2 field attribution: field offset -> (store addresses, source).
CB2_FIELDS = {
    0x40: ([0x36a1a29], 'constant 0 (movq $0x0 store)'),
    0x58: ([0x36a1a4f], 'constant 0x5af3107a4000 = 10^14 (movabs loaded at 0x36a1a45)'),
    0x60: ([0x36a1a57], 'constant 0 (movq $0x0 store)'),
    0x78: ([0x36a1a73], 'constant 0x5af3107a4000 = 10^14 (same movabs)'),
    0x80: ([0x36a1a0c], 'copied from the 4th-argument element at +0x8 (movups load at 0x36a19fd)'),
    0x88: ([0x36a1a0c], 'copied from the 4th-argument element at +0x10 (same movups)'),
    0x90: ([0x36a1a04], 'copied from the 4th-argument element at +0x18 (movups load at 0x36a1a00)'),
    0x98: ([0x36a1a04], 'copied from the 4th-argument element at +0x20 (same movups)'),
}

# ca source-record (S at [rsp+0x20]) store census: the helper's query.
CA_S_STORES = [0x2c625f6, 0x2c625fe, 0x2c62607, 0x2c62610, 0x2c62615,
               0x2c6261a, 0x2c6261f, 0x2c62628, 0x2c6262f, 0x2c62637,
               0x2c6263c, 0x2c62641]
# Direct stores into each stack element buffer (memcpys excluded).
BUFFER_STORES = {
    'ca': [0x2c62697],
    'cb2': [0x36a1a04, 0x36a1a0c, 0x36a1a17, 0x36a1a22, 0x36a1a29,
            0x36a1a35, 0x36a1a3d, 0x36a1a4f, 0x36a1a57, 0x36a1a63,
            0x36a1a6b, 0x36a1a73, 0x36a1a7e, 0x36a1a86, 0x36a1a97,
            0x36a1aa4, 0x36a1ab1, 0x36a1ab9, 0x36a1ac1],
    'big1': [0x2c64c0b, 0x2c64c1b, 0x2c64c25, 0x2c64c31, 0x2c64e16,
             0x2c64e1e, 0x2c65876],
    'big2': [0x55e3d0b, 0x55e3d1b, 0x55e3d25, 0x55e3d31, 0x55e3f02,
             0x55e3f0a, 0x55e497b],
    'big3': [0x55e13fa, 0x55e1406],
}
# memcpy-slot calls per FDE: (site, dst, src, size); dst/src are rsp
# displacements, or a register name when the pointer is not a stack lea.
MEMCPY_CALLS = {
    'ca': [(0x2c62678, 0x20, 0x108, 0xe0), (0x2c626b4, 0x220, 0x20, 0xa8)],
    'cb2': [(0x36a1ae1, 0xe0, 0x1c8, 0xb0)],
    'helper_ca': [(0x27626e6, 0x1b9, 0x99, 0x10f),
                  (0x2762756, 'rbx', 0x1b0, 0x118)],
    'big1': [(0x2c652ba, 0x2f0, 'r12', 0xf8), (0x2c65485, 0x2f0, 'r12', 0xf8)],
    'big2': [(0x55e43ba, 0x360, 'r12', 0xf8), (0x55e4585, 0x360, 'r12', 0xf8)],
    'big3': [(0x55e12da, 0x798, 0x419, 0x10f),
             (0x55e1312, 0x5e1, 0x798, 0x10f),
             (0x55e1425, 0x7a1, 0x410, 0xa7)],
}
# FDEs whose complete memcpy-slot call set is asserted (big3 has
# additional serialisation-shuffle memcpys; its expected calls are
# asserted as a subset).
EXACT_MEMCPY_FDES = ('ca', 'cb2', 'helper_ca', 'big1', 'big2')
# E8 fill calls that receive a stack element buffer as rdi (big FDEs):
# (site, target) -- decode fills superseded by the r12 memcpy on the
# driver path in big1/big2.
FILL_CALLS = {
    'big1': [(0x2c64ad1, 0x2a83ae0), (0x2c64bda, 0x2465020)],
    'big2': [(0x55e3cda, 0x522eeb0)],
}

EXPECTED = {'bodies': 16, 'rows': 7822, 'sites': 13, 'kind_a': 1,
            'kind_b': 6, 'kind_c': 6, 'pointer_stores': 0,
            'helper_rdx_stores': 0, 'ca_s_tail_stores': 0}

PINNED_ROWS = {
    'jc1': {
        44602624: ('55', 'push   %rbp'),
        44602625: ('4157', 'push   %r15'),
        44602627: ('4156', 'push   %r14'),
        44602629: ('4155', 'push   %r13'),
        44602631: ('4154', 'push   %r12'),
        44602633: ('53', 'push   %rbx'),
        44602634: ('4881ec98010000', 'sub    $0x198,%rsp'),
        44602641: ('44894c247c', 'mov    %r9d,0x7c(%rsp)'),
        44602646: ('4c89c5', 'mov    %r8,%rbp'),
        44602649: ('894c240c', 'mov    %ecx,0xc(%rsp)'),
        44602653: ('4989d6', 'mov    %rdx,%r14'),
        44602656: ('4889742418', 'mov    %rsi,0x18(%rsp)'),
        44602661: ('4889fb', 'mov    %rdi,%rbx'),
        44602664: ('48b80000000000', 'movabs $0x8000000000000000,%rax'),
        44602671: ('000080', ''),
        44602674: ('498b8808010000', 'mov    0x108(%r8),%rcx'),
        44602681: ('48894c2410', 'mov    %rcx,0x10(%rsp)'),
        44602686: ('450fb6a0100100', 'movzbl 0x110(%r8),%r12d'),
        44602693: ('00', ''),
        44602694: ('4885d2', 'test   %rdx,%rdx'),
        44602697: ('0f8499000000', 'je     0x2a895e8'),
        44602703: ('4c89b424800000', 'mov    %r14,0x80(%rsp)'),
        44602710: ('00', ''),
        44602711: ('4c8bbb18030000', 'mov    0x318(%rbx),%r15'),
        44602718: ('4939c7', 'cmp    %rax,%r15'),
        44602721: ('0f8512010000', 'jne    0x2a89679'),
        44602727: ('488b8320030000', 'mov    0x320(%rbx),%rax'),
        44602734: ('4885c0', 'test   %rax,%rax'),
        44602737: ('0f845c010000', 'je     0x2a896d3'),
        44602743: ('488b8b28030000', 'mov    0x328(%rbx),%rcx'),
        44602750: ('0fb7b8ba000000', 'movzwl 0xba(%rax),%edi'),
        44602757: ('4189f8', 'mov    %edi,%r8d'),
        44602760: ('41c1e003', 'shl    $0x3,%r8d'),
        44602764: ('48c7c6a8ffffff', 'mov    $0xffffffffffffffa8,%rsi'),
        44602771: ('48c7c2ffffffff', 'mov    $0xffffffffffffffff,%rdx'),
        44602778: ('660f1f440000', 'nopw   0x0(%rax,%rax,1)'),
        44602784: ('4d8d0c30', 'lea    (%r8,%rsi,1),%r9'),
        44602788: ('4983f9a8', 'cmp    $0xffffffffffffffa8,%r9'),
        44602792: ('7427', 'je     0x2a895d1'),
        44602794: ('4c3b74d010', 'cmp    0x10(%rax,%rdx,8),%r14'),
        44602799: ('410f97c1', 'seta   %r9b'),
        44602803: ('4180d900', 'sbb    $0x0,%r9b'),
        44602807: ('4883c6f8', 'add    $0xfffffffffffffff8,%rsi'),
        44602811: ('48ffc2', 'inc    %rdx'),
        44602814: ('4180f901', 'cmp    $0x1,%r9b'),
        44602818: ('74dc', 'je     0x2a895a0'),
        44602820: ('410fb6f9', 'movzbl %r9b,%edi'),
        44602824: ('85ff', 'test   %edi,%edi'),
        44602826: ('7508', 'jne    0x2a895d4'),
        44602828: ('e9ce040000', 'jmp    0x2a89a9f'),
        44602833: ('4889fa', 'mov    %rdi,%rdx'),
        44602836: ('4883e901', 'sub    $0x1,%rcx'),
        44602840: ('0f82f5000000', 'jb     0x2a896d3'),
        44602846: ('488b84d0c00000', 'mov    0xc0(%rax,%rdx,8),%rax'),
        44602853: ('00', ''),
        44602854: ('eb96', 'jmp    0x2a8957e'),
        44602856: ('4531ff', 'xor    %r15d,%r15d'),
        44602859: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        44602866: ('4584e4', 'test   %r12b,%r12b'),
        44602869: ('0f84fb000000', 'je     0x2a896f6'),
        44602875: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        44602880: ('8b4110', 'mov    0x10(%rcx),%eax'),
        44602883: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        44602890: ('660f1001', 'movupd (%rcx),%xmm0'),
        44602894: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        44602901: ('0000', ''),
        44602903: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        44602910: ('00', ''),
        44602911: ('4c89ef', 'mov    %r13,%rdi'),
        44602914: ('4c89f2', 'mov    %r14,%rdx'),
        44602917: ('488b4c2410', 'mov    0x10(%rsp),%rcx'),
        44602922: ('ff15c8c4a503', 'call   *0x3a5c4c8(%rip)'),
        44602928: ('84c0', 'test   %al,%al'),
        44602930: ('0f841b020000', 'je     0x2a89853'),
        44602936: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        44602941: ('8b4110', 'mov    0x10(%rcx),%eax'),
        44602944: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        44602951: ('660f1001', 'movupd (%rcx),%xmm0'),
        44602955: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        44602962: ('0000', ''),
        44602964: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        44602971: ('00', ''),
        44602972: ('4c89ef', 'mov    %r13,%rdi'),
        44602975: ('4c89f2', 'mov    %r14,%rdx'),
        44602978: ('b901000000', 'mov    $0x1,%ecx'),
        44602983: ('4c8b442410', 'mov    0x10(%rsp),%r8'),
        44602988: ('4d89f9', 'mov    %r15,%r9'),
        44602991: ('e89c121701', 'call   0x3bfa910'),
        44602996: ('e9b6000000', 'jmp    0x2a8972f'),
        44603001: ('488dbb18030000', 'lea    0x318(%rbx),%rdi'),
        44603008: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        44603015: ('00', ''),
        44603016: ('e853b1ac01', 'call   0x45547e0'),
        44603021: ('a801', 'test   $0x1,%al'),
        44603023: ('7542', 'jne    0x2a896d3'),
        44603025: ('483b9330030000', 'cmp    0x330(%rbx),%rdx'),
        44603032: ('7339', 'jae    0x2a896d3'),
        44603034: ('48039328030000', 'add    0x328(%rbx),%rdx'),
        44603041: ('31c0', 'xor    %eax,%eax'),
        44603043: ('4c39fa', 'cmp    %r15,%rdx'),
        44603046: ('490f43c7', 'cmovae %r15,%rax'),
        44603050: ('4829c2', 'sub    %rax,%rdx'),
        44603053: ('488b8320030000', 'mov    0x320(%rbx),%rax'),
        44603060: ('48c1e204', 'shl    $0x4,%rdx'),
        44603064: ('4801d0', 'add    %rdx,%rax'),
        44603067: ('4883c008', 'add    $0x8,%rax'),
        44603071: ('4c8b38', 'mov    (%rax),%r15'),
        44603074: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        44603081: ('4584e4', 'test   %r12b,%r12b'),
        44603084: ('7428', 'je     0x2a896f6'),
        44603086: ('e928ffffff', 'jmp    0x2a895fb'),
        44603091: ('488dbb90000000', 'lea    0x90(%rbx),%rdi'),
        44603098: ('4c89f6', 'mov    %r14,%rsi'),
        44603101: ('ff1585daa503', 'call   *0x3a5da85(%rip)'),
        44603107: ('4989c7', 'mov    %rax,%r15'),
        44603110: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        44603117: ('4584e4', 'test   %r12b,%r12b'),
        44603120: ('0f8505ffffff', 'jne    0x2a895fb'),
        44603126: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        44603131: ('8b4110', 'mov    0x10(%rcx),%eax'),
        44603134: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        44603141: ('660f1001', 'movupd (%rcx),%xmm0'),
        44603145: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        44603152: ('0000', ''),
        44603154: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        44603161: ('00', ''),
        44603162: ('4c89ef', 'mov    %r13,%rdi'),
        44603165: ('4c89f2', 'mov    %r14,%rdx'),
        44603168: ('31c9', 'xor    %ecx,%ecx'),
        44603170: ('4c8b442410', 'mov    0x10(%rsp),%r8'),
        44603175: ('4d89f9', 'mov    %r15,%r9'),
        44603178: ('e8e1111701', 'call   0x3bfa910'),
        44603183: ('488b95e8000000', 'mov    0xe8(%rbp),%rdx'),
        44603190: ('8b8500010000', 'mov    0x100(%rbp),%eax'),
        44603196: ('89442470', 'mov    %eax,0x70(%rsp)'),
        44603200: ('0f1085f0000000', 'movups 0xf0(%rbp),%xmm0'),
        44603207: ('0f29442460', 'movaps %xmm0,0x60(%rsp)'),
        44603212: ('488b85e0000000', 'mov    0xe0(%rbp),%rax'),
        44603219: ('4889442450', 'mov    %rax,0x50(%rsp)'),
        44603224: ('660f1085b00000', 'movupd 0xb0(%rbp),%xmm0'),
        44603231: ('00', ''),
        44603232: ('660f108dc00000', 'movupd 0xc0(%rbp),%xmm1'),
        44603239: ('00', ''),
        44603240: ('0f1095d0000000', 'movups 0xd0(%rbp),%xmm2'),
        44603247: ('0f29542440', 'movaps %xmm2,0x40(%rsp)'),
        44603252: ('660f294c2430', 'movapd %xmm1,0x30(%rsp)'),
        44603258: ('660f29442420', 'movapd %xmm0,0x20(%rsp)'),
        44603264: ('4c8dbbc8060000', 'lea    0x6c8(%rbx),%r15'),
        44603271: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        44603278: ('00', ''),
        44603279: ('4c89fe', 'mov    %r15,%rsi'),
        44603282: ('4889e9', 'mov    %rbp,%rcx'),
        44603285: ('e8167e2501', 'call   0x3ce15b0'),
        44603290: ('4881c5b0000000', 'add    $0xb0,%rbp'),
        44603297: ('488db3f8060000', 'lea    0x6f8(%rbx),%rsi'),
        44603304: ('488b4530', 'mov    0x30(%rbp),%rax'),
        44603308: ('48898424b00000', 'mov    %rax,0xb0(%rsp)'),
        44603315: ('00', ''),
        44603316: ('660f104500', 'movupd 0x0(%rbp),%xmm0'),
        44603321: ('660f104d10', 'movupd 0x10(%rbp),%xmm1'),
        44603326: ('0f105520', 'movups 0x20(%rbp),%xmm2'),
        44603330: ('0f299424a00000', 'movaps %xmm2,0xa0(%rsp)'),
        44603337: ('00', ''),
        44603338: ('660f298c249000', 'movapd %xmm1,0x90(%rsp)'),
        44603345: ('0000', ''),
        44603347: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        44603354: ('0000', ''),
        44603356: ('488dbc24380100', 'lea    0x138(%rsp),%rdi'),
        44603363: ('00', ''),
        44603364: ('488d542460', 'lea    0x60(%rsp),%rdx'),
        44603369: ('488d8c24800000', 'lea    0x80(%rsp),%rcx'),
        44603376: ('00', ''),
        44603377: ('e80a9c2501', 'call   0x3ce3400'),
        44603382: ('488b8424380100', 'mov    0x138(%rsp),%rax'),
        44603389: ('00', ''),
        44603390: ('48bd0000000000', 'movabs $0x8000000000000000,%rbp'),
        44603397: ('000080', ''),
        44603400: ('4c8d6501', 'lea    0x1(%rbp),%r12'),
        44603404: ('4c39e0', 'cmp    %r12,%rax'),
        44603407: ('0f84ca000000', 'je     0x2a898df'),
        44603413: ('4c89742420', 'mov    %r14,0x20(%rsp)'),
        44603418: ('4839e8', 'cmp    %rbp,%rax'),
        44603421: ('0f85aa000000', 'jne    0x2a898cd'),
        44603427: ('488bb424400100', 'mov    0x140(%rsp),%rsi'),
        44603434: ('00', ''),
        44603435: ('4885f6', 'test   %rsi,%rsi'),
        44603438: ('0f84ab000000', 'je     0x2a898df'),
        44603444: ('488b9424480100', 'mov    0x148(%rsp),%rdx'),
        44603451: ('00', ''),
        44603452: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        44603459: ('00', ''),
        44603460: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        44603465: ('e8b23fb300', 'call   0x35bd800'),
        44603470: ('e98c000000', 'jmp    0x2a898df'),
        44603475: ('488b85b0000000', 'mov    0xb0(%rbp),%rax'),
        44603482: ('48b90000000000', 'movabs $0x8000000000000000,%rcx'),
        44603489: ('000080', ''),
        44603492: ('4839c8', 'cmp    %rcx,%rax'),
        44603495: ('0f854d020000', 'jne    0x2a89aba'),
        44603501: ('488b8db8000000', 'mov    0xb8(%rbp),%rcx'),
        44603508: ('4885c9', 'test   %rcx,%rcx'),
        44603511: ('0f8432030000', 'je     0x2a89baf'),
        44603517: ('488b95c0000000', 'mov    0xc0(%rbp),%rdx'),
        44603524: ('488b85c8000000', 'mov    0xc8(%rbp),%rax'),
        44603531: ('48c78424880000', 'movq   $0x0,0x88(%rsp)'),
        44603538: ('0000000000', ''),
        44603543: ('48898c24900000', 'mov    %rcx,0x90(%rsp)'),
        44603550: ('00', ''),
        44603551: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        44603558: ('00', ''),
        44603559: ('48c78424a80000', 'movq   $0x0,0xa8(%rsp)'),
        44603566: ('0000000000', ''),
        44603571: ('48898c24b00000', 'mov    %rcx,0xb0(%rsp)'),
        44603578: ('00', ''),
        44603579: ('48899424b80000', 'mov    %rdx,0xb8(%rsp)'),
        44603586: ('00', ''),
        44603587: ('b901000000', 'mov    $0x1,%ecx'),
        44603592: ('e9e6020000', 'jmp    0x2a89bb3'),
        44603597: ('488dbc24380100', 'lea    0x138(%rsp),%rdi'),
        44603604: ('00', ''),
        44603605: ('488d742420', 'lea    0x20(%rsp),%rsi'),
        44603610: ('e8d11ead01', 'call   0x455b7b0'),
        44603615: ('4c89742420', 'mov    %r14,0x20(%rsp)'),
        44603620: ('4d8b2f', 'mov    (%r15),%r13'),
        44603623: ('4939ed', 'cmp    %rbp,%r13'),
        44603626: ('7549', 'jne    0x2a89935'),
        44603628: ('488bb3d0060000', 'mov    0x6d0(%rbx),%rsi'),
        44603635: ('4885f6', 'test   %rsi,%rsi'),
        44603638: ('0f8482000000', 'je     0x2a8997e'),
        44603644: ('488b93d8060000', 'mov    0x6d8(%rbx),%rdx'),
        44603651: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        44603658: ('00', ''),
        44603659: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        44603664: ('e84b5bb300', 'call   0x35bf460'),
        44603669: ('83bc2480000000', 'cmpl   $0x1,0x80(%rsp)'),
        44603676: ('01', ''),
        44603677: ('745f', 'je     0x2a8997e'),
        44603679: ('4869bc24980000', 'imul   $0xb0,0x98(%rsp),%rdi'),
        44603686: ('00b0000000', ''),
        44603691: ('4803bc24880000', 'add    0x88(%rsp),%rdi'),
        44603698: ('00', ''),
        44603699: ('eb43', 'jmp    0x2a89978'),
        44603701: ('488d742420', 'lea    0x20(%rsp),%rsi'),
        44603706: ('4c89ff', 'mov    %r15,%rdi'),
        44603709: ('e8cecaac01', 'call   0x4556410'),
        44603714: ('a801', 'test   $0x1,%al'),
        44603716: ('7538', 'jne    0x2a8997e'),
        44603718: ('483b93e0060000', 'cmp    0x6e0(%rbx),%rdx'),
        44603725: ('732f', 'jae    0x2a8997e'),
        44603727: ('480393d8060000', 'add    0x6d8(%rbx),%rdx'),
        44603734: ('31c0', 'xor    %eax,%eax'),
        44603736: ('4c39ea', 'cmp    %r13,%rdx'),
        44603739: ('490f43c5', 'cmovae %r13,%rax'),
        44603743: ('4829c2', 'sub    %rax,%rdx'),
        44603746: ('488b83d0060000', 'mov    0x6d0(%rbx),%rax'),
        44603753: ('4869cab8000000', 'imul   $0xb8,%rdx,%rcx'),
        44603760: ('488d3c08', 'lea    (%rax,%rcx,1),%rdi'),
        44603764: ('4883c708', 'add    $0x8,%rdi'),
        44603768: ('ff151ad8a503', 'call   *0x3a5d81a(%rip)'),
        44603774: ('4c8bbc24380100', 'mov    0x138(%rsp),%r15'),
        44603781: ('00', ''),
        44603782: ('807c247c00', 'cmpb   $0x0,0x7c(%rsp)'),
        44603787: ('740c', 'je     0x2a89999'),
        44603789: ('4d39e7', 'cmp    %r12,%r15'),
        44603792: ('7544', 'jne    0x2a899d6'),
        44603794: ('31ed', 'xor    %ebp,%ebp'),
        44603796: ('e92a030000', 'jmp    0x2a89cc3'),
        44603801: ('4c89f8', 'mov    %r15,%rax'),
        44603804: ('48f7d8', 'neg    %rax'),
        44603807: ('0f803a010000', 'jo     0x2a89adf'),
        44603813: ('48b80100000000', 'movabs $0x8000000000000001,%rax'),
        44603820: ('000080', ''),
        44603823: ('4939c7', 'cmp    %rax,%r15'),
        44603826: ('0f8491050000', 'je     0x2a89f49'),
        44603832: ('4d85ff', 'test   %r15,%r15'),
        44603835: ('0f8488050000', 'je     0x2a89f49'),
        44603841: ('488bbc24400100', 'mov    0x140(%rsp),%rdi'),
        44603848: ('00', ''),
        44603849: ('49c1e703', 'shl    $0x3,%r15'),
        44603853: ('4b8d34bf', 'lea    (%r15,%r15,4),%rsi'),
        44603857: ('e9fc000000', 'jmp    0x2a89ad2'),
        44603862: ('4c897c2420', 'mov    %r15,0x20(%rsp)'),
        44603867: ('660f1084244001', 'movupd 0x140(%rsp),%xmm0'),
        44603874: ('0000', ''),
        44603876: ('660f108c245001', 'movupd 0x150(%rsp),%xmm1'),
        44603883: ('0000', ''),
        44603885: ('0f109424600100', 'movups 0x160(%rsp),%xmm2'),
        44603892: ('00', ''),
        44603893: ('660f11442428', 'movupd %xmm0,0x28(%rsp)'),
        44603899: ('660f114c2438', 'movupd %xmm1,0x38(%rsp)'),
        44603905: ('0f11542448', 'movups %xmm2,0x48(%rsp)'),
        44603910: ('4c89742460', 'mov    %r14,0x60(%rsp)'),
        44603915: ('4939ef', 'cmp    %rbp,%r15'),
        44603918: ('0f852e010000', 'jne    0x2a89b42'),
        44603924: ('488b742428', 'mov    0x28(%rsp),%rsi'),
        44603929: ('4885f6', 'test   %rsi,%rsi'),
        44603932: ('7425', 'je     0x2a89a43'),
        44603934: ('488b542430', 'mov    0x30(%rsp),%rdx'),
        44603939: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        44603946: ('00', ''),
        44603947: ('488d4c2460', 'lea    0x60(%rsp),%rcx'),
        44603952: ('e8cb3db300', 'call   0x35bd800'),
        44603957: ('83bc2480000000', 'cmpl   $0x1,0x80(%rsp)'),
        44603964: ('01', ''),
        44603965: ('0f8505020000', 'jne    0x2a89c48'),
        44603971: ('31ed', 'xor    %ebp,%ebp'),
        44603973: ('488b4c2428', 'mov    0x28(%rsp),%rcx'),
        44603978: ('4885c9', 'test   %rcx,%rcx'),
        44603981: ('0f8426020000', 'je     0x2a89c79'),
        44603987: ('488b542430', 'mov    0x30(%rsp),%rdx'),
        44603992: ('488b442438', 'mov    0x38(%rsp),%rax'),
        44603997: ('48c78424880000', 'movq   $0x0,0x88(%rsp)'),
        44604004: ('0000000000', ''),
        44604009: ('48898c24900000', 'mov    %rcx,0x90(%rsp)'),
        44604016: ('00', ''),
        44604017: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        44604024: ('00', ''),
        44604025: ('48c78424a80000', 'movq   $0x0,0xa8(%rsp)'),
        44604032: ('0000000000', ''),
        44604037: ('48898c24b00000', 'mov    %rcx,0xb0(%rsp)'),
        44604044: ('00', ''),
        44604045: ('48899424b80000', 'mov    %rdx,0xb8(%rsp)'),
        44604052: ('00', ''),
        44604053: ('b901000000', 'mov    $0x1,%ecx'),
        44604058: ('e9de010000', 'jmp    0x2a89c7d'),
        44604063: ('4829f0', 'sub    %rsi,%rax'),
        44604066: ('4c8b38', 'mov    (%rax),%r15'),
        44604069: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        44604076: ('4584e4', 'test   %r12b,%r12b'),
        44604079: ('0f8441fcffff', 'je     0x2a896f6'),
        44604085: ('e941fbffff', 'jmp    0x2a895fb'),
        44604090: ('4885c0', 'test   %rax,%rax'),
        44604093: ('0f8486040000', 'je     0x2a89f49'),
        44604099: ('488bbdb8000000', 'mov    0xb8(%rbp),%rdi'),
        44604106: ('48c1e003', 'shl    $0x3,%rax'),
        44604110: ('488d3480', 'lea    (%rax,%rax,4),%rsi'),
        44604114: ('31d2', 'xor    %edx,%edx'),
        44604116: ('ff15c659a503', 'call   *0x3a559c6(%rip)'),
        44604122: ('e96a040000', 'jmp    0x2a89f49'),
        44604127: ('488b8c24400100', 'mov    0x140(%rsp),%rcx'),
        44604134: ('00', ''),
        44604135: ('4885c9', 'test   %rcx,%rcx'),
        44604138: ('0f8408010000', 'je     0x2a89bf8'),
        44604144: ('488b9424480100', 'mov    0x148(%rsp),%rdx'),
        44604151: ('00', ''),
        44604152: ('488b8424500100', 'mov    0x150(%rsp),%rax'),
        44604159: ('00', ''),
        44604160: ('48c78424880000', 'movq   $0x0,0x88(%rsp)'),
        44604167: ('0000000000', ''),
        44604172: ('48898c24900000', 'mov    %rcx,0x90(%rsp)'),
        44604179: ('00', ''),
        44604180: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        44604187: ('00', ''),
        44604188: ('48c78424a80000', 'movq   $0x0,0xa8(%rsp)'),
        44604195: ('0000000000', ''),
        44604200: ('48898c24b00000', 'mov    %rcx,0xb0(%rsp)'),
        44604207: ('00', ''),
        44604208: ('48899424b80000', 'mov    %rdx,0xb8(%rsp)'),
        44604215: ('00', ''),
        44604216: ('b901000000', 'mov    $0x1,%ecx'),
        44604221: ('e9ba000000', 'jmp    0x2a89bfc'),
        44604226: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        44604231: ('488d742460', 'lea    0x60(%rsp),%rsi'),
        44604236: ('e85f1cad01', 'call   0x455b7b0'),
        44604241: ('31ed', 'xor    %ebp,%ebp'),
        44604243: ('a801', 'test   $0x1,%al'),
        44604245: ('7535', 'jne    0x2a89b8c'),
        44604247: ('483b542438', 'cmp    0x38(%rsp),%rdx'),
        44604252: ('732e', 'jae    0x2a89b8c'),
        44604254: ('4803542430', 'add    0x30(%rsp),%rdx'),
        44604259: ('31c0', 'xor    %eax,%eax'),
        44604261: ('4c39fa', 'cmp    %r15,%rdx'),
        44604264: ('490f43c7', 'cmovae %r15,%rax'),
        44604268: ('4829c2', 'sub    %rax,%rdx'),
        44604271: ('488d0492', 'lea    (%rdx,%rdx,4),%rax'),
        44604275: ('48c1e003', 'shl    $0x3,%rax'),
        44604279: ('4803442428', 'add    0x28(%rsp),%rax'),
        44604284: ('0fb64c240c', 'movzbl 0xc(%rsp),%ecx'),
        44604289: ('83e101', 'and    $0x1,%ecx'),
        44604292: ('c1e104', 'shl    $0x4,%ecx'),
        44604295: ('488b6c0108', 'mov    0x8(%rcx,%rax,1),%rbp'),
        44604300: ('4d85ff', 'test   %r15,%r15'),
        44604303: ('0f842e010000', 'je     0x2a89cc3'),
        44604309: ('488b7c2428', 'mov    0x28(%rsp),%rdi'),
        44604314: ('49c1e703', 'shl    $0x3,%r15'),
        44604318: ('4b8d34bf', 'lea    (%r15,%r15,4),%rsi'),
        44604322: ('31d2', 'xor    %edx,%edx'),
        44604324: ('ff15f658a503', 'call   *0x3a558f6(%rip)'),
        44604330: ('e914010000', 'jmp    0x2a89cc3'),
        44604335: ('31c9', 'xor    %ecx,%ecx'),
        44604337: ('31c0', 'xor    %eax,%eax'),
        44604339: ('48898c24800000', 'mov    %rcx,0x80(%rsp)'),
        44604346: ('00', ''),
        44604347: ('48898c24a00000', 'mov    %rcx,0xa0(%rsp)'),
        44604354: ('00', ''),
        44604355: ('48898424c00000', 'mov    %rax,0xc0(%rsp)'),
        44604362: ('00', ''),
        44604363: ('488d5c2420', 'lea    0x20(%rsp),%rbx'),
        44604368: ('4c8db424800000', 'lea    0x80(%rsp),%r14'),
        44604375: ('00', ''),
        44604376: ('0f1f8400000000', 'nopl   0x0(%rax,%rax,1)'),
        44604383: ('00', ''),
        44604384: ('4889df', 'mov    %rbx,%rdi'),
        44604387: ('4c89f6', 'mov    %r14,%rsi'),
        44604390: ('e8b5b39bff', 'call   0x2444fa0'),
        44604395: ('48837c242000', 'cmpq   $0x0,0x20(%rsp)'),
        44604401: ('75ed', 'jne    0x2a89be0'),
        44604403: ('e951030000', 'jmp    0x2a89f49'),
        44604408: ('31c9', 'xor    %ecx,%ecx'),
        44604410: ('31c0', 'xor    %eax,%eax'),
        44604412: ('48898c24800000', 'mov    %rcx,0x80(%rsp)'),
        44604419: ('00', ''),
        44604420: ('48898c24a00000', 'mov    %rcx,0xa0(%rsp)'),
        44604427: ('00', ''),
        44604428: ('48898424c00000', 'mov    %rax,0xc0(%rsp)'),
        44604435: ('00', ''),
        44604436: ('488d5c2420', 'lea    0x20(%rsp),%rbx'),
        44604441: ('4c8db424800000', 'lea    0x80(%rsp),%r14'),
        44604448: ('00', ''),
        44604449: ('6666666666662e', 'data16 data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)'),
        44604456: ('0f1f8400000000', ''),
        44604463: ('00', ''),
        44604464: ('4889df', 'mov    %rbx,%rdi'),
        44604467: ('4c89f6', 'mov    %r14,%rsi'),
        44604470: ('e865b39bff', 'call   0x2444fa0'),
        44604475: ('48837c242000', 'cmpq   $0x0,0x20(%rsp)'),
        44604481: ('75ed', 'jne    0x2a89c30'),
        44604483: ('e901030000', 'jmp    0x2a89f49'),
        44604488: ('488b8424980000', 'mov    0x98(%rsp),%rax'),
        44604495: ('00', ''),
        44604496: ('48c1e005', 'shl    $0x5,%rax'),
        44604500: ('48038424880000', 'add    0x88(%rsp),%rax'),
        44604507: ('00', ''),
        44604508: ('0fb64c240c', 'movzbl 0xc(%rsp),%ecx'),
        44604513: ('83e101', 'and    $0x1,%ecx'),
        44604516: ('c1e104', 'shl    $0x4,%ecx'),
        44604519: ('488b2c01', 'mov    (%rcx,%rax,1),%rbp'),
        44604523: ('488b4c2428', 'mov    0x28(%rsp),%rcx'),
        44604528: ('4885c9', 'test   %rcx,%rcx'),
        44604531: ('0f85dafdffff', 'jne    0x2a89a53'),
        44604537: ('31c9', 'xor    %ecx,%ecx'),
        44604539: ('31c0', 'xor    %eax,%eax'),
        44604541: ('48898c24800000', 'mov    %rcx,0x80(%rsp)'),
        44604548: ('00', ''),
        44604549: ('48898c24a00000', 'mov    %rcx,0xa0(%rsp)'),
        44604556: ('00', ''),
        44604557: ('48898424c00000', 'mov    %rax,0xc0(%rsp)'),
        44604564: ('00', ''),
        44604565: ('4c8d7c2460', 'lea    0x60(%rsp),%r15'),
        44604570: ('4c8dac24800000', 'lea    0x80(%rsp),%r13'),
        44604577: ('00', ''),
        44604578: ('66666666662e0f', 'data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)'),
        44604585: ('1f840000000000', ''),
        44604592: ('4c89ff', 'mov    %r15,%rdi'),
        44604595: ('4c89ee', 'mov    %r13,%rsi'),
        44604598: ('e8e5b29bff', 'call   0x2444fa0'),
        44604603: ('48837c246000', 'cmpq   $0x0,0x60(%rsp)'),
        44604609: ('75ed', 'jne    0x2a89cb0'),
        44604611: ('488dbb70060000', 'lea    0x670(%rbx),%rdi'),
        44604618: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        44604623: ('8b4110', 'mov    0x10(%rcx),%eax'),
        44604626: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        44604633: ('0f1001', 'movups (%rcx),%xmm0'),
        44604636: ('0f298424800000', 'movaps %xmm0,0x80(%rsp)'),
        44604643: ('00', ''),
        44604644: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        44604651: ('00', ''),
        44604652: ('ff15a6c7a503', 'call   *0x3a5c7a6(%rip)'),
        44604658: ('4989c7', 'mov    %rax,%r15'),
        44604661: ('4c89742420', 'mov    %r14,0x20(%rsp)'),
        44604666: ('4c8b20', 'mov    (%rax),%r12'),
        44604669: ('48b80000000000', 'movabs $0x8000000000000000,%rax'),
        44604676: ('000080', ''),
        44604679: ('4939c4', 'cmp    %rax,%r12'),
        44604682: ('752d', 'jne    0x2a89d39'),
        44604684: ('498b7708', 'mov    0x8(%r15),%rsi'),
        44604688: ('4885f6', 'test   %rsi,%rsi'),
        44604691: ('7420', 'je     0x2a89d35'),
        44604693: ('498b5710', 'mov    0x10(%r15),%rdx'),
        44604697: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        44604704: ('00', ''),
        44604705: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        44604710: ('e8d53ab300', 'call   0x35bd800'),
        44604715: ('83bc2480000000', 'cmpl   $0x1,0x80(%rsp)'),
        44604722: ('01', ''),
        44604723: ('753f', 'jne    0x2a89d74'),
        44604725: ('31c9', 'xor    %ecx,%ecx'),
        44604727: ('eb5e', 'jmp    0x2a89d97'),
        44604729: ('488d742420', 'lea    0x20(%rsp),%rsi'),
        44604734: ('4c89ff', 'mov    %r15,%rdi'),
        44604737: ('e86a1aad01', 'call   0x455b7b0'),
        44604742: ('31c9', 'xor    %ecx,%ecx'),
        44604744: ('a801', 'test   $0x1,%al'),
        44604746: ('754b', 'jne    0x2a89d97'),
        44604748: ('493b5718', 'cmp    0x18(%r15),%rdx'),
        44604752: ('7345', 'jae    0x2a89d97'),
        44604754: ('49035710', 'add    0x10(%r15),%rdx'),
        44604758: ('31c0', 'xor    %eax,%eax'),
        44604760: ('4c39e2', 'cmp    %r12,%rdx'),
        44604763: ('490f43c4', 'cmovae %r12,%rax'),
        44604767: ('4829c2', 'sub    %rax,%rdx'),
        44604770: ('498b4708', 'mov    0x8(%r15),%rax'),
        44604774: ('488d0c92', 'lea    (%rdx,%rdx,4),%rcx'),
        44604778: ('488d04c8', 'lea    (%rax,%rcx,8),%rax'),
        44604782: ('4883c008', 'add    $0x8,%rax'),
        44604786: ('eb14', 'jmp    0x2a89d88'),
        44604788: ('488b8424980000', 'mov    0x98(%rsp),%rax'),
        44604795: ('00', ''),
        44604796: ('48c1e005', 'shl    $0x5,%rax'),
        44604800: ('48038424880000', 'add    0x88(%rsp),%rax'),
        44604807: ('00', ''),
        44604808: ('0fb64c240c', 'movzbl 0xc(%rsp),%ecx'),
        44604813: ('83e101', 'and    $0x1,%ecx'),
        44604816: ('c1e104', 'shl    $0x4,%ecx'),
        44604819: ('488b0c08', 'mov    (%rax,%rcx,1),%rcx'),
        44604823: ('4889e8', 'mov    %rbp,%rax'),
        44604826: ('4829c8', 'sub    %rcx,%rax'),
        44604829: ('4829e9', 'sub    %rbp,%rcx'),
        44604832: ('480f42c8', 'cmovb  %rax,%rcx'),
        44604836: ('4531ff', 'xor    %r15d,%r15d'),
        44604839: ('488b442410', 'mov    0x10(%rsp),%rax'),
        44604844: ('4829c8', 'sub    %rcx,%rax'),
        44604847: ('4c0f43f8', 'cmovae %rax,%r15'),
        44604851: ('bf14000000', 'mov    $0x14,%edi'),
        44604856: ('ff15c256a503', 'call   *0x3a556c2(%rip)'),
        44604862: ('4885c0', 'test   %rax,%rax'),
        44604865: ('0f8494010000', 'je     0x2a89f5b'),
        44604871: ('4989c5', 'mov    %rax,%r13'),
        44604874: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        44604879: ('8b4110', 'mov    0x10(%rcx),%eax'),
        44604882: ('41894510', 'mov    %eax,0x10(%r13)'),
        44604886: ('660f1001', 'movupd (%rcx),%xmm0'),
        44604890: ('66410f114500', 'movupd %xmm0,0x0(%r13)'),
        44604896: ('48c78424800100', 'movq   $0x1,0x180(%rsp)'),
        44604903: ('0001000000', ''),
        44604908: ('4c89ac24880100', 'mov    %r13,0x188(%rsp)'),
        44604915: ('00', ''),
        44604916: ('48c78424900100', 'movq   $0x1,0x190(%rsp)'),
        44604923: ('0001000000', ''),
        44604928: ('8b4368', 'mov    0x68(%rbx),%eax'),
        44604931: ('89842478010000', 'mov    %eax,0x178(%rsp)'),
        44604938: ('488b4360', 'mov    0x60(%rbx),%rax'),
        44604942: ('48898424700100', 'mov    %rax,0x170(%rsp)'),
        44604949: ('00', ''),
        44604950: ('833b01', 'cmpl   $0x1,(%rbx)'),
        44604953: ('7528', 'jne    0x2a89e43'),
        44604955: ('488b4b08', 'mov    0x8(%rbx),%rcx'),
        44604959: ('488b5328', 'mov    0x28(%rbx),%rdx'),
        44604963: ('0fb6b39a0b0000', 'movzbl 0xb9a(%rbx),%esi'),
        44604970: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        44604975: ('4531c0', 'xor    %r8d,%r8d'),
        44604978: ('e8c93d7901', 'call   0x421dc00'),
        44604983: ('49bc0000000000', 'movabs $0x8000000000000000,%r12'),
        44604990: ('000080', ''),
        44604993: ('eb1a', 'jmp    0x2a89e5d'),
        44604995: ('660f57c0', 'xorpd  %xmm0,%xmm0'),
        44604999: ('660f29442430', 'movapd %xmm0,0x30(%rsp)'),
        44605005: ('660f29442420', 'movapd %xmm0,0x20(%rsp)'),
        44605011: ('49bc0000000000', 'movabs $0x8000000000000000,%r12'),
        44605018: ('000080', ''),
        44605021: ('488d9390000000', 'lea    0x90(%rbx),%rdx'),
        44605028: ('488d7c2460', 'lea    0x60(%rsp),%rdi'),
        44605033: ('4c89f6', 'mov    %r14,%rsi'),
        44605036: ('ff15deb1a503', 'call   *0x3a5b1de(%rip)'),
        44605042: ('4c3bb3b8000000', 'cmp    0xb8(%rbx),%r14'),
        44605049: ('0f83ec000000', 'jae    0x2a89f6b'),
        44605055: ('488b83b0000000', 'mov    0xb0(%rbx),%rax'),
        44605062: ('4881c39b0b0000', 'add    $0xb9b,%rbx'),
        44605069: ('66490f6ec7', 'movq   %r15,%xmm0'),
        44605074: ('f30f7e4c2410', 'movq   0x10(%rsp),%xmm1'),
        44605080: ('660f6cc8', 'punpcklqdq %xmm0,%xmm1'),
        44605084: ('660f6f05ecc89c', 'movdqa -0x2633714(%rip),%xmm0'),
        44605091: ('fd', ''),
        44605092: ('660fdbc1', 'pand   %xmm1,%xmm0'),
        44605096: ('660feb0510af9c', 'por    -0x26350f0(%rip),%xmm0'),
        44605103: ('fd', ''),
        44605104: ('4969ce58010000', 'imul   $0x158,%r14,%rcx'),
        44605111: ('660f73d120', 'psrlq  $0x20,%xmm1'),
        44605116: ('660feb0d6c819c', 'por    -0x2637e94(%rip),%xmm1'),
        44605123: ('fd', ''),
        44605124: ('0fb6440849', 'movzbl 0x49(%rax,%rcx,1),%eax'),
        44605129: ('660f5c0d6f819c', 'subpd  -0x2637e91(%rip),%xmm1'),
        44605136: ('fd', ''),
        44605137: ('660f58c8', 'addpd  %xmm0,%xmm1'),
        44605141: ('488d0d8c0cd4fd', 'lea    -0x22bf374(%rip),%rcx'),
        44605148: ('488b542470', 'mov    0x70(%rsp),%rdx'),
        44605153: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        44605160: ('00', ''),
        44605161: ('0f10442460', 'movups 0x60(%rsp),%xmm0'),
        44605166: ('0f118424880000', 'movups %xmm0,0x88(%rsp)'),
        44605173: ('00', ''),
        44605174: ('8b54240c', 'mov    0xc(%rsp),%edx'),
        44605178: ('889424b0000000', 'mov    %dl,0xb0(%rsp)'),
        44605185: ('f20f1004c1', 'movsd  (%rcx,%rax,8),%xmm0'),
        44605190: ('660f14c0', 'unpcklpd %xmm0,%xmm0'),
        44605194: ('660f5ec8', 'divpd  %xmm0,%xmm1'),
        44605198: ('660f118c24a000', 'movupd %xmm1,0xa0(%rsp)'),
        44605205: ('0000', ''),
        44605207: ('4983c418', 'add    $0x18,%r12'),
        44605211: ('4c89a424800000', 'mov    %r12,0x80(%rsp)'),
        44605218: ('00', ''),
        44605219: ('488db424800100', 'lea    0x180(%rsp),%rsi'),
        44605226: ('00', ''),
        44605227: ('488d9424700100', 'lea    0x170(%rsp),%rdx'),
        44605234: ('00', ''),
        44605235: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        44605240: ('4c8d8424800000', 'lea    0x80(%rsp),%r8'),
        44605247: ('00', ''),
        44605248: ('4889df', 'mov    %rbx,%rdi'),
        44605251: ('ff1587cba503', 'call   *0x3a5cb87(%rip)'),
        44605257: ('4881c498010000', 'add    $0x198,%rsp'),
        44605264: ('5b', 'pop    %rbx'),
        44605265: ('415c', 'pop    %r12'),
        44605267: ('415d', 'pop    %r13'),
        44605269: ('415e', 'pop    %r14'),
        44605271: ('415f', 'pop    %r15'),
        44605273: ('5d', 'pop    %rbp'),
        44605274: ('c3', 'ret'),
        44605275: ('bf01000000', 'mov    $0x1,%edi'),
        44605280: ('be14000000', 'mov    $0x14,%esi'),
        44605285: ('ff152555a503', 'call   *0x3a55525(%rip)'),
        44605291: ('488d3d66c99e03', 'lea    0x39ec966(%rip),%rdi'),
        44605298: ('ff15b858a503', 'call   *0x3a558b8(%rip)'),
        44605304: ('0f0b', 'ud2'),
        44605306: ('4889c3', 'mov    %rax,%rbx'),
        44605309: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        44605314: ('e859bf0200', 'call   0x2ab5ee0'),
        44605319: ('eb6f', 'jmp    0x2a89ff8'),
        44605321: ('ff153155a503', 'call   *0x3a55531(%rip)'),
        44605327: ('4889c3', 'mov    %rax,%rbx'),
        44605330: ('eb54', 'jmp    0x2a89fe8'),
        44605332: ('4889c3', 'mov    %rax,%rbx'),
        44605335: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        44605340: ('e82f23c500', 'call   0x36dc2d0'),
        44605345: ('eb55', 'jmp    0x2a89ff8'),
        44605347: ('ff151755a503', 'call   *0x3a55517(%rip)'),
        44605353: ('4889c3', 'mov    %rax,%rbx'),
        44605356: ('488dbc24380100', 'lea    0x138(%rsp),%rdi'),
        44605363: ('00', ''),
        44605364: ('e8e7620300', 'call   0x2ac02a0'),
        44605369: ('eb3d', 'jmp    0x2a89ff8'),
        44605371: ('4889c3', 'mov    %rax,%rbx'),
        44605374: ('4889ef', 'mov    %rbp,%rdi'),
        44605377: ('e8cada0200', 'call   0x2ab7a90'),
        44605382: ('eb30', 'jmp    0x2a89ff8'),
        44605384: ('ff15f254a503', 'call   *0x3a554f2(%rip)'),
        44605390: ('4889c3', 'mov    %rax,%rbx'),
        44605393: ('488b742460', 'mov    0x60(%rsp),%rsi'),
        44605398: ('4885f6', 'test   %rsi,%rsi'),
        44605401: ('740d', 'je     0x2a89fe8'),
        44605403: ('488b7c2468', 'mov    0x68(%rsp),%rdi'),
        44605408: ('31d2', 'xor    %edx,%edx'),
        44605410: ('ff15b854a503', 'call   *0x3a554b8(%rip)'),
        44605416: ('be14000000', 'mov    $0x14,%esi'),
        44605421: ('4c89ef', 'mov    %r13,%rdi'),
        44605424: ('31d2', 'xor    %edx,%edx'),
        44605426: ('ff15a854a503', 'call   *0x3a554a8(%rip)'),
        44605432: ('4889df', 'mov    %rbx,%rdi'),
        44605435: ('e8506a9603', 'call   0x63f0a50'),
    },
    'jc2': {
        89786336: ('55', 'push   %rbp'),
        89786337: ('4157', 'push   %r15'),
        89786339: ('4156', 'push   %r14'),
        89786341: ('4155', 'push   %r13'),
        89786343: ('4154', 'push   %r12'),
        89786345: ('53', 'push   %rbx'),
        89786346: ('4881ec98010000', 'sub    $0x198,%rsp'),
        89786353: ('44894c247c', 'mov    %r9d,0x7c(%rsp)'),
        89786358: ('4c89c5', 'mov    %r8,%rbp'),
        89786361: ('894c240c', 'mov    %ecx,0xc(%rsp)'),
        89786365: ('4989d6', 'mov    %rdx,%r14'),
        89786368: ('4889742418', 'mov    %rsi,0x18(%rsp)'),
        89786373: ('4889fb', 'mov    %rdi,%rbx'),
        89786376: ('48b80000000000', 'movabs $0x8000000000000000,%rax'),
        89786383: ('000080', ''),
        89786386: ('498b8808010000', 'mov    0x108(%r8),%rcx'),
        89786393: ('48894c2410', 'mov    %rcx,0x10(%rsp)'),
        89786398: ('450fb6a0100100', 'movzbl 0x110(%r8),%r12d'),
        89786405: ('00', ''),
        89786406: ('4885d2', 'test   %rdx,%rdx'),
        89786409: ('0f8499000000', 'je     0x55a08c8'),
        89786415: ('4c89b424800000', 'mov    %r14,0x80(%rsp)'),
        89786422: ('00', ''),
        89786423: ('4c8bbb18030000', 'mov    0x318(%rbx),%r15'),
        89786430: ('4939c7', 'cmp    %rax,%r15'),
        89786433: ('0f8512010000', 'jne    0x55a0959'),
        89786439: ('488b8320030000', 'mov    0x320(%rbx),%rax'),
        89786446: ('4885c0', 'test   %rax,%rax'),
        89786449: ('0f845c010000', 'je     0x55a09b3'),
        89786455: ('488b8b28030000', 'mov    0x328(%rbx),%rcx'),
        89786462: ('0fb7b8ba000000', 'movzwl 0xba(%rax),%edi'),
        89786469: ('4189f8', 'mov    %edi,%r8d'),
        89786472: ('41c1e003', 'shl    $0x3,%r8d'),
        89786476: ('48c7c6a8ffffff', 'mov    $0xffffffffffffffa8,%rsi'),
        89786483: ('48c7c2ffffffff', 'mov    $0xffffffffffffffff,%rdx'),
        89786490: ('660f1f440000', 'nopw   0x0(%rax,%rax,1)'),
        89786496: ('4d8d0c30', 'lea    (%r8,%rsi,1),%r9'),
        89786500: ('4983f9a8', 'cmp    $0xffffffffffffffa8,%r9'),
        89786504: ('7427', 'je     0x55a08b1'),
        89786506: ('4c3b74d010', 'cmp    0x10(%rax,%rdx,8),%r14'),
        89786511: ('410f97c1', 'seta   %r9b'),
        89786515: ('4180d900', 'sbb    $0x0,%r9b'),
        89786519: ('4883c6f8', 'add    $0xfffffffffffffff8,%rsi'),
        89786523: ('48ffc2', 'inc    %rdx'),
        89786526: ('4180f901', 'cmp    $0x1,%r9b'),
        89786530: ('74dc', 'je     0x55a0880'),
        89786532: ('410fb6f9', 'movzbl %r9b,%edi'),
        89786536: ('85ff', 'test   %edi,%edi'),
        89786538: ('7508', 'jne    0x55a08b4'),
        89786540: ('e9ce040000', 'jmp    0x55a0d7f'),
        89786545: ('4889fa', 'mov    %rdi,%rdx'),
        89786548: ('4883e901', 'sub    $0x1,%rcx'),
        89786552: ('0f82f5000000', 'jb     0x55a09b3'),
        89786558: ('488b84d0c00000', 'mov    0xc0(%rax,%rdx,8),%rax'),
        89786565: ('00', ''),
        89786566: ('eb96', 'jmp    0x55a085e'),
        89786568: ('4531ff', 'xor    %r15d,%r15d'),
        89786571: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        89786578: ('4584e4', 'test   %r12b,%r12b'),
        89786581: ('0f84fb000000', 'je     0x55a09d6'),
        89786587: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        89786592: ('8b4110', 'mov    0x10(%rcx),%eax'),
        89786595: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        89786602: ('660f1001', 'movupd (%rcx),%xmm0'),
        89786606: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        89786613: ('0000', ''),
        89786615: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        89786622: ('00', ''),
        89786623: ('4c89ef', 'mov    %r13,%rdi'),
        89786626: ('4c89f2', 'mov    %r14,%rdx'),
        89786629: ('488b4c2410', 'mov    0x10(%rsp),%rcx'),
        89786634: ('ff15e851f400', 'call   *0xf451e8(%rip)'),
        89786640: ('84c0', 'test   %al,%al'),
        89786642: ('0f841b020000', 'je     0x55a0b33'),
        89786648: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        89786653: ('8b4110', 'mov    0x10(%rcx),%eax'),
        89786656: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        89786663: ('660f1001', 'movupd (%rcx),%xmm0'),
        89786667: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        89786674: ('0000', ''),
        89786676: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        89786683: ('00', ''),
        89786684: ('4c89ef', 'mov    %r13,%rdi'),
        89786687: ('4c89f2', 'mov    %r14,%rdx'),
        89786690: ('b901000000', 'mov    $0x1,%ecx'),
        89786695: ('4c8b442410', 'mov    0x10(%rsp),%r8'),
        89786700: ('4d89f9', 'mov    %r15,%r9'),
        89786703: ('e8bc9f65fe', 'call   0x3bfa910'),
        89786708: ('e9b6000000', 'jmp    0x55a0a0f'),
        89786713: ('488dbb18030000', 'lea    0x318(%rbx),%rdi'),
        89786720: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        89786727: ('00', ''),
        89786728: ('e8733efbfe', 'call   0x45547e0'),
        89786733: ('a801', 'test   $0x1,%al'),
        89786735: ('7542', 'jne    0x55a09b3'),
        89786737: ('483b9330030000', 'cmp    0x330(%rbx),%rdx'),
        89786744: ('7339', 'jae    0x55a09b3'),
        89786746: ('48039328030000', 'add    0x328(%rbx),%rdx'),
        89786753: ('31c0', 'xor    %eax,%eax'),
        89786755: ('4c39fa', 'cmp    %r15,%rdx'),
        89786758: ('490f43c7', 'cmovae %r15,%rax'),
        89786762: ('4829c2', 'sub    %rax,%rdx'),
        89786765: ('488b8320030000', 'mov    0x320(%rbx),%rax'),
        89786772: ('48c1e204', 'shl    $0x4,%rdx'),
        89786776: ('4801d0', 'add    %rdx,%rax'),
        89786779: ('4883c008', 'add    $0x8,%rax'),
        89786783: ('4c8b38', 'mov    (%rax),%r15'),
        89786786: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        89786793: ('4584e4', 'test   %r12b,%r12b'),
        89786796: ('7428', 'je     0x55a09d6'),
        89786798: ('e928ffffff', 'jmp    0x55a08db'),
        89786803: ('488dbb90000000', 'lea    0x90(%rbx),%rdi'),
        89786810: ('4c89f6', 'mov    %r14,%rsi'),
        89786813: ('ff15a567f400', 'call   *0xf467a5(%rip)'),
        89786819: ('4989c7', 'mov    %rax,%r15'),
        89786822: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        89786829: ('4584e4', 'test   %r12b,%r12b'),
        89786832: ('0f8505ffffff', 'jne    0x55a08db'),
        89786838: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        89786843: ('8b4110', 'mov    0x10(%rcx),%eax'),
        89786846: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        89786853: ('660f1001', 'movupd (%rcx),%xmm0'),
        89786857: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        89786864: ('0000', ''),
        89786866: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        89786873: ('00', ''),
        89786874: ('4c89ef', 'mov    %r13,%rdi'),
        89786877: ('4c89f2', 'mov    %r14,%rdx'),
        89786880: ('31c9', 'xor    %ecx,%ecx'),
        89786882: ('4c8b442410', 'mov    0x10(%rsp),%r8'),
        89786887: ('4d89f9', 'mov    %r15,%r9'),
        89786890: ('e8019f65fe', 'call   0x3bfa910'),
        89786895: ('488b95e8000000', 'mov    0xe8(%rbp),%rdx'),
        89786902: ('8b8500010000', 'mov    0x100(%rbp),%eax'),
        89786908: ('89442470', 'mov    %eax,0x70(%rsp)'),
        89786912: ('0f1085f0000000', 'movups 0xf0(%rbp),%xmm0'),
        89786919: ('0f29442460', 'movaps %xmm0,0x60(%rsp)'),
        89786924: ('488b85e0000000', 'mov    0xe0(%rbp),%rax'),
        89786931: ('4889442450', 'mov    %rax,0x50(%rsp)'),
        89786936: ('660f1085b00000', 'movupd 0xb0(%rbp),%xmm0'),
        89786943: ('00', ''),
        89786944: ('660f108dc00000', 'movupd 0xc0(%rbp),%xmm1'),
        89786951: ('00', ''),
        89786952: ('0f1095d0000000', 'movups 0xd0(%rbp),%xmm2'),
        89786959: ('0f29542440', 'movaps %xmm2,0x40(%rsp)'),
        89786964: ('660f294c2430', 'movapd %xmm1,0x30(%rsp)'),
        89786970: ('660f29442420', 'movapd %xmm0,0x20(%rsp)'),
        89786976: ('4c8dbbc8060000', 'lea    0x6c8(%rbx),%r15'),
        89786983: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        89786990: ('00', ''),
        89786991: ('4c89fe', 'mov    %r15,%rsi'),
        89786994: ('4889e9', 'mov    %rbp,%rcx'),
        89786997: ('e8360b74fe', 'call   0x3ce15b0'),
        89787002: ('4881c5b0000000', 'add    $0xb0,%rbp'),
        89787009: ('488db3f8060000', 'lea    0x6f8(%rbx),%rsi'),
        89787016: ('488b4530', 'mov    0x30(%rbp),%rax'),
        89787020: ('48898424b00000', 'mov    %rax,0xb0(%rsp)'),
        89787027: ('00', ''),
        89787028: ('660f104500', 'movupd 0x0(%rbp),%xmm0'),
        89787033: ('660f104d10', 'movupd 0x10(%rbp),%xmm1'),
        89787038: ('0f105520', 'movups 0x20(%rbp),%xmm2'),
        89787042: ('0f299424a00000', 'movaps %xmm2,0xa0(%rsp)'),
        89787049: ('00', ''),
        89787050: ('660f298c249000', 'movapd %xmm1,0x90(%rsp)'),
        89787057: ('0000', ''),
        89787059: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        89787066: ('0000', ''),
        89787068: ('488dbc24380100', 'lea    0x138(%rsp),%rdi'),
        89787075: ('00', ''),
        89787076: ('488d542460', 'lea    0x60(%rsp),%rdx'),
        89787081: ('488d8c24800000', 'lea    0x80(%rsp),%rcx'),
        89787088: ('00', ''),
        89787089: ('e82a2974fe', 'call   0x3ce3400'),
        89787094: ('488b8424380100', 'mov    0x138(%rsp),%rax'),
        89787101: ('00', ''),
        89787102: ('48bd0000000000', 'movabs $0x8000000000000000,%rbp'),
        89787109: ('000080', ''),
        89787112: ('4c8d6501', 'lea    0x1(%rbp),%r12'),
        89787116: ('4c39e0', 'cmp    %r12,%rax'),
        89787119: ('0f84ca000000', 'je     0x55a0bbf'),
        89787125: ('4c89742420', 'mov    %r14,0x20(%rsp)'),
        89787130: ('4839e8', 'cmp    %rbp,%rax'),
        89787133: ('0f85aa000000', 'jne    0x55a0bad'),
        89787139: ('488bb424400100', 'mov    0x140(%rsp),%rsi'),
        89787146: ('00', ''),
        89787147: ('4885f6', 'test   %rsi,%rsi'),
        89787150: ('0f84ab000000', 'je     0x55a0bbf'),
        89787156: ('488b9424480100', 'mov    0x148(%rsp),%rdx'),
        89787163: ('00', ''),
        89787164: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        89787171: ('00', ''),
        89787172: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        89787177: ('e8d2cc01fe', 'call   0x35bd800'),
        89787182: ('e98c000000', 'jmp    0x55a0bbf'),
        89787187: ('488b85b0000000', 'mov    0xb0(%rbp),%rax'),
        89787194: ('48b90000000000', 'movabs $0x8000000000000000,%rcx'),
        89787201: ('000080', ''),
        89787204: ('4839c8', 'cmp    %rcx,%rax'),
        89787207: ('0f854d020000', 'jne    0x55a0d9a'),
        89787213: ('488b8db8000000', 'mov    0xb8(%rbp),%rcx'),
        89787220: ('4885c9', 'test   %rcx,%rcx'),
        89787223: ('0f8432030000', 'je     0x55a0e8f'),
        89787229: ('488b95c0000000', 'mov    0xc0(%rbp),%rdx'),
        89787236: ('488b85c8000000', 'mov    0xc8(%rbp),%rax'),
        89787243: ('48c78424880000', 'movq   $0x0,0x88(%rsp)'),
        89787250: ('0000000000', ''),
        89787255: ('48898c24900000', 'mov    %rcx,0x90(%rsp)'),
        89787262: ('00', ''),
        89787263: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        89787270: ('00', ''),
        89787271: ('48c78424a80000', 'movq   $0x0,0xa8(%rsp)'),
        89787278: ('0000000000', ''),
        89787283: ('48898c24b00000', 'mov    %rcx,0xb0(%rsp)'),
        89787290: ('00', ''),
        89787291: ('48899424b80000', 'mov    %rdx,0xb8(%rsp)'),
        89787298: ('00', ''),
        89787299: ('b901000000', 'mov    $0x1,%ecx'),
        89787304: ('e9e6020000', 'jmp    0x55a0e93'),
        89787309: ('488dbc24380100', 'lea    0x138(%rsp),%rdi'),
        89787316: ('00', ''),
        89787317: ('488d742420', 'lea    0x20(%rsp),%rsi'),
        89787322: ('e8f1abfbfe', 'call   0x455b7b0'),
        89787327: ('4c89742420', 'mov    %r14,0x20(%rsp)'),
        89787332: ('4d8b2f', 'mov    (%r15),%r13'),
        89787335: ('4939ed', 'cmp    %rbp,%r13'),
        89787338: ('7549', 'jne    0x55a0c15'),
        89787340: ('488bb3d0060000', 'mov    0x6d0(%rbx),%rsi'),
        89787347: ('4885f6', 'test   %rsi,%rsi'),
        89787350: ('0f8482000000', 'je     0x55a0c5e'),
        89787356: ('488b93d8060000', 'mov    0x6d8(%rbx),%rdx'),
        89787363: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        89787370: ('00', ''),
        89787371: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        89787376: ('e86be801fe', 'call   0x35bf460'),
        89787381: ('83bc2480000000', 'cmpl   $0x1,0x80(%rsp)'),
        89787388: ('01', ''),
        89787389: ('745f', 'je     0x55a0c5e'),
        89787391: ('4869bc24980000', 'imul   $0xb0,0x98(%rsp),%rdi'),
        89787398: ('00b0000000', ''),
        89787403: ('4803bc24880000', 'add    0x88(%rsp),%rdi'),
        89787410: ('00', ''),
        89787411: ('eb43', 'jmp    0x55a0c58'),
        89787413: ('488d742420', 'lea    0x20(%rsp),%rsi'),
        89787418: ('4c89ff', 'mov    %r15,%rdi'),
        89787421: ('e8ee57fbfe', 'call   0x4556410'),
        89787426: ('a801', 'test   $0x1,%al'),
        89787428: ('7538', 'jne    0x55a0c5e'),
        89787430: ('483b93e0060000', 'cmp    0x6e0(%rbx),%rdx'),
        89787437: ('732f', 'jae    0x55a0c5e'),
        89787439: ('480393d8060000', 'add    0x6d8(%rbx),%rdx'),
        89787446: ('31c0', 'xor    %eax,%eax'),
        89787448: ('4c39ea', 'cmp    %r13,%rdx'),
        89787451: ('490f43c5', 'cmovae %r13,%rax'),
        89787455: ('4829c2', 'sub    %rax,%rdx'),
        89787458: ('488b83d0060000', 'mov    0x6d0(%rbx),%rax'),
        89787465: ('4869cab8000000', 'imul   $0xb8,%rdx,%rcx'),
        89787472: ('488d3c08', 'lea    (%rax,%rcx,1),%rdi'),
        89787476: ('4883c708', 'add    $0x8,%rdi'),
        89787480: ('ff153a65f400', 'call   *0xf4653a(%rip)'),
        89787486: ('4c8bbc24380100', 'mov    0x138(%rsp),%r15'),
        89787493: ('00', ''),
        89787494: ('807c247c00', 'cmpb   $0x0,0x7c(%rsp)'),
        89787499: ('740c', 'je     0x55a0c79'),
        89787501: ('4d39e7', 'cmp    %r12,%r15'),
        89787504: ('7544', 'jne    0x55a0cb6'),
        89787506: ('31ed', 'xor    %ebp,%ebp'),
        89787508: ('e92a030000', 'jmp    0x55a0fa3'),
        89787513: ('4c89f8', 'mov    %r15,%rax'),
        89787516: ('48f7d8', 'neg    %rax'),
        89787519: ('0f803a010000', 'jo     0x55a0dbf'),
        89787525: ('48b80100000000', 'movabs $0x8000000000000001,%rax'),
        89787532: ('000080', ''),
        89787535: ('4939c7', 'cmp    %rax,%r15'),
        89787538: ('0f8491050000', 'je     0x55a1229'),
        89787544: ('4d85ff', 'test   %r15,%r15'),
        89787547: ('0f8488050000', 'je     0x55a1229'),
        89787553: ('488bbc24400100', 'mov    0x140(%rsp),%rdi'),
        89787560: ('00', ''),
        89787561: ('49c1e703', 'shl    $0x3,%r15'),
        89787565: ('4b8d34bf', 'lea    (%r15,%r15,4),%rsi'),
        89787569: ('e9fc000000', 'jmp    0x55a0db2'),
        89787574: ('4c897c2420', 'mov    %r15,0x20(%rsp)'),
        89787579: ('660f1084244001', 'movupd 0x140(%rsp),%xmm0'),
        89787586: ('0000', ''),
        89787588: ('660f108c245001', 'movupd 0x150(%rsp),%xmm1'),
        89787595: ('0000', ''),
        89787597: ('0f109424600100', 'movups 0x160(%rsp),%xmm2'),
        89787604: ('00', ''),
        89787605: ('660f11442428', 'movupd %xmm0,0x28(%rsp)'),
        89787611: ('660f114c2438', 'movupd %xmm1,0x38(%rsp)'),
        89787617: ('0f11542448', 'movups %xmm2,0x48(%rsp)'),
        89787622: ('4c89742460', 'mov    %r14,0x60(%rsp)'),
        89787627: ('4939ef', 'cmp    %rbp,%r15'),
        89787630: ('0f852e010000', 'jne    0x55a0e22'),
        89787636: ('488b742428', 'mov    0x28(%rsp),%rsi'),
        89787641: ('4885f6', 'test   %rsi,%rsi'),
        89787644: ('7425', 'je     0x55a0d23'),
        89787646: ('488b542430', 'mov    0x30(%rsp),%rdx'),
        89787651: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        89787658: ('00', ''),
        89787659: ('488d4c2460', 'lea    0x60(%rsp),%rcx'),
        89787664: ('e8ebca01fe', 'call   0x35bd800'),
        89787669: ('83bc2480000000', 'cmpl   $0x1,0x80(%rsp)'),
        89787676: ('01', ''),
        89787677: ('0f8505020000', 'jne    0x55a0f28'),
        89787683: ('31ed', 'xor    %ebp,%ebp'),
        89787685: ('488b4c2428', 'mov    0x28(%rsp),%rcx'),
        89787690: ('4885c9', 'test   %rcx,%rcx'),
        89787693: ('0f8426020000', 'je     0x55a0f59'),
        89787699: ('488b542430', 'mov    0x30(%rsp),%rdx'),
        89787704: ('488b442438', 'mov    0x38(%rsp),%rax'),
        89787709: ('48c78424880000', 'movq   $0x0,0x88(%rsp)'),
        89787716: ('0000000000', ''),
        89787721: ('48898c24900000', 'mov    %rcx,0x90(%rsp)'),
        89787728: ('00', ''),
        89787729: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        89787736: ('00', ''),
        89787737: ('48c78424a80000', 'movq   $0x0,0xa8(%rsp)'),
        89787744: ('0000000000', ''),
        89787749: ('48898c24b00000', 'mov    %rcx,0xb0(%rsp)'),
        89787756: ('00', ''),
        89787757: ('48899424b80000', 'mov    %rdx,0xb8(%rsp)'),
        89787764: ('00', ''),
        89787765: ('b901000000', 'mov    $0x1,%ecx'),
        89787770: ('e9de010000', 'jmp    0x55a0f5d'),
        89787775: ('4829f0', 'sub    %rsi,%rax'),
        89787778: ('4c8b38', 'mov    (%rax),%r15'),
        89787781: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        89787788: ('4584e4', 'test   %r12b,%r12b'),
        89787791: ('0f8441fcffff', 'je     0x55a09d6'),
        89787797: ('e941fbffff', 'jmp    0x55a08db'),
        89787802: ('4885c0', 'test   %rax,%rax'),
        89787805: ('0f8486040000', 'je     0x55a1229'),
        89787811: ('488bbdb8000000', 'mov    0xb8(%rbp),%rdi'),
        89787818: ('48c1e003', 'shl    $0x3,%rax'),
        89787822: ('488d3480', 'lea    (%rax,%rax,4),%rsi'),
        89787826: ('31d2', 'xor    %edx,%edx'),
        89787828: ('ff15e6e6f300', 'call   *0xf3e6e6(%rip)'),
        89787834: ('e96a040000', 'jmp    0x55a1229'),
        89787839: ('488b8c24400100', 'mov    0x140(%rsp),%rcx'),
        89787846: ('00', ''),
        89787847: ('4885c9', 'test   %rcx,%rcx'),
        89787850: ('0f8408010000', 'je     0x55a0ed8'),
        89787856: ('488b9424480100', 'mov    0x148(%rsp),%rdx'),
        89787863: ('00', ''),
        89787864: ('488b8424500100', 'mov    0x150(%rsp),%rax'),
        89787871: ('00', ''),
        89787872: ('48c78424880000', 'movq   $0x0,0x88(%rsp)'),
        89787879: ('0000000000', ''),
        89787884: ('48898c24900000', 'mov    %rcx,0x90(%rsp)'),
        89787891: ('00', ''),
        89787892: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        89787899: ('00', ''),
        89787900: ('48c78424a80000', 'movq   $0x0,0xa8(%rsp)'),
        89787907: ('0000000000', ''),
        89787912: ('48898c24b00000', 'mov    %rcx,0xb0(%rsp)'),
        89787919: ('00', ''),
        89787920: ('48899424b80000', 'mov    %rdx,0xb8(%rsp)'),
        89787927: ('00', ''),
        89787928: ('b901000000', 'mov    $0x1,%ecx'),
        89787933: ('e9ba000000', 'jmp    0x55a0edc'),
        89787938: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        89787943: ('488d742460', 'lea    0x60(%rsp),%rsi'),
        89787948: ('e87fa9fbfe', 'call   0x455b7b0'),
        89787953: ('31ed', 'xor    %ebp,%ebp'),
        89787955: ('a801', 'test   $0x1,%al'),
        89787957: ('7535', 'jne    0x55a0e6c'),
        89787959: ('483b542438', 'cmp    0x38(%rsp),%rdx'),
        89787964: ('732e', 'jae    0x55a0e6c'),
        89787966: ('4803542430', 'add    0x30(%rsp),%rdx'),
        89787971: ('31c0', 'xor    %eax,%eax'),
        89787973: ('4c39fa', 'cmp    %r15,%rdx'),
        89787976: ('490f43c7', 'cmovae %r15,%rax'),
        89787980: ('4829c2', 'sub    %rax,%rdx'),
        89787983: ('488d0492', 'lea    (%rdx,%rdx,4),%rax'),
        89787987: ('48c1e003', 'shl    $0x3,%rax'),
        89787991: ('4803442428', 'add    0x28(%rsp),%rax'),
        89787996: ('0fb64c240c', 'movzbl 0xc(%rsp),%ecx'),
        89788001: ('83e101', 'and    $0x1,%ecx'),
        89788004: ('c1e104', 'shl    $0x4,%ecx'),
        89788007: ('488b6c0108', 'mov    0x8(%rcx,%rax,1),%rbp'),
        89788012: ('4d85ff', 'test   %r15,%r15'),
        89788015: ('0f842e010000', 'je     0x55a0fa3'),
        89788021: ('488b7c2428', 'mov    0x28(%rsp),%rdi'),
        89788026: ('49c1e703', 'shl    $0x3,%r15'),
        89788030: ('4b8d34bf', 'lea    (%r15,%r15,4),%rsi'),
        89788034: ('31d2', 'xor    %edx,%edx'),
        89788036: ('ff1516e6f300', 'call   *0xf3e616(%rip)'),
        89788042: ('e914010000', 'jmp    0x55a0fa3'),
        89788047: ('31c9', 'xor    %ecx,%ecx'),
        89788049: ('31c0', 'xor    %eax,%eax'),
        89788051: ('48898c24800000', 'mov    %rcx,0x80(%rsp)'),
        89788058: ('00', ''),
        89788059: ('48898c24a00000', 'mov    %rcx,0xa0(%rsp)'),
        89788066: ('00', ''),
        89788067: ('48898424c00000', 'mov    %rax,0xc0(%rsp)'),
        89788074: ('00', ''),
        89788075: ('488d5c2420', 'lea    0x20(%rsp),%rbx'),
        89788080: ('4c8db424800000', 'lea    0x80(%rsp),%r14'),
        89788087: ('00', ''),
        89788088: ('0f1f8400000000', 'nopl   0x0(%rax,%rax,1)'),
        89788095: ('00', ''),
        89788096: ('4889df', 'mov    %rbx,%rdi'),
        89788099: ('4c89f6', 'mov    %r14,%rsi'),
        89788102: ('e805f8c3ff', 'call   0x51e06d0'),
        89788107: ('48837c242000', 'cmpq   $0x0,0x20(%rsp)'),
        89788113: ('75ed', 'jne    0x55a0ec0'),
        89788115: ('e951030000', 'jmp    0x55a1229'),
        89788120: ('31c9', 'xor    %ecx,%ecx'),
        89788122: ('31c0', 'xor    %eax,%eax'),
        89788124: ('48898c24800000', 'mov    %rcx,0x80(%rsp)'),
        89788131: ('00', ''),
        89788132: ('48898c24a00000', 'mov    %rcx,0xa0(%rsp)'),
        89788139: ('00', ''),
        89788140: ('48898424c00000', 'mov    %rax,0xc0(%rsp)'),
        89788147: ('00', ''),
        89788148: ('488d5c2420', 'lea    0x20(%rsp),%rbx'),
        89788153: ('4c8db424800000', 'lea    0x80(%rsp),%r14'),
        89788160: ('00', ''),
        89788161: ('6666666666662e', 'data16 data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)'),
        89788168: ('0f1f8400000000', ''),
        89788175: ('00', ''),
        89788176: ('4889df', 'mov    %rbx,%rdi'),
        89788179: ('4c89f6', 'mov    %r14,%rsi'),
        89788182: ('e8b5f7c3ff', 'call   0x51e06d0'),
        89788187: ('48837c242000', 'cmpq   $0x0,0x20(%rsp)'),
        89788193: ('75ed', 'jne    0x55a0f10'),
        89788195: ('e901030000', 'jmp    0x55a1229'),
        89788200: ('488b8424980000', 'mov    0x98(%rsp),%rax'),
        89788207: ('00', ''),
        89788208: ('48c1e005', 'shl    $0x5,%rax'),
        89788212: ('48038424880000', 'add    0x88(%rsp),%rax'),
        89788219: ('00', ''),
        89788220: ('0fb64c240c', 'movzbl 0xc(%rsp),%ecx'),
        89788225: ('83e101', 'and    $0x1,%ecx'),
        89788228: ('c1e104', 'shl    $0x4,%ecx'),
        89788231: ('488b2c01', 'mov    (%rcx,%rax,1),%rbp'),
        89788235: ('488b4c2428', 'mov    0x28(%rsp),%rcx'),
        89788240: ('4885c9', 'test   %rcx,%rcx'),
        89788243: ('0f85dafdffff', 'jne    0x55a0d33'),
        89788249: ('31c9', 'xor    %ecx,%ecx'),
        89788251: ('31c0', 'xor    %eax,%eax'),
        89788253: ('48898c24800000', 'mov    %rcx,0x80(%rsp)'),
        89788260: ('00', ''),
        89788261: ('48898c24a00000', 'mov    %rcx,0xa0(%rsp)'),
        89788268: ('00', ''),
        89788269: ('48898424c00000', 'mov    %rax,0xc0(%rsp)'),
        89788276: ('00', ''),
        89788277: ('4c8d7c2460', 'lea    0x60(%rsp),%r15'),
        89788282: ('4c8dac24800000', 'lea    0x80(%rsp),%r13'),
        89788289: ('00', ''),
        89788290: ('66666666662e0f', 'data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)'),
        89788297: ('1f840000000000', ''),
        89788304: ('4c89ff', 'mov    %r15,%rdi'),
        89788307: ('4c89ee', 'mov    %r13,%rsi'),
        89788310: ('e835f7c3ff', 'call   0x51e06d0'),
        89788315: ('48837c246000', 'cmpq   $0x0,0x60(%rsp)'),
        89788321: ('75ed', 'jne    0x55a0f90'),
        89788323: ('488dbb70060000', 'lea    0x670(%rbx),%rdi'),
        89788330: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        89788335: ('8b4110', 'mov    0x10(%rcx),%eax'),
        89788338: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        89788345: ('0f1001', 'movups (%rcx),%xmm0'),
        89788348: ('0f298424800000', 'movaps %xmm0,0x80(%rsp)'),
        89788355: ('00', ''),
        89788356: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        89788363: ('00', ''),
        89788364: ('ff15c654f400', 'call   *0xf454c6(%rip)'),
        89788370: ('4989c7', 'mov    %rax,%r15'),
        89788373: ('4c89742420', 'mov    %r14,0x20(%rsp)'),
        89788378: ('4c8b20', 'mov    (%rax),%r12'),
        89788381: ('48b80000000000', 'movabs $0x8000000000000000,%rax'),
        89788388: ('000080', ''),
        89788391: ('4939c4', 'cmp    %rax,%r12'),
        89788394: ('752d', 'jne    0x55a1019'),
        89788396: ('498b7708', 'mov    0x8(%r15),%rsi'),
        89788400: ('4885f6', 'test   %rsi,%rsi'),
        89788403: ('7420', 'je     0x55a1015'),
        89788405: ('498b5710', 'mov    0x10(%r15),%rdx'),
        89788409: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        89788416: ('00', ''),
        89788417: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        89788422: ('e8f5c701fe', 'call   0x35bd800'),
        89788427: ('83bc2480000000', 'cmpl   $0x1,0x80(%rsp)'),
        89788434: ('01', ''),
        89788435: ('753f', 'jne    0x55a1054'),
        89788437: ('31c9', 'xor    %ecx,%ecx'),
        89788439: ('eb5e', 'jmp    0x55a1077'),
        89788441: ('488d742420', 'lea    0x20(%rsp),%rsi'),
        89788446: ('4c89ff', 'mov    %r15,%rdi'),
        89788449: ('e88aa7fbfe', 'call   0x455b7b0'),
        89788454: ('31c9', 'xor    %ecx,%ecx'),
        89788456: ('a801', 'test   $0x1,%al'),
        89788458: ('754b', 'jne    0x55a1077'),
        89788460: ('493b5718', 'cmp    0x18(%r15),%rdx'),
        89788464: ('7345', 'jae    0x55a1077'),
        89788466: ('49035710', 'add    0x10(%r15),%rdx'),
        89788470: ('31c0', 'xor    %eax,%eax'),
        89788472: ('4c39e2', 'cmp    %r12,%rdx'),
        89788475: ('490f43c4', 'cmovae %r12,%rax'),
        89788479: ('4829c2', 'sub    %rax,%rdx'),
        89788482: ('498b4708', 'mov    0x8(%r15),%rax'),
        89788486: ('488d0c92', 'lea    (%rdx,%rdx,4),%rcx'),
        89788490: ('488d04c8', 'lea    (%rax,%rcx,8),%rax'),
        89788494: ('4883c008', 'add    $0x8,%rax'),
        89788498: ('eb14', 'jmp    0x55a1068'),
        89788500: ('488b8424980000', 'mov    0x98(%rsp),%rax'),
        89788507: ('00', ''),
        89788508: ('48c1e005', 'shl    $0x5,%rax'),
        89788512: ('48038424880000', 'add    0x88(%rsp),%rax'),
        89788519: ('00', ''),
        89788520: ('0fb64c240c', 'movzbl 0xc(%rsp),%ecx'),
        89788525: ('83e101', 'and    $0x1,%ecx'),
        89788528: ('c1e104', 'shl    $0x4,%ecx'),
        89788531: ('488b0c08', 'mov    (%rax,%rcx,1),%rcx'),
        89788535: ('4889e8', 'mov    %rbp,%rax'),
        89788538: ('4829c8', 'sub    %rcx,%rax'),
        89788541: ('4829e9', 'sub    %rbp,%rcx'),
        89788544: ('480f42c8', 'cmovb  %rax,%rcx'),
        89788548: ('4531ff', 'xor    %r15d,%r15d'),
        89788551: ('488b442410', 'mov    0x10(%rsp),%rax'),
        89788556: ('4829c8', 'sub    %rcx,%rax'),
        89788559: ('4c0f43f8', 'cmovae %rax,%r15'),
        89788563: ('bf14000000', 'mov    $0x14,%edi'),
        89788568: ('ff15e2e3f300', 'call   *0xf3e3e2(%rip)'),
        89788574: ('4885c0', 'test   %rax,%rax'),
        89788577: ('0f8494010000', 'je     0x55a123b'),
        89788583: ('4989c5', 'mov    %rax,%r13'),
        89788586: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        89788591: ('8b4110', 'mov    0x10(%rcx),%eax'),
        89788594: ('41894510', 'mov    %eax,0x10(%r13)'),
        89788598: ('660f1001', 'movupd (%rcx),%xmm0'),
        89788602: ('66410f114500', 'movupd %xmm0,0x0(%r13)'),
        89788608: ('48c78424800100', 'movq   $0x1,0x180(%rsp)'),
        89788615: ('0001000000', ''),
        89788620: ('4c89ac24880100', 'mov    %r13,0x188(%rsp)'),
        89788627: ('00', ''),
        89788628: ('48c78424900100', 'movq   $0x1,0x190(%rsp)'),
        89788635: ('0001000000', ''),
        89788640: ('8b4368', 'mov    0x68(%rbx),%eax'),
        89788643: ('89842478010000', 'mov    %eax,0x178(%rsp)'),
        89788650: ('488b4360', 'mov    0x60(%rbx),%rax'),
        89788654: ('48898424700100', 'mov    %rax,0x170(%rsp)'),
        89788661: ('00', ''),
        89788662: ('833b01', 'cmpl   $0x1,(%rbx)'),
        89788665: ('7528', 'jne    0x55a1123'),
        89788667: ('488b4b08', 'mov    0x8(%rbx),%rcx'),
        89788671: ('488b5328', 'mov    0x28(%rbx),%rdx'),
        89788675: ('0fb6b39a0b0000', 'movzbl 0xb9a(%rbx),%esi'),
        89788682: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        89788687: ('4531c0', 'xor    %r8d,%r8d'),
        89788690: ('e8e9cac7fe', 'call   0x421dc00'),
        89788695: ('49bc0000000000', 'movabs $0x8000000000000000,%r12'),
        89788702: ('000080', ''),
        89788705: ('eb1a', 'jmp    0x55a113d'),
        89788707: ('660f57c0', 'xorpd  %xmm0,%xmm0'),
        89788711: ('660f29442430', 'movapd %xmm0,0x30(%rsp)'),
        89788717: ('660f29442420', 'movapd %xmm0,0x20(%rsp)'),
        89788723: ('49bc0000000000', 'movabs $0x8000000000000000,%r12'),
        89788730: ('000080', ''),
        89788733: ('488d9390000000', 'lea    0x90(%rbx),%rdx'),
        89788740: ('488d7c2460', 'lea    0x60(%rsp),%rdi'),
        89788745: ('4c89f6', 'mov    %r14,%rsi'),
        89788748: ('ff15fe3ef400', 'call   *0xf43efe(%rip)'),
        89788754: ('4c3bb3b8000000', 'cmp    0xb8(%rbx),%r14'),
        89788761: ('0f83ec000000', 'jae    0x55a124b'),
        89788767: ('488b83b0000000', 'mov    0xb0(%rbx),%rax'),
        89788774: ('4881c39b0b0000', 'add    $0xb9b,%rbx'),
        89788781: ('66490f6ec7', 'movq   %r15,%xmm0'),
        89788786: ('f30f7e4c2410', 'movq   0x10(%rsp),%xmm1'),
        89788792: ('660f6cc8', 'punpcklqdq %xmm0,%xmm1'),
        89788796: ('660f6f050c56eb', 'movdqa -0x514a9f4(%rip),%xmm0'),
        89788803: ('fa', ''),
        89788804: ('660fdbc1', 'pand   %xmm1,%xmm0'),
        89788808: ('660feb05303ceb', 'por    -0x514c3d0(%rip),%xmm0'),
        89788815: ('fa', ''),
        89788816: ('4969ce58010000', 'imul   $0x158,%r14,%rcx'),
        89788823: ('660f73d120', 'psrlq  $0x20,%xmm1'),
        89788828: ('660feb0d8c0eeb', 'por    -0x514f174(%rip),%xmm1'),
        89788835: ('fa', ''),
        89788836: ('0fb6440849', 'movzbl 0x49(%rax,%rcx,1),%eax'),
        89788841: ('660f5c0d8f0eeb', 'subpd  -0x514f171(%rip),%xmm1'),
        89788848: ('fa', ''),
        89788849: ('660f58c8', 'addpd  %xmm0,%xmm1'),
        89788853: ('488d0dac9922fb', 'lea    -0x4dd6654(%rip),%rcx'),
        89788860: ('488b542470', 'mov    0x70(%rsp),%rdx'),
        89788865: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        89788872: ('00', ''),
        89788873: ('0f10442460', 'movups 0x60(%rsp),%xmm0'),
        89788878: ('0f118424880000', 'movups %xmm0,0x88(%rsp)'),
        89788885: ('00', ''),
        89788886: ('8b54240c', 'mov    0xc(%rsp),%edx'),
        89788890: ('889424b0000000', 'mov    %dl,0xb0(%rsp)'),
        89788897: ('f20f1004c1', 'movsd  (%rcx,%rax,8),%xmm0'),
        89788902: ('660f14c0', 'unpcklpd %xmm0,%xmm0'),
        89788906: ('660f5ec8', 'divpd  %xmm0,%xmm1'),
        89788910: ('660f118c24a000', 'movupd %xmm1,0xa0(%rsp)'),
        89788917: ('0000', ''),
        89788919: ('4983c418', 'add    $0x18,%r12'),
        89788923: ('4c89a424800000', 'mov    %r12,0x80(%rsp)'),
        89788930: ('00', ''),
        89788931: ('488db424800100', 'lea    0x180(%rsp),%rsi'),
        89788938: ('00', ''),
        89788939: ('488d9424700100', 'lea    0x170(%rsp),%rdx'),
        89788946: ('00', ''),
        89788947: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        89788952: ('4c8d8424800000', 'lea    0x80(%rsp),%r8'),
        89788959: ('00', ''),
        89788960: ('4889df', 'mov    %rbx,%rdi'),
        89788963: ('ff15a758f400', 'call   *0xf458a7(%rip)'),
        89788969: ('4881c498010000', 'add    $0x198,%rsp'),
        89788976: ('5b', 'pop    %rbx'),
        89788977: ('415c', 'pop    %r12'),
        89788979: ('415d', 'pop    %r13'),
        89788981: ('415e', 'pop    %r14'),
        89788983: ('415f', 'pop    %r15'),
        89788985: ('5d', 'pop    %rbp'),
        89788986: ('c3', 'ret'),
        89788987: ('bf01000000', 'mov    $0x1,%edi'),
        89788992: ('be14000000', 'mov    $0x14,%esi'),
        89788997: ('ff1545e2f300', 'call   *0xf3e245(%rip)'),
        89789003: ('488d3d8656ed00', 'lea    0xed5686(%rip),%rdi'),
        89789010: ('ff15d8e5f300', 'call   *0xf3e5d8(%rip)'),
        89789016: ('0f0b', 'ud2'),
        89789018: ('4889c3', 'mov    %rax,%rbx'),
        89789021: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        89789026: ('e8495b0900', 'call   0x5636db0'),
        89789031: ('eb6f', 'jmp    0x55a12d8'),
        89789033: ('ff1551e2f300', 'call   *0xf3e251(%rip)'),
        89789039: ('4889c3', 'mov    %rax,%rbx'),
        89789042: ('eb54', 'jmp    0x55a12c8'),
        89789044: ('4889c3', 'mov    %rax,%rbx'),
        89789047: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        89789052: ('e84fb013fe', 'call   0x36dc2d0'),
        89789057: ('eb55', 'jmp    0x55a12d8'),
        89789059: ('ff1537e2f300', 'call   *0xf3e237(%rip)'),
        89789065: ('4889c3', 'mov    %rax,%rbx'),
        89789068: ('488dbc24380100', 'lea    0x138(%rsp),%rdi'),
        89789075: ('00', ''),
        89789076: ('e887d00900', 'call   0x563e320'),
        89789081: ('eb3d', 'jmp    0x55a12d8'),
        89789083: ('4889c3', 'mov    %rax,%rbx'),
        89789086: ('4889ef', 'mov    %rbp,%rdi'),
        89789089: ('e88a670900', 'call   0x5637a30'),
        89789094: ('eb30', 'jmp    0x55a12d8'),
        89789096: ('ff1512e2f300', 'call   *0xf3e212(%rip)'),
        89789102: ('4889c3', 'mov    %rax,%rbx'),
        89789105: ('488b742460', 'mov    0x60(%rsp),%rsi'),
        89789110: ('4885f6', 'test   %rsi,%rsi'),
        89789113: ('740d', 'je     0x55a12c8'),
        89789115: ('488b7c2468', 'mov    0x68(%rsp),%rdi'),
        89789120: ('31d2', 'xor    %edx,%edx'),
        89789122: ('ff15d8e1f300', 'call   *0xf3e1d8(%rip)'),
        89789128: ('be14000000', 'mov    $0x14,%esi'),
        89789133: ('4c89ef', 'mov    %r13,%rdi'),
        89789136: ('31d2', 'xor    %edx,%edx'),
        89789138: ('ff15c8e1f300', 'call   *0xf3e1c8(%rip)'),
        89789144: ('4889df', 'mov    %rbx,%rdi'),
        89789147: ('e870f7e400', 'call   0x63f0a50'),
    },
    'jc3': {
        89789152: ('55', 'push   %rbp'),
        89789153: ('4157', 'push   %r15'),
        89789155: ('4156', 'push   %r14'),
        89789157: ('4155', 'push   %r13'),
        89789159: ('4154', 'push   %r12'),
        89789161: ('53', 'push   %rbx'),
        89789162: ('4881ec98010000', 'sub    $0x198,%rsp'),
        89789169: ('44894c247c', 'mov    %r9d,0x7c(%rsp)'),
        89789174: ('4c89c5', 'mov    %r8,%rbp'),
        89789177: ('894c240c', 'mov    %ecx,0xc(%rsp)'),
        89789181: ('4989d6', 'mov    %rdx,%r14'),
        89789184: ('4889742418', 'mov    %rsi,0x18(%rsp)'),
        89789189: ('4889fb', 'mov    %rdi,%rbx'),
        89789192: ('48b80000000000', 'movabs $0x8000000000000000,%rax'),
        89789199: ('000080', ''),
        89789202: ('498b8808010000', 'mov    0x108(%r8),%rcx'),
        89789209: ('48894c2410', 'mov    %rcx,0x10(%rsp)'),
        89789214: ('450fb6a0100100', 'movzbl 0x110(%r8),%r12d'),
        89789221: ('00', ''),
        89789222: ('4885d2', 'test   %rdx,%rdx'),
        89789225: ('0f8499000000', 'je     0x55a13c8'),
        89789231: ('4c89b424800000', 'mov    %r14,0x80(%rsp)'),
        89789238: ('00', ''),
        89789239: ('4c8bbb18030000', 'mov    0x318(%rbx),%r15'),
        89789246: ('4939c7', 'cmp    %rax,%r15'),
        89789249: ('0f8512010000', 'jne    0x55a1459'),
        89789255: ('488b8320030000', 'mov    0x320(%rbx),%rax'),
        89789262: ('4885c0', 'test   %rax,%rax'),
        89789265: ('0f845c010000', 'je     0x55a14b3'),
        89789271: ('488b8b28030000', 'mov    0x328(%rbx),%rcx'),
        89789278: ('0fb7b8ba000000', 'movzwl 0xba(%rax),%edi'),
        89789285: ('4189f8', 'mov    %edi,%r8d'),
        89789288: ('41c1e003', 'shl    $0x3,%r8d'),
        89789292: ('48c7c6a8ffffff', 'mov    $0xffffffffffffffa8,%rsi'),
        89789299: ('48c7c2ffffffff', 'mov    $0xffffffffffffffff,%rdx'),
        89789306: ('660f1f440000', 'nopw   0x0(%rax,%rax,1)'),
        89789312: ('4d8d0c30', 'lea    (%r8,%rsi,1),%r9'),
        89789316: ('4983f9a8', 'cmp    $0xffffffffffffffa8,%r9'),
        89789320: ('7427', 'je     0x55a13b1'),
        89789322: ('4c3b74d010', 'cmp    0x10(%rax,%rdx,8),%r14'),
        89789327: ('410f97c1', 'seta   %r9b'),
        89789331: ('4180d900', 'sbb    $0x0,%r9b'),
        89789335: ('4883c6f8', 'add    $0xfffffffffffffff8,%rsi'),
        89789339: ('48ffc2', 'inc    %rdx'),
        89789342: ('4180f901', 'cmp    $0x1,%r9b'),
        89789346: ('74dc', 'je     0x55a1380'),
        89789348: ('410fb6f9', 'movzbl %r9b,%edi'),
        89789352: ('85ff', 'test   %edi,%edi'),
        89789354: ('7508', 'jne    0x55a13b4'),
        89789356: ('e9ce040000', 'jmp    0x55a187f'),
        89789361: ('4889fa', 'mov    %rdi,%rdx'),
        89789364: ('4883e901', 'sub    $0x1,%rcx'),
        89789368: ('0f82f5000000', 'jb     0x55a14b3'),
        89789374: ('488b84d0c00000', 'mov    0xc0(%rax,%rdx,8),%rax'),
        89789381: ('00', ''),
        89789382: ('eb96', 'jmp    0x55a135e'),
        89789384: ('4531ff', 'xor    %r15d,%r15d'),
        89789387: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        89789394: ('4584e4', 'test   %r12b,%r12b'),
        89789397: ('0f84fb000000', 'je     0x55a14d6'),
        89789403: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        89789408: ('8b4110', 'mov    0x10(%rcx),%eax'),
        89789411: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        89789418: ('660f1001', 'movupd (%rcx),%xmm0'),
        89789422: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        89789429: ('0000', ''),
        89789431: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        89789438: ('00', ''),
        89789439: ('4c89ef', 'mov    %r13,%rdi'),
        89789442: ('4c89f2', 'mov    %r14,%rdx'),
        89789445: ('488b4c2410', 'mov    0x10(%rsp),%rcx'),
        89789450: ('ff15e846f400', 'call   *0xf446e8(%rip)'),
        89789456: ('84c0', 'test   %al,%al'),
        89789458: ('0f841b020000', 'je     0x55a1633'),
        89789464: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        89789469: ('8b4110', 'mov    0x10(%rcx),%eax'),
        89789472: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        89789479: ('660f1001', 'movupd (%rcx),%xmm0'),
        89789483: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        89789490: ('0000', ''),
        89789492: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        89789499: ('00', ''),
        89789500: ('4c89ef', 'mov    %r13,%rdi'),
        89789503: ('4c89f2', 'mov    %r14,%rdx'),
        89789506: ('b901000000', 'mov    $0x1,%ecx'),
        89789511: ('4c8b442410', 'mov    0x10(%rsp),%r8'),
        89789516: ('4d89f9', 'mov    %r15,%r9'),
        89789519: ('e8bc9465fe', 'call   0x3bfa910'),
        89789524: ('e9b6000000', 'jmp    0x55a150f'),
        89789529: ('488dbb18030000', 'lea    0x318(%rbx),%rdi'),
        89789536: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        89789543: ('00', ''),
        89789544: ('e87333fbfe', 'call   0x45547e0'),
        89789549: ('a801', 'test   $0x1,%al'),
        89789551: ('7542', 'jne    0x55a14b3'),
        89789553: ('483b9330030000', 'cmp    0x330(%rbx),%rdx'),
        89789560: ('7339', 'jae    0x55a14b3'),
        89789562: ('48039328030000', 'add    0x328(%rbx),%rdx'),
        89789569: ('31c0', 'xor    %eax,%eax'),
        89789571: ('4c39fa', 'cmp    %r15,%rdx'),
        89789574: ('490f43c7', 'cmovae %r15,%rax'),
        89789578: ('4829c2', 'sub    %rax,%rdx'),
        89789581: ('488b8320030000', 'mov    0x320(%rbx),%rax'),
        89789588: ('48c1e204', 'shl    $0x4,%rdx'),
        89789592: ('4801d0', 'add    %rdx,%rax'),
        89789595: ('4883c008', 'add    $0x8,%rax'),
        89789599: ('4c8b38', 'mov    (%rax),%r15'),
        89789602: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        89789609: ('4584e4', 'test   %r12b,%r12b'),
        89789612: ('7428', 'je     0x55a14d6'),
        89789614: ('e928ffffff', 'jmp    0x55a13db'),
        89789619: ('488dbb90000000', 'lea    0x90(%rbx),%rdi'),
        89789626: ('4c89f6', 'mov    %r14,%rsi'),
        89789629: ('ff15a55cf400', 'call   *0xf45ca5(%rip)'),
        89789635: ('4989c7', 'mov    %rax,%r15'),
        89789638: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        89789645: ('4584e4', 'test   %r12b,%r12b'),
        89789648: ('0f8505ffffff', 'jne    0x55a13db'),
        89789654: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        89789659: ('8b4110', 'mov    0x10(%rcx),%eax'),
        89789662: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        89789669: ('660f1001', 'movupd (%rcx),%xmm0'),
        89789673: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        89789680: ('0000', ''),
        89789682: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        89789689: ('00', ''),
        89789690: ('4c89ef', 'mov    %r13,%rdi'),
        89789693: ('4c89f2', 'mov    %r14,%rdx'),
        89789696: ('31c9', 'xor    %ecx,%ecx'),
        89789698: ('4c8b442410', 'mov    0x10(%rsp),%r8'),
        89789703: ('4d89f9', 'mov    %r15,%r9'),
        89789706: ('e8019465fe', 'call   0x3bfa910'),
        89789711: ('488b95e8000000', 'mov    0xe8(%rbp),%rdx'),
        89789718: ('8b8500010000', 'mov    0x100(%rbp),%eax'),
        89789724: ('89442470', 'mov    %eax,0x70(%rsp)'),
        89789728: ('0f1085f0000000', 'movups 0xf0(%rbp),%xmm0'),
        89789735: ('0f29442460', 'movaps %xmm0,0x60(%rsp)'),
        89789740: ('488b85e0000000', 'mov    0xe0(%rbp),%rax'),
        89789747: ('4889442450', 'mov    %rax,0x50(%rsp)'),
        89789752: ('660f1085b00000', 'movupd 0xb0(%rbp),%xmm0'),
        89789759: ('00', ''),
        89789760: ('660f108dc00000', 'movupd 0xc0(%rbp),%xmm1'),
        89789767: ('00', ''),
        89789768: ('0f1095d0000000', 'movups 0xd0(%rbp),%xmm2'),
        89789775: ('0f29542440', 'movaps %xmm2,0x40(%rsp)'),
        89789780: ('660f294c2430', 'movapd %xmm1,0x30(%rsp)'),
        89789786: ('660f29442420', 'movapd %xmm0,0x20(%rsp)'),
        89789792: ('4c8dbbc8060000', 'lea    0x6c8(%rbx),%r15'),
        89789799: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        89789806: ('00', ''),
        89789807: ('4c89fe', 'mov    %r15,%rsi'),
        89789810: ('4889e9', 'mov    %rbp,%rcx'),
        89789813: ('e8360074fe', 'call   0x3ce15b0'),
        89789818: ('4881c5b0000000', 'add    $0xb0,%rbp'),
        89789825: ('488db3f8060000', 'lea    0x6f8(%rbx),%rsi'),
        89789832: ('488b4530', 'mov    0x30(%rbp),%rax'),
        89789836: ('48898424b00000', 'mov    %rax,0xb0(%rsp)'),
        89789843: ('00', ''),
        89789844: ('660f104500', 'movupd 0x0(%rbp),%xmm0'),
        89789849: ('660f104d10', 'movupd 0x10(%rbp),%xmm1'),
        89789854: ('0f105520', 'movups 0x20(%rbp),%xmm2'),
        89789858: ('0f299424a00000', 'movaps %xmm2,0xa0(%rsp)'),
        89789865: ('00', ''),
        89789866: ('660f298c249000', 'movapd %xmm1,0x90(%rsp)'),
        89789873: ('0000', ''),
        89789875: ('660f2984248000', 'movapd %xmm0,0x80(%rsp)'),
        89789882: ('0000', ''),
        89789884: ('488dbc24380100', 'lea    0x138(%rsp),%rdi'),
        89789891: ('00', ''),
        89789892: ('488d542460', 'lea    0x60(%rsp),%rdx'),
        89789897: ('488d8c24800000', 'lea    0x80(%rsp),%rcx'),
        89789904: ('00', ''),
        89789905: ('e82a1e74fe', 'call   0x3ce3400'),
        89789910: ('488b8424380100', 'mov    0x138(%rsp),%rax'),
        89789917: ('00', ''),
        89789918: ('48bd0000000000', 'movabs $0x8000000000000000,%rbp'),
        89789925: ('000080', ''),
        89789928: ('4c8d6501', 'lea    0x1(%rbp),%r12'),
        89789932: ('4c39e0', 'cmp    %r12,%rax'),
        89789935: ('0f84ca000000', 'je     0x55a16bf'),
        89789941: ('4c89742420', 'mov    %r14,0x20(%rsp)'),
        89789946: ('4839e8', 'cmp    %rbp,%rax'),
        89789949: ('0f85aa000000', 'jne    0x55a16ad'),
        89789955: ('488bb424400100', 'mov    0x140(%rsp),%rsi'),
        89789962: ('00', ''),
        89789963: ('4885f6', 'test   %rsi,%rsi'),
        89789966: ('0f84ab000000', 'je     0x55a16bf'),
        89789972: ('488b9424480100', 'mov    0x148(%rsp),%rdx'),
        89789979: ('00', ''),
        89789980: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        89789987: ('00', ''),
        89789988: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        89789993: ('e8d2c101fe', 'call   0x35bd800'),
        89789998: ('e98c000000', 'jmp    0x55a16bf'),
        89790003: ('488b85b0000000', 'mov    0xb0(%rbp),%rax'),
        89790010: ('48b90000000000', 'movabs $0x8000000000000000,%rcx'),
        89790017: ('000080', ''),
        89790020: ('4839c8', 'cmp    %rcx,%rax'),
        89790023: ('0f854d020000', 'jne    0x55a189a'),
        89790029: ('488b8db8000000', 'mov    0xb8(%rbp),%rcx'),
        89790036: ('4885c9', 'test   %rcx,%rcx'),
        89790039: ('0f8432030000', 'je     0x55a198f'),
        89790045: ('488b95c0000000', 'mov    0xc0(%rbp),%rdx'),
        89790052: ('488b85c8000000', 'mov    0xc8(%rbp),%rax'),
        89790059: ('48c78424880000', 'movq   $0x0,0x88(%rsp)'),
        89790066: ('0000000000', ''),
        89790071: ('48898c24900000', 'mov    %rcx,0x90(%rsp)'),
        89790078: ('00', ''),
        89790079: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        89790086: ('00', ''),
        89790087: ('48c78424a80000', 'movq   $0x0,0xa8(%rsp)'),
        89790094: ('0000000000', ''),
        89790099: ('48898c24b00000', 'mov    %rcx,0xb0(%rsp)'),
        89790106: ('00', ''),
        89790107: ('48899424b80000', 'mov    %rdx,0xb8(%rsp)'),
        89790114: ('00', ''),
        89790115: ('b901000000', 'mov    $0x1,%ecx'),
        89790120: ('e9e6020000', 'jmp    0x55a1993'),
        89790125: ('488dbc24380100', 'lea    0x138(%rsp),%rdi'),
        89790132: ('00', ''),
        89790133: ('488d742420', 'lea    0x20(%rsp),%rsi'),
        89790138: ('e8f1a0fbfe', 'call   0x455b7b0'),
        89790143: ('4c89742420', 'mov    %r14,0x20(%rsp)'),
        89790148: ('4d8b2f', 'mov    (%r15),%r13'),
        89790151: ('4939ed', 'cmp    %rbp,%r13'),
        89790154: ('7549', 'jne    0x55a1715'),
        89790156: ('488bb3d0060000', 'mov    0x6d0(%rbx),%rsi'),
        89790163: ('4885f6', 'test   %rsi,%rsi'),
        89790166: ('0f8482000000', 'je     0x55a175e'),
        89790172: ('488b93d8060000', 'mov    0x6d8(%rbx),%rdx'),
        89790179: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        89790186: ('00', ''),
        89790187: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        89790192: ('e86bdd01fe', 'call   0x35bf460'),
        89790197: ('83bc2480000000', 'cmpl   $0x1,0x80(%rsp)'),
        89790204: ('01', ''),
        89790205: ('745f', 'je     0x55a175e'),
        89790207: ('4869bc24980000', 'imul   $0xb0,0x98(%rsp),%rdi'),
        89790214: ('00b0000000', ''),
        89790219: ('4803bc24880000', 'add    0x88(%rsp),%rdi'),
        89790226: ('00', ''),
        89790227: ('eb43', 'jmp    0x55a1758'),
        89790229: ('488d742420', 'lea    0x20(%rsp),%rsi'),
        89790234: ('4c89ff', 'mov    %r15,%rdi'),
        89790237: ('e8ee4cfbfe', 'call   0x4556410'),
        89790242: ('a801', 'test   $0x1,%al'),
        89790244: ('7538', 'jne    0x55a175e'),
        89790246: ('483b93e0060000', 'cmp    0x6e0(%rbx),%rdx'),
        89790253: ('732f', 'jae    0x55a175e'),
        89790255: ('480393d8060000', 'add    0x6d8(%rbx),%rdx'),
        89790262: ('31c0', 'xor    %eax,%eax'),
        89790264: ('4c39ea', 'cmp    %r13,%rdx'),
        89790267: ('490f43c5', 'cmovae %r13,%rax'),
        89790271: ('4829c2', 'sub    %rax,%rdx'),
        89790274: ('488b83d0060000', 'mov    0x6d0(%rbx),%rax'),
        89790281: ('4869cab8000000', 'imul   $0xb8,%rdx,%rcx'),
        89790288: ('488d3c08', 'lea    (%rax,%rcx,1),%rdi'),
        89790292: ('4883c708', 'add    $0x8,%rdi'),
        89790296: ('ff153a5af400', 'call   *0xf45a3a(%rip)'),
        89790302: ('4c8bbc24380100', 'mov    0x138(%rsp),%r15'),
        89790309: ('00', ''),
        89790310: ('807c247c00', 'cmpb   $0x0,0x7c(%rsp)'),
        89790315: ('740c', 'je     0x55a1779'),
        89790317: ('4d39e7', 'cmp    %r12,%r15'),
        89790320: ('7544', 'jne    0x55a17b6'),
        89790322: ('31ed', 'xor    %ebp,%ebp'),
        89790324: ('e92a030000', 'jmp    0x55a1aa3'),
        89790329: ('4c89f8', 'mov    %r15,%rax'),
        89790332: ('48f7d8', 'neg    %rax'),
        89790335: ('0f803a010000', 'jo     0x55a18bf'),
        89790341: ('48b80100000000', 'movabs $0x8000000000000001,%rax'),
        89790348: ('000080', ''),
        89790351: ('4939c7', 'cmp    %rax,%r15'),
        89790354: ('0f8491050000', 'je     0x55a1d29'),
        89790360: ('4d85ff', 'test   %r15,%r15'),
        89790363: ('0f8488050000', 'je     0x55a1d29'),
        89790369: ('488bbc24400100', 'mov    0x140(%rsp),%rdi'),
        89790376: ('00', ''),
        89790377: ('49c1e703', 'shl    $0x3,%r15'),
        89790381: ('4b8d34bf', 'lea    (%r15,%r15,4),%rsi'),
        89790385: ('e9fc000000', 'jmp    0x55a18b2'),
        89790390: ('4c897c2420', 'mov    %r15,0x20(%rsp)'),
        89790395: ('660f1084244001', 'movupd 0x140(%rsp),%xmm0'),
        89790402: ('0000', ''),
        89790404: ('660f108c245001', 'movupd 0x150(%rsp),%xmm1'),
        89790411: ('0000', ''),
        89790413: ('0f109424600100', 'movups 0x160(%rsp),%xmm2'),
        89790420: ('00', ''),
        89790421: ('660f11442428', 'movupd %xmm0,0x28(%rsp)'),
        89790427: ('660f114c2438', 'movupd %xmm1,0x38(%rsp)'),
        89790433: ('0f11542448', 'movups %xmm2,0x48(%rsp)'),
        89790438: ('4c89742460', 'mov    %r14,0x60(%rsp)'),
        89790443: ('4939ef', 'cmp    %rbp,%r15'),
        89790446: ('0f852e010000', 'jne    0x55a1922'),
        89790452: ('488b742428', 'mov    0x28(%rsp),%rsi'),
        89790457: ('4885f6', 'test   %rsi,%rsi'),
        89790460: ('7425', 'je     0x55a1823'),
        89790462: ('488b542430', 'mov    0x30(%rsp),%rdx'),
        89790467: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        89790474: ('00', ''),
        89790475: ('488d4c2460', 'lea    0x60(%rsp),%rcx'),
        89790480: ('e8ebbf01fe', 'call   0x35bd800'),
        89790485: ('83bc2480000000', 'cmpl   $0x1,0x80(%rsp)'),
        89790492: ('01', ''),
        89790493: ('0f8505020000', 'jne    0x55a1a28'),
        89790499: ('31ed', 'xor    %ebp,%ebp'),
        89790501: ('488b4c2428', 'mov    0x28(%rsp),%rcx'),
        89790506: ('4885c9', 'test   %rcx,%rcx'),
        89790509: ('0f8426020000', 'je     0x55a1a59'),
        89790515: ('488b542430', 'mov    0x30(%rsp),%rdx'),
        89790520: ('488b442438', 'mov    0x38(%rsp),%rax'),
        89790525: ('48c78424880000', 'movq   $0x0,0x88(%rsp)'),
        89790532: ('0000000000', ''),
        89790537: ('48898c24900000', 'mov    %rcx,0x90(%rsp)'),
        89790544: ('00', ''),
        89790545: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        89790552: ('00', ''),
        89790553: ('48c78424a80000', 'movq   $0x0,0xa8(%rsp)'),
        89790560: ('0000000000', ''),
        89790565: ('48898c24b00000', 'mov    %rcx,0xb0(%rsp)'),
        89790572: ('00', ''),
        89790573: ('48899424b80000', 'mov    %rdx,0xb8(%rsp)'),
        89790580: ('00', ''),
        89790581: ('b901000000', 'mov    $0x1,%ecx'),
        89790586: ('e9de010000', 'jmp    0x55a1a5d'),
        89790591: ('4829f0', 'sub    %rsi,%rax'),
        89790594: ('4c8b38', 'mov    (%rax),%r15'),
        89790597: ('4c8dab80000000', 'lea    0x80(%rbx),%r13'),
        89790604: ('4584e4', 'test   %r12b,%r12b'),
        89790607: ('0f8441fcffff', 'je     0x55a14d6'),
        89790613: ('e941fbffff', 'jmp    0x55a13db'),
        89790618: ('4885c0', 'test   %rax,%rax'),
        89790621: ('0f8486040000', 'je     0x55a1d29'),
        89790627: ('488bbdb8000000', 'mov    0xb8(%rbp),%rdi'),
        89790634: ('48c1e003', 'shl    $0x3,%rax'),
        89790638: ('488d3480', 'lea    (%rax,%rax,4),%rsi'),
        89790642: ('31d2', 'xor    %edx,%edx'),
        89790644: ('ff15e6dbf300', 'call   *0xf3dbe6(%rip)'),
        89790650: ('e96a040000', 'jmp    0x55a1d29'),
        89790655: ('488b8c24400100', 'mov    0x140(%rsp),%rcx'),
        89790662: ('00', ''),
        89790663: ('4885c9', 'test   %rcx,%rcx'),
        89790666: ('0f8408010000', 'je     0x55a19d8'),
        89790672: ('488b9424480100', 'mov    0x148(%rsp),%rdx'),
        89790679: ('00', ''),
        89790680: ('488b8424500100', 'mov    0x150(%rsp),%rax'),
        89790687: ('00', ''),
        89790688: ('48c78424880000', 'movq   $0x0,0x88(%rsp)'),
        89790695: ('0000000000', ''),
        89790700: ('48898c24900000', 'mov    %rcx,0x90(%rsp)'),
        89790707: ('00', ''),
        89790708: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        89790715: ('00', ''),
        89790716: ('48c78424a80000', 'movq   $0x0,0xa8(%rsp)'),
        89790723: ('0000000000', ''),
        89790728: ('48898c24b00000', 'mov    %rcx,0xb0(%rsp)'),
        89790735: ('00', ''),
        89790736: ('48899424b80000', 'mov    %rdx,0xb8(%rsp)'),
        89790743: ('00', ''),
        89790744: ('b901000000', 'mov    $0x1,%ecx'),
        89790749: ('e9ba000000', 'jmp    0x55a19dc'),
        89790754: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        89790759: ('488d742460', 'lea    0x60(%rsp),%rsi'),
        89790764: ('e87f9efbfe', 'call   0x455b7b0'),
        89790769: ('31ed', 'xor    %ebp,%ebp'),
        89790771: ('a801', 'test   $0x1,%al'),
        89790773: ('7535', 'jne    0x55a196c'),
        89790775: ('483b542438', 'cmp    0x38(%rsp),%rdx'),
        89790780: ('732e', 'jae    0x55a196c'),
        89790782: ('4803542430', 'add    0x30(%rsp),%rdx'),
        89790787: ('31c0', 'xor    %eax,%eax'),
        89790789: ('4c39fa', 'cmp    %r15,%rdx'),
        89790792: ('490f43c7', 'cmovae %r15,%rax'),
        89790796: ('4829c2', 'sub    %rax,%rdx'),
        89790799: ('488d0492', 'lea    (%rdx,%rdx,4),%rax'),
        89790803: ('48c1e003', 'shl    $0x3,%rax'),
        89790807: ('4803442428', 'add    0x28(%rsp),%rax'),
        89790812: ('0fb64c240c', 'movzbl 0xc(%rsp),%ecx'),
        89790817: ('83e101', 'and    $0x1,%ecx'),
        89790820: ('c1e104', 'shl    $0x4,%ecx'),
        89790823: ('488b6c0108', 'mov    0x8(%rcx,%rax,1),%rbp'),
        89790828: ('4d85ff', 'test   %r15,%r15'),
        89790831: ('0f842e010000', 'je     0x55a1aa3'),
        89790837: ('488b7c2428', 'mov    0x28(%rsp),%rdi'),
        89790842: ('49c1e703', 'shl    $0x3,%r15'),
        89790846: ('4b8d34bf', 'lea    (%r15,%r15,4),%rsi'),
        89790850: ('31d2', 'xor    %edx,%edx'),
        89790852: ('ff1516dbf300', 'call   *0xf3db16(%rip)'),
        89790858: ('e914010000', 'jmp    0x55a1aa3'),
        89790863: ('31c9', 'xor    %ecx,%ecx'),
        89790865: ('31c0', 'xor    %eax,%eax'),
        89790867: ('48898c24800000', 'mov    %rcx,0x80(%rsp)'),
        89790874: ('00', ''),
        89790875: ('48898c24a00000', 'mov    %rcx,0xa0(%rsp)'),
        89790882: ('00', ''),
        89790883: ('48898424c00000', 'mov    %rax,0xc0(%rsp)'),
        89790890: ('00', ''),
        89790891: ('488d5c2420', 'lea    0x20(%rsp),%rbx'),
        89790896: ('4c8db424800000', 'lea    0x80(%rsp),%r14'),
        89790903: ('00', ''),
        89790904: ('0f1f8400000000', 'nopl   0x0(%rax,%rax,1)'),
        89790911: ('00', ''),
        89790912: ('4889df', 'mov    %rbx,%rdi'),
        89790915: ('4c89f6', 'mov    %r14,%rsi'),
        89790918: ('e805edc3ff', 'call   0x51e06d0'),
        89790923: ('48837c242000', 'cmpq   $0x0,0x20(%rsp)'),
        89790929: ('75ed', 'jne    0x55a19c0'),
        89790931: ('e951030000', 'jmp    0x55a1d29'),
        89790936: ('31c9', 'xor    %ecx,%ecx'),
        89790938: ('31c0', 'xor    %eax,%eax'),
        89790940: ('48898c24800000', 'mov    %rcx,0x80(%rsp)'),
        89790947: ('00', ''),
        89790948: ('48898c24a00000', 'mov    %rcx,0xa0(%rsp)'),
        89790955: ('00', ''),
        89790956: ('48898424c00000', 'mov    %rax,0xc0(%rsp)'),
        89790963: ('00', ''),
        89790964: ('488d5c2420', 'lea    0x20(%rsp),%rbx'),
        89790969: ('4c8db424800000', 'lea    0x80(%rsp),%r14'),
        89790976: ('00', ''),
        89790977: ('6666666666662e', 'data16 data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)'),
        89790984: ('0f1f8400000000', ''),
        89790991: ('00', ''),
        89790992: ('4889df', 'mov    %rbx,%rdi'),
        89790995: ('4c89f6', 'mov    %r14,%rsi'),
        89790998: ('e8b5ecc3ff', 'call   0x51e06d0'),
        89791003: ('48837c242000', 'cmpq   $0x0,0x20(%rsp)'),
        89791009: ('75ed', 'jne    0x55a1a10'),
        89791011: ('e901030000', 'jmp    0x55a1d29'),
        89791016: ('488b8424980000', 'mov    0x98(%rsp),%rax'),
        89791023: ('00', ''),
        89791024: ('48c1e005', 'shl    $0x5,%rax'),
        89791028: ('48038424880000', 'add    0x88(%rsp),%rax'),
        89791035: ('00', ''),
        89791036: ('0fb64c240c', 'movzbl 0xc(%rsp),%ecx'),
        89791041: ('83e101', 'and    $0x1,%ecx'),
        89791044: ('c1e104', 'shl    $0x4,%ecx'),
        89791047: ('488b2c01', 'mov    (%rcx,%rax,1),%rbp'),
        89791051: ('488b4c2428', 'mov    0x28(%rsp),%rcx'),
        89791056: ('4885c9', 'test   %rcx,%rcx'),
        89791059: ('0f85dafdffff', 'jne    0x55a1833'),
        89791065: ('31c9', 'xor    %ecx,%ecx'),
        89791067: ('31c0', 'xor    %eax,%eax'),
        89791069: ('48898c24800000', 'mov    %rcx,0x80(%rsp)'),
        89791076: ('00', ''),
        89791077: ('48898c24a00000', 'mov    %rcx,0xa0(%rsp)'),
        89791084: ('00', ''),
        89791085: ('48898424c00000', 'mov    %rax,0xc0(%rsp)'),
        89791092: ('00', ''),
        89791093: ('4c8d7c2460', 'lea    0x60(%rsp),%r15'),
        89791098: ('4c8dac24800000', 'lea    0x80(%rsp),%r13'),
        89791105: ('00', ''),
        89791106: ('66666666662e0f', 'data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)'),
        89791113: ('1f840000000000', ''),
        89791120: ('4c89ff', 'mov    %r15,%rdi'),
        89791123: ('4c89ee', 'mov    %r13,%rsi'),
        89791126: ('e835ecc3ff', 'call   0x51e06d0'),
        89791131: ('48837c246000', 'cmpq   $0x0,0x60(%rsp)'),
        89791137: ('75ed', 'jne    0x55a1a90'),
        89791139: ('488dbb70060000', 'lea    0x670(%rbx),%rdi'),
        89791146: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        89791151: ('8b4110', 'mov    0x10(%rcx),%eax'),
        89791154: ('89842490000000', 'mov    %eax,0x90(%rsp)'),
        89791161: ('0f1001', 'movups (%rcx),%xmm0'),
        89791164: ('0f298424800000', 'movaps %xmm0,0x80(%rsp)'),
        89791171: ('00', ''),
        89791172: ('488db424800000', 'lea    0x80(%rsp),%rsi'),
        89791179: ('00', ''),
        89791180: ('ff15c649f400', 'call   *0xf449c6(%rip)'),
        89791186: ('4989c7', 'mov    %rax,%r15'),
        89791189: ('4c89742420', 'mov    %r14,0x20(%rsp)'),
        89791194: ('4c8b20', 'mov    (%rax),%r12'),
        89791197: ('48b80000000000', 'movabs $0x8000000000000000,%rax'),
        89791204: ('000080', ''),
        89791207: ('4939c4', 'cmp    %rax,%r12'),
        89791210: ('752d', 'jne    0x55a1b19'),
        89791212: ('498b7708', 'mov    0x8(%r15),%rsi'),
        89791216: ('4885f6', 'test   %rsi,%rsi'),
        89791219: ('7420', 'je     0x55a1b15'),
        89791221: ('498b5710', 'mov    0x10(%r15),%rdx'),
        89791225: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        89791232: ('00', ''),
        89791233: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        89791238: ('e8f5bc01fe', 'call   0x35bd800'),
        89791243: ('83bc2480000000', 'cmpl   $0x1,0x80(%rsp)'),
        89791250: ('01', ''),
        89791251: ('753f', 'jne    0x55a1b54'),
        89791253: ('31c9', 'xor    %ecx,%ecx'),
        89791255: ('eb5e', 'jmp    0x55a1b77'),
        89791257: ('488d742420', 'lea    0x20(%rsp),%rsi'),
        89791262: ('4c89ff', 'mov    %r15,%rdi'),
        89791265: ('e88a9cfbfe', 'call   0x455b7b0'),
        89791270: ('31c9', 'xor    %ecx,%ecx'),
        89791272: ('a801', 'test   $0x1,%al'),
        89791274: ('754b', 'jne    0x55a1b77'),
        89791276: ('493b5718', 'cmp    0x18(%r15),%rdx'),
        89791280: ('7345', 'jae    0x55a1b77'),
        89791282: ('49035710', 'add    0x10(%r15),%rdx'),
        89791286: ('31c0', 'xor    %eax,%eax'),
        89791288: ('4c39e2', 'cmp    %r12,%rdx'),
        89791291: ('490f43c4', 'cmovae %r12,%rax'),
        89791295: ('4829c2', 'sub    %rax,%rdx'),
        89791298: ('498b4708', 'mov    0x8(%r15),%rax'),
        89791302: ('488d0c92', 'lea    (%rdx,%rdx,4),%rcx'),
        89791306: ('488d04c8', 'lea    (%rax,%rcx,8),%rax'),
        89791310: ('4883c008', 'add    $0x8,%rax'),
        89791314: ('eb14', 'jmp    0x55a1b68'),
        89791316: ('488b8424980000', 'mov    0x98(%rsp),%rax'),
        89791323: ('00', ''),
        89791324: ('48c1e005', 'shl    $0x5,%rax'),
        89791328: ('48038424880000', 'add    0x88(%rsp),%rax'),
        89791335: ('00', ''),
        89791336: ('0fb64c240c', 'movzbl 0xc(%rsp),%ecx'),
        89791341: ('83e101', 'and    $0x1,%ecx'),
        89791344: ('c1e104', 'shl    $0x4,%ecx'),
        89791347: ('488b0c08', 'mov    (%rax,%rcx,1),%rcx'),
        89791351: ('4889e8', 'mov    %rbp,%rax'),
        89791354: ('4829c8', 'sub    %rcx,%rax'),
        89791357: ('4829e9', 'sub    %rbp,%rcx'),
        89791360: ('480f42c8', 'cmovb  %rax,%rcx'),
        89791364: ('4531ff', 'xor    %r15d,%r15d'),
        89791367: ('488b442410', 'mov    0x10(%rsp),%rax'),
        89791372: ('4829c8', 'sub    %rcx,%rax'),
        89791375: ('4c0f43f8', 'cmovae %rax,%r15'),
        89791379: ('bf14000000', 'mov    $0x14,%edi'),
        89791384: ('ff15e2d8f300', 'call   *0xf3d8e2(%rip)'),
        89791390: ('4885c0', 'test   %rax,%rax'),
        89791393: ('0f8494010000', 'je     0x55a1d3b'),
        89791399: ('4989c5', 'mov    %rax,%r13'),
        89791402: ('488b4c2418', 'mov    0x18(%rsp),%rcx'),
        89791407: ('8b4110', 'mov    0x10(%rcx),%eax'),
        89791410: ('41894510', 'mov    %eax,0x10(%r13)'),
        89791414: ('660f1001', 'movupd (%rcx),%xmm0'),
        89791418: ('66410f114500', 'movupd %xmm0,0x0(%r13)'),
        89791424: ('48c78424800100', 'movq   $0x1,0x180(%rsp)'),
        89791431: ('0001000000', ''),
        89791436: ('4c89ac24880100', 'mov    %r13,0x188(%rsp)'),
        89791443: ('00', ''),
        89791444: ('48c78424900100', 'movq   $0x1,0x190(%rsp)'),
        89791451: ('0001000000', ''),
        89791456: ('8b4368', 'mov    0x68(%rbx),%eax'),
        89791459: ('89842478010000', 'mov    %eax,0x178(%rsp)'),
        89791466: ('488b4360', 'mov    0x60(%rbx),%rax'),
        89791470: ('48898424700100', 'mov    %rax,0x170(%rsp)'),
        89791477: ('00', ''),
        89791478: ('833b01', 'cmpl   $0x1,(%rbx)'),
        89791481: ('7528', 'jne    0x55a1c23'),
        89791483: ('488b4b08', 'mov    0x8(%rbx),%rcx'),
        89791487: ('488b5328', 'mov    0x28(%rbx),%rdx'),
        89791491: ('0fb6b30a170000', 'movzbl 0x170a(%rbx),%esi'),
        89791498: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        89791503: ('4531c0', 'xor    %r8d,%r8d'),
        89791506: ('e8e9bfc7fe', 'call   0x421dc00'),
        89791511: ('49bc0000000000', 'movabs $0x8000000000000000,%r12'),
        89791518: ('000080', ''),
        89791521: ('eb1a', 'jmp    0x55a1c3d'),
        89791523: ('660f57c0', 'xorpd  %xmm0,%xmm0'),
        89791527: ('660f29442430', 'movapd %xmm0,0x30(%rsp)'),
        89791533: ('660f29442420', 'movapd %xmm0,0x20(%rsp)'),
        89791539: ('49bc0000000000', 'movabs $0x8000000000000000,%r12'),
        89791546: ('000080', ''),
        89791549: ('488d9390000000', 'lea    0x90(%rbx),%rdx'),
        89791556: ('488d7c2460', 'lea    0x60(%rsp),%rdi'),
        89791561: ('4c89f6', 'mov    %r14,%rsi'),
        89791564: ('ff15fe33f400', 'call   *0xf433fe(%rip)'),
        89791570: ('4c3bb3b8000000', 'cmp    0xb8(%rbx),%r14'),
        89791577: ('0f83ec000000', 'jae    0x55a1d4b'),
        89791583: ('488b83b0000000', 'mov    0xb0(%rbx),%rax'),
        89791590: ('4881c3c0070000', 'add    $0x7c0,%rbx'),
        89791597: ('66490f6ec7', 'movq   %r15,%xmm0'),
        89791602: ('f30f7e4c2410', 'movq   0x10(%rsp),%xmm1'),
        89791608: ('660f6cc8', 'punpcklqdq %xmm0,%xmm1'),
        89791612: ('660f6f050c4beb', 'movdqa -0x514b4f4(%rip),%xmm0'),
        89791619: ('fa', ''),
        89791620: ('660fdbc1', 'pand   %xmm1,%xmm0'),
        89791624: ('660feb053031eb', 'por    -0x514ced0(%rip),%xmm0'),
        89791631: ('fa', ''),
        89791632: ('4969ce58010000', 'imul   $0x158,%r14,%rcx'),
        89791639: ('660f73d120', 'psrlq  $0x20,%xmm1'),
        89791644: ('660feb0d8c03eb', 'por    -0x514fc74(%rip),%xmm1'),
        89791651: ('fa', ''),
        89791652: ('0fb6440849', 'movzbl 0x49(%rax,%rcx,1),%eax'),
        89791657: ('660f5c0d8f03eb', 'subpd  -0x514fc71(%rip),%xmm1'),
        89791664: ('fa', ''),
        89791665: ('660f58c8', 'addpd  %xmm0,%xmm1'),
        89791669: ('488d0dac8e22fb', 'lea    -0x4dd7154(%rip),%rcx'),
        89791676: ('488b542470', 'mov    0x70(%rsp),%rdx'),
        89791681: ('48899424980000', 'mov    %rdx,0x98(%rsp)'),
        89791688: ('00', ''),
        89791689: ('0f10442460', 'movups 0x60(%rsp),%xmm0'),
        89791694: ('0f118424880000', 'movups %xmm0,0x88(%rsp)'),
        89791701: ('00', ''),
        89791702: ('8b54240c', 'mov    0xc(%rsp),%edx'),
        89791706: ('889424b0000000', 'mov    %dl,0xb0(%rsp)'),
        89791713: ('f20f1004c1', 'movsd  (%rcx,%rax,8),%xmm0'),
        89791718: ('660f14c0', 'unpcklpd %xmm0,%xmm0'),
        89791722: ('660f5ec8', 'divpd  %xmm0,%xmm1'),
        89791726: ('660f118c24a000', 'movupd %xmm1,0xa0(%rsp)'),
        89791733: ('0000', ''),
        89791735: ('4983c418', 'add    $0x18,%r12'),
        89791739: ('4c89a424800000', 'mov    %r12,0x80(%rsp)'),
        89791746: ('00', ''),
        89791747: ('488db424800100', 'lea    0x180(%rsp),%rsi'),
        89791754: ('00', ''),
        89791755: ('488d9424700100', 'lea    0x170(%rsp),%rdx'),
        89791762: ('00', ''),
        89791763: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        89791768: ('4c8d8424800000', 'lea    0x80(%rsp),%r8'),
        89791775: ('00', ''),
        89791776: ('4889df', 'mov    %rbx,%rdi'),
        89791779: ('ff15ef9ef400', 'call   *0xf49eef(%rip)'),
        89791785: ('4881c498010000', 'add    $0x198,%rsp'),
        89791792: ('5b', 'pop    %rbx'),
        89791793: ('415c', 'pop    %r12'),
        89791795: ('415d', 'pop    %r13'),
        89791797: ('415e', 'pop    %r14'),
        89791799: ('415f', 'pop    %r15'),
        89791801: ('5d', 'pop    %rbp'),
        89791802: ('c3', 'ret'),
        89791803: ('bf01000000', 'mov    $0x1,%edi'),
        89791808: ('be14000000', 'mov    $0x14,%esi'),
        89791813: ('ff1545d7f300', 'call   *0xf3d745(%rip)'),
        89791819: ('488d3d864bed00', 'lea    0xed4b86(%rip),%rdi'),
        89791826: ('ff15d8daf300', 'call   *0xf3dad8(%rip)'),
        89791832: ('0f0b', 'ud2'),
        89791834: ('4889c3', 'mov    %rax,%rbx'),
        89791837: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        89791842: ('e849500900', 'call   0x5636db0'),
        89791847: ('eb6f', 'jmp    0x55a1dd8'),
        89791849: ('ff1551d7f300', 'call   *0xf3d751(%rip)'),
        89791855: ('4889c3', 'mov    %rax,%rbx'),
        89791858: ('eb54', 'jmp    0x55a1dc8'),
        89791860: ('4889c3', 'mov    %rax,%rbx'),
        89791863: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        89791868: ('e84fa513fe', 'call   0x36dc2d0'),
        89791873: ('eb55', 'jmp    0x55a1dd8'),
        89791875: ('ff1537d7f300', 'call   *0xf3d737(%rip)'),
        89791881: ('4889c3', 'mov    %rax,%rbx'),
        89791884: ('488dbc24380100', 'lea    0x138(%rsp),%rdi'),
        89791891: ('00', ''),
        89791892: ('e887c50900', 'call   0x563e320'),
        89791897: ('eb3d', 'jmp    0x55a1dd8'),
        89791899: ('4889c3', 'mov    %rax,%rbx'),
        89791902: ('4889ef', 'mov    %rbp,%rdi'),
        89791905: ('e88a5c0900', 'call   0x5637a30'),
        89791910: ('eb30', 'jmp    0x55a1dd8'),
        89791912: ('ff1512d7f300', 'call   *0xf3d712(%rip)'),
        89791918: ('4889c3', 'mov    %rax,%rbx'),
        89791921: ('488b742460', 'mov    0x60(%rsp),%rsi'),
        89791926: ('4885f6', 'test   %rsi,%rsi'),
        89791929: ('740d', 'je     0x55a1dc8'),
        89791931: ('488b7c2468', 'mov    0x68(%rsp),%rdi'),
        89791936: ('31d2', 'xor    %edx,%edx'),
        89791938: ('ff15d8d6f300', 'call   *0xf3d6d8(%rip)'),
        89791944: ('be14000000', 'mov    $0x14,%esi'),
        89791949: ('4c89ef', 'mov    %r13,%rdi'),
        89791952: ('31d2', 'xor    %edx,%edx'),
        89791954: ('ff15c8d6f300', 'call   *0xf3d6c8(%rip)'),
        89791960: ('4889df', 'mov    %rbx,%rdi'),
        89791963: ('e870ece400', 'call   0x63f0a50'),
    },
    'ca': {
        46540176: ('55', 'push   %rbp'),
        46540177: ('4157', 'push   %r15'),
        46540179: ('4156', 'push   %r14'),
        46540181: ('4155', 'push   %r13'),
        46540183: ('4154', 'push   %r12'),
        46540185: ('53', 'push   %rbx'),
        46540186: ('4881ecc8020000', 'sub    $0x2c8,%rsp'),
        46540193: ('4889f0', 'mov    %rsi,%rax'),
        46540196: ('488b0f', 'mov    (%rdi),%rcx'),
        46540199: ('4c8b4708', 'mov    0x8(%rdi),%r8'),
        46540203: ('488b5710', 'mov    0x10(%rdi),%rdx'),
        46540207: ('488b1a', 'mov    (%rdx),%rbx'),
        46540210: ('488b5718', 'mov    0x18(%rdi),%rdx'),
        46540214: ('0fb612', 'movzbl (%rdx),%edx'),
        46540217: ('488b6f20', 'mov    0x20(%rdi),%rbp'),
        46540221: ('4c8b7728', 'mov    0x28(%rdi),%r14'),
        46540225: ('488db170060000', 'lea    0x670(%rcx),%rsi'),
        46540232: ('89d7', 'mov    %edx,%edi'),
        46540234: ('4080f703', 'xor    $0x3,%dil'),
        46540238: ('00d2', 'add    %dl,%dl'),
        46540240: ('80f202', 'xor    $0x2,%dl'),
        46540243: ('4c8d5160', 'lea    0x60(%rcx),%r10'),
        46540247: ('4883e980', 'sub    $0xffffffffffffff80,%rcx'),
        46540251: ('49bc0100000000', 'movabs $0x8000000000000001,%r12'),
        46540258: ('000080', ''),
        46540261: ('4989e9', 'mov    %rbp,%r9'),
        46540264: ('4c396500', 'cmp    %r12,0x0(%rbp)'),
        46540268: ('7504', 'jne    0x2c625f2'),
        46540270: ('4c8b4d08', 'mov    0x8(%rbp),%r9'),
        46540274: ('458b5a08', 'mov    0x8(%r10),%r11d'),
        46540278: ('44895c2468', 'mov    %r11d,0x68(%rsp)'),
        46540283: ('4d8b12', 'mov    (%r10),%r10'),
        46540286: ('4c89542460', 'mov    %r10,0x60(%rsp)'),
        46540291: ('410f1000', 'movups (%r8),%xmm0'),
        46540295: ('0f1144246c', 'movups %xmm0,0x6c(%rsp)'),
        46540300: ('458b4010', 'mov    0x10(%r8),%r8d'),
        46540304: ('448944247c', 'mov    %r8d,0x7c(%rsp)'),
        46540309: ('48895c2450', 'mov    %rbx,0x50(%rsp)'),
        46540314: ('4889442430', 'mov    %rax,0x30(%rsp)'),
        46540319: ('48c74424200000', 'movq   $0x0,0x20(%rsp)'),
        46540326: ('0000', ''),
        46540328: ('88942480000000', 'mov    %dl,0x80(%rsp)'),
        46540335: ('4088bc24810000', 'mov    %dil,0x81(%rsp)'),
        46540342: ('00', ''),
        46540343: ('48894c2440', 'mov    %rcx,0x40(%rsp)'),
        46540348: ('4c89742448', 'mov    %r14,0x48(%rsp)'),
        46540353: ('4c894c2458', 'mov    %r9,0x58(%rsp)'),
        46540358: ('488dbc24000100', 'lea    0x100(%rsp),%rdi'),
        46540365: ('00', ''),
        46540366: ('488d542420', 'lea    0x20(%rsp),%rdx'),
        46540371: ('e818ffafff', 'call   0x2762570'),
        46540376: ('4c8bbc24000100', 'mov    0x100(%rsp),%r15'),
        46540383: ('00', ''),
        46540384: ('4983ff03', 'cmp    $0x3,%r15'),
        46540388: ('741e', 'je     0x2c62684'),
        46540390: ('488db424080100', 'lea    0x108(%rsp),%rsi'),
        46540397: ('00', ''),
        46540398: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        46540403: ('bae0000000', 'mov    $0xe0,%edx'),
        46540408: ('ff158ace8703', 'call   *0x387ce8a(%rip)'),
        46540414: ('4183ff02', 'cmp    $0x2,%r15d'),
        46540418: ('7507', 'jne    0x2c6268b'),
        46540420: ('31c0', 'xor    %eax,%eax'),
        46540422: ('e946010000', 'jmp    0x2c627d1'),
        46540427: ('488b8424080200', 'mov    0x208(%rsp),%rax'),
        46540434: ('00', ''),
        46540435: ('48890424', 'mov    %rax,(%rsp)'),
        46540439: ('4c89bc24180200', 'mov    %r15,0x218(%rsp)'),
        46540446: ('00', ''),
        46540447: ('488dbc24200200', 'lea    0x220(%rsp),%rdi'),
        46540454: ('00', ''),
        46540455: ('4c8d7c2420', 'lea    0x20(%rsp),%r15'),
        46540460: ('baa8000000', 'mov    $0xa8,%edx'),
        46540465: ('4c89fe', 'mov    %r15,%rsi'),
        46540468: ('ff154ece8703', 'call   *0x387ce4e(%rip)'),
        46540474: ('488b4500', 'mov    0x0(%rbp),%rax'),
        46540478: ('4889c1', 'mov    %rax,%rcx'),
        46540481: ('48f7d9', 'neg    %rcx'),
        46540484: ('702b', 'jo     0x2c626f1'),
        46540486: ('4c39e0', 'cmp    %r12,%rax'),
        46540489: ('0f84b4000000', 'je     0x2c62783'),
        46540495: ('4885c0', 'test   %rax,%rax'),
        46540498: ('0f84ab000000', 'je     0x2c62783'),
        46540504: ('488b7d08', 'mov    0x8(%rbp),%rdi'),
        46540508: ('48c1e003', 'shl    $0x3,%rax'),
        46540512: ('488d3480', 'lea    (%rax,%rax,4),%rsi'),
        46540516: ('31d2', 'xor    %edx,%edx'),
        46540518: ('ff15b4cd8703', 'call   *0x387cdb4(%rip)'),
        46540524: ('e992000000', 'jmp    0x2c62783'),
        46540529: ('488b4d08', 'mov    0x8(%rbp),%rcx'),
        46540533: ('4885c9', 'test   %rcx,%rcx'),
        46540536: ('7447', 'je     0x2c62741'),
        46540538: ('488b5510', 'mov    0x10(%rbp),%rdx'),
        46540542: ('488b4518', 'mov    0x18(%rbp),%rax'),
        46540546: ('48c78424080100', 'movq   $0x0,0x108(%rsp)'),
        46540553: ('0000000000', ''),
        46540558: ('48898c24100100', 'mov    %rcx,0x110(%rsp)'),
        46540565: ('00', ''),
        46540566: ('48899424180100', 'mov    %rdx,0x118(%rsp)'),
        46540573: ('00', ''),
        46540574: ('48c78424280100', 'movq   $0x0,0x128(%rsp)'),
        46540581: ('0000000000', ''),
        46540586: ('48898c24300100', 'mov    %rcx,0x130(%rsp)'),
        46540593: ('00', ''),
        46540594: ('48899424380100', 'mov    %rdx,0x138(%rsp)'),
        46540601: ('00', ''),
        46540602: ('b901000000', 'mov    $0x1,%ecx'),
        46540607: ('eb04', 'jmp    0x2c62745'),
        46540609: ('31c9', 'xor    %ecx,%ecx'),
        46540611: ('31c0', 'xor    %eax,%eax'),
        46540613: ('48898c24000100', 'mov    %rcx,0x100(%rsp)'),
        46540620: ('00', ''),
        46540621: ('48898c24200100', 'mov    %rcx,0x120(%rsp)'),
        46540628: ('00', ''),
        46540629: ('48898424400100', 'mov    %rax,0x140(%rsp)'),
        46540636: ('00', ''),
        46540637: ('4c8d642408', 'lea    0x8(%rsp),%r12'),
        46540642: ('4c8dac24000100', 'lea    0x100(%rsp),%r13'),
        46540649: ('00', ''),
        46540650: ('660f1f440000', 'nopw   0x0(%rax,%rax,1)'),
        46540656: ('4c89e7', 'mov    %r12,%rdi'),
        46540659: ('4c89ee', 'mov    %r13,%rsi'),
        46540662: ('e825287eff', 'call   0x2444fa0'),
        46540667: ('48837c240800', 'cmpq   $0x0,0x8(%rsp)'),
        46540673: ('75ed', 'jne    0x2c62770'),
        46540675: ('498b87d8000000', 'mov    0xd8(%r15),%rax'),
        46540682: ('48894530', 'mov    %rax,0x30(%rbp)'),
        46540686: ('410f1087a80000', 'movups 0xa8(%r15),%xmm0'),
        46540693: ('00', ''),
        46540694: ('410f108fb80000', 'movups 0xb8(%r15),%xmm1'),
        46540701: ('00', ''),
        46540702: ('410f1097c80000', 'movups 0xc8(%r15),%xmm2'),
        46540709: ('00', ''),
        46540710: ('0f115520', 'movups %xmm2,0x20(%rbp)'),
        46540714: ('0f114d10', 'movups %xmm1,0x10(%rbp)'),
        46540718: ('0f114500', 'movups %xmm0,0x0(%rbp)'),
        46540722: ('488dbc24000100', 'lea    0x100(%rsp),%rdi'),
        46540729: ('00', ''),
        46540730: ('488d8c24180200', 'lea    0x218(%rsp),%rcx'),
        46540737: ('00', ''),
        46540738: ('4c89f6', 'mov    %r14,%rsi'),
        46540741: ('4889da', 'mov    %rbx,%rdx'),
        46540744: ('e833111600', 'call   0x2dc3900'),
        46540749: ('488b0424', 'mov    (%rsp),%rax'),
        46540753: ('4881c4c8020000', 'add    $0x2c8,%rsp'),
        46540760: ('5b', 'pop    %rbx'),
        46540761: ('415c', 'pop    %r12'),
        46540763: ('415d', 'pop    %r13'),
        46540765: ('415e', 'pop    %r14'),
        46540767: ('415f', 'pop    %r15'),
        46540769: ('5d', 'pop    %rbp'),
        46540770: ('c3', 'ret'),
        46540771: ('498b8fd8000000', 'mov    0xd8(%r15),%rcx'),
        46540778: ('48894d30', 'mov    %rcx,0x30(%rbp)'),
        46540782: ('410f1087a80000', 'movups 0xa8(%r15),%xmm0'),
        46540789: ('00', ''),
        46540790: ('410f108fb80000', 'movups 0xb8(%r15),%xmm1'),
        46540797: ('00', ''),
        46540798: ('410f1097c80000', 'movups 0xc8(%r15),%xmm2'),
        46540805: ('00', ''),
        46540806: ('0f115520', 'movups %xmm2,0x20(%rbp)'),
        46540810: ('0f114d10', 'movups %xmm1,0x10(%rbp)'),
        46540814: ('0f114500', 'movups %xmm0,0x0(%rbp)'),
        46540818: ('4889c7', 'mov    %rax,%rdi'),
        46540821: ('e836e27803', 'call   0x63f0a50'),
    },
    'cb2': {
        57283376: ('55', 'push   %rbp'),
        57283377: ('4157', 'push   %r15'),
        57283379: ('4156', 'push   %r14'),
        57283381: ('4155', 'push   %r13'),
        57283383: ('4154', 'push   %r12'),
        57283385: ('53', 'push   %rbx'),
        57283386: ('4881ec78020000', 'sub    $0x278,%rsp'),
        57283393: ('4889cb', 'mov    %rcx,%rbx'),
        57283396: ('4889542478', 'mov    %rdx,0x78(%rsp)'),
        57283401: ('4989f7', 'mov    %rsi,%r15'),
        57283404: ('4889fe', 'mov    %rdi,%rsi'),
        57283407: ('488dbc24980100', 'lea    0x198(%rsp),%rdi'),
        57283414: ('00', ''),
        57283415: ('4c89fa', 'mov    %r15,%rdx'),
        57283418: ('e861576200', 'call   0x3cc6ac0'),
        57283423: ('83bc2498010000', 'cmpl   $0x1,0x198(%rsp)'),
        57283430: ('01', ''),
        57283431: ('0f85a4000000', 'jne    0x36a1411'),
        57283437: ('4c8b9c24a00100', 'mov    0x1a0(%rsp),%r11'),
        57283444: ('00', ''),
        57283445: ('488bb424a80100', 'mov    0x1a8(%rsp),%rsi'),
        57283452: ('00', ''),
        57283453: ('488b8c24b00100', 'mov    0x1b0(%rsp),%rcx'),
        57283460: ('00', ''),
        57283461: ('488b4368', 'mov    0x68(%rbx),%rax'),
        57283465: ('4889442410', 'mov    %rax,0x10(%rsp)'),
        57283470: ('488b4370', 'mov    0x70(%rbx),%rax'),
        57283474: ('4889442458', 'mov    %rax,0x58(%rsp)'),
        57283479: ('488b03', 'mov    (%rbx),%rax'),
        57283482: ('4889442470', 'mov    %rax,0x70(%rsp)'),
        57283487: ('488b4328', 'mov    0x28(%rbx),%rax'),
        57283491: ('4889442408', 'mov    %rax,0x8(%rsp)'),
        57283496: ('488b4330', 'mov    0x30(%rbx),%rax'),
        57283500: ('4889442460', 'mov    %rax,0x60(%rsp)'),
        57283505: ('488b4338', 'mov    0x38(%rbx),%rax'),
        57283509: ('4889442418', 'mov    %rax,0x18(%rsp)'),
        57283514: ('488b4340', 'mov    0x40(%rbx),%rax'),
        57283518: ('4889442468', 'mov    %rax,0x68(%rsp)'),
        57283523: ('4c8b6b48', 'mov    0x48(%rbx),%r13'),
        57283527: ('488b6b50', 'mov    0x50(%rbx),%rbp'),
        57283531: ('4c8b6358', 'mov    0x58(%rbx),%r12'),
        57283535: ('4c8b7360', 'mov    0x60(%rbx),%r14'),
        57283539: ('4c8b5378', 'mov    0x78(%rbx),%r10'),
        57283543: ('4c8b8b80000000', 'mov    0x80(%rbx),%r9'),
        57283550: ('4c8b8388000000', 'mov    0x88(%rbx),%r8'),
        57283557: ('488bbb90000000', 'mov    0x90(%rbx),%rdi'),
        57283564: ('4d85db', 'test   %r11,%r11'),
        57283567: ('48894c2450', 'mov    %rcx,0x50(%rsp)'),
        57283572: ('4889b424c80000', 'mov    %rsi,0xc8(%rsp)'),
        57283579: ('00', ''),
        57283580: ('0f8494000000', 'je     0x36a1496'),
        57283586: ('4869c1b0000000', 'imul   $0xb0,%rcx,%rax'),
        57283593: ('4c01d8', 'add    %r11,%rax'),
        57283596: ('e9b7000000', 'jmp    0x36a14c8'),
        57283601: ('4c8b4b68', 'mov    0x68(%rbx),%r9'),
        57283605: ('4d85c9', 'test   %r9,%r9'),
        57283608: ('0f849e030000', 'je     0x36a17bc'),
        57283614: ('488b8398000000', 'mov    0x98(%rbx),%rax'),
        57283621: ('4889442418', 'mov    %rax,0x18(%rsp)'),
        57283626: ('488b4378', 'mov    0x78(%rbx),%rax'),
        57283630: ('4c8b9b88000000', 'mov    0x88(%rbx),%r11'),
        57283637: ('488b8b90000000', 'mov    0x90(%rbx),%rcx'),
        57283644: ('4c8b13', 'mov    (%rbx),%r10'),
        57283647: ('4c8b7328', 'mov    0x28(%rbx),%r14'),
        57283651: ('488b7330', 'mov    0x30(%rbx),%rsi'),
        57283655: ('4c8b6b38', 'mov    0x38(%rbx),%r13'),
        57283659: ('488b5340', 'mov    0x40(%rbx),%rdx'),
        57283663: ('488b6b48', 'mov    0x48(%rbx),%rbp'),
        57283667: ('4c8b4350', 'mov    0x50(%rbx),%r8'),
        57283671: ('4c8b6358', 'mov    0x58(%rbx),%r12'),
        57283675: ('488b7b60', 'mov    0x60(%rbx),%rdi'),
        57283679: ('4183f902', 'cmp    $0x2,%r9d'),
        57283683: ('0f85d0010000', 'jne    0x36a1639'),
        57283689: ('83f801', 'cmp    $0x1,%eax'),
        57283692: ('0f854a030000', 'jne    0x36a17bc'),
        57283698: ('488b4370', 'mov    0x70(%rbx),%rax'),
        57283702: ('4889442410', 'mov    %rax,0x10(%rsp)'),
        57283707: ('b801000000', 'mov    $0x1,%eax'),
        57283712: ('4889442408', 'mov    %rax,0x8(%rsp)'),
        57283717: ('4531c9', 'xor    %r9d,%r9d'),
        57283720: ('4d85db', 'test   %r11,%r11'),
        57283723: ('0f8527050000', 'jne    0x36a19b8'),
        57283729: ('e926030000', 'jmp    0x36a17bc'),
        57283734: ('483b4e18', 'cmp    0x18(%rsi),%rcx'),
        57283738: ('0f83fb060000', 'jae    0x36a1b9b'),
        57283744: ('488b4610', 'mov    0x10(%rsi),%rax'),
        57283748: ('4801c8', 'add    %rcx,%rax'),
        57283751: ('488b0e', 'mov    (%rsi),%rcx'),
        57283754: ('31d2', 'xor    %edx,%edx'),
        57283756: ('4839c8', 'cmp    %rcx,%rax'),
        57283759: ('480f43d1', 'cmovae %rcx,%rdx'),
        57283763: ('488b4e08', 'mov    0x8(%rsi),%rcx'),
        57283767: ('4829d0', 'sub    %rdx,%rax'),
        57283770: ('4869c0b8000000', 'imul   $0xb8,%rax,%rax'),
        57283777: ('4801c8', 'add    %rcx,%rax'),
        57283780: ('4883c008', 'add    $0x8,%rax'),
        57283784: ('4883c308', 'add    $0x8,%rbx'),
        57283788: ('488b4838', 'mov    0x38(%rax),%rcx'),
        57283792: ('0f104050', 'movups 0x50(%rax),%xmm0'),
        57283796: ('0f298424900000', 'movaps %xmm0,0x90(%rsp)'),
        57283803: ('00', ''),
        57283804: ('0f104040', 'movups 0x40(%rax),%xmm0'),
        57283808: ('0f298424800000', 'movaps %xmm0,0x80(%rsp)'),
        57283815: ('00', ''),
        57283816: ('0f104060', 'movups 0x60(%rax),%xmm0'),
        57283820: ('0f104870', 'movups 0x70(%rax),%xmm1'),
        57283824: ('0f298424a00000', 'movaps %xmm0,0xa0(%rsp)'),
        57283831: ('00', ''),
        57283832: ('0f298c24b00000', 'movaps %xmm1,0xb0(%rsp)'),
        57283839: ('00', ''),
        57283840: ('0f104018', 'movups 0x18(%rax),%xmm0'),
        57283844: ('0f104828', 'movups 0x28(%rax),%xmm1'),
        57283848: ('0f109080000000', 'movups 0x80(%rax),%xmm2'),
        57283855: ('0f109890000000', 'movups 0x90(%rax),%xmm3'),
        57283862: ('0f299c24700100', 'movaps %xmm3,0x170(%rsp)'),
        57283869: ('00', ''),
        57283870: ('0f299424600100', 'movaps %xmm2,0x160(%rsp)'),
        57283877: ('00', ''),
        57283878: ('488b5010', 'mov    0x10(%rax),%rdx'),
        57283882: ('0f1010', 'movups (%rax),%xmm2'),
        57283885: ('8bb0a8000000', 'mov    0xa8(%rax),%esi'),
        57283891: ('89b42488010000', 'mov    %esi,0x188(%rsp)'),
        57283898: ('488b80a0000000', 'mov    0xa0(%rax),%rax'),
        57283905: ('48898424800100', 'mov    %rax,0x180(%rsp)'),
        57283912: ('00', ''),
        57283913: ('0f118424f80000', 'movups %xmm0,0xf8(%rsp)'),
        57283920: ('00', ''),
        57283921: ('0f118c24080100', 'movups %xmm1,0x108(%rsp)'),
        57283928: ('00', ''),
        57283929: ('48898c24180100', 'mov    %rcx,0x118(%rsp)'),
        57283936: ('00', ''),
        57283937: ('0f288424800000', 'movaps 0x80(%rsp),%xmm0'),
        57283944: ('00', ''),
        57283945: ('0f288c24900000', 'movaps 0x90(%rsp),%xmm1'),
        57283952: ('00', ''),
        57283953: ('0f289c24a00000', 'movaps 0xa0(%rsp),%xmm3'),
        57283960: ('00', ''),
        57283961: ('0f28a424b00000', 'movaps 0xb0(%rsp),%xmm4'),
        57283968: ('00', ''),
        57283969: ('0f29a424500100', 'movaps %xmm4,0x150(%rsp)'),
        57283976: ('00', ''),
        57283977: ('0f299c24400100', 'movaps %xmm3,0x140(%rsp)'),
        57283984: ('00', ''),
        57283985: ('0f298c24300100', 'movaps %xmm1,0x130(%rsp)'),
        57283992: ('00', ''),
        57283993: ('0f298424200100', 'movaps %xmm0,0x120(%rsp)'),
        57284000: ('00', ''),
        57284001: ('48899424f00000', 'mov    %rdx,0xf0(%rsp)'),
        57284008: ('00', ''),
        57284009: ('0f299424e00000', 'movaps %xmm2,0xe0(%rsp)'),
        57284016: ('00', ''),
        57284017: ('48837c247001', 'cmpq   $0x1,0x70(%rsp)'),
        57284023: ('7516', 'jne    0x36a15cf'),
        57284025: ('488d8424600100', 'lea    0x160(%rsp),%rax'),
        57284032: ('00', ''),
        57284033: ('0f1003', 'movups (%rbx),%xmm0'),
        57284036: ('0f104b10', 'movups 0x10(%rbx),%xmm1'),
        57284040: ('0f114810', 'movups %xmm1,0x10(%rax)'),
        57284044: ('0f1100', 'movups %xmm0,(%rax)'),
        57284047: ('488b442410', 'mov    0x10(%rsp),%rax'),
        57284052: ('4885c0', 'test   %rax,%rax'),
        57284055: ('7415', 'je     0x36a15ee'),
        57284057: ('83f801', 'cmp    $0x1,%eax'),
        57284060: ('0f858a000000', 'jne    0x36a166c'),
        57284066: ('48c78424e00000', 'movq   $0x0,0xe0(%rsp)'),
        57284073: ('0000000000', ''),
        57284078: ('48837c240801', 'cmpq   $0x1,0x8(%rsp)'),
        57284084: ('0f8497000000', 'je     0x36a1691'),
        57284090: ('48837c241801', 'cmpq   $0x1,0x18(%rsp)'),
        57284096: ('0f84a4000000', 'je     0x36a16aa'),
        57284102: ('4983fd01', 'cmp    $0x1,%r13'),
        57284106: ('0f84b1000000', 'je     0x36a16c1'),
        57284112: ('4983fc01', 'cmp    $0x1,%r12'),
        57284116: ('0f84b9000000', 'je     0x36a16d3'),
        57284122: ('4d85d2', 'test   %r10,%r10'),
        57284125: ('0f85c1000000', 'jne    0x36a16e4'),
        57284131: ('4c896c2448', 'mov    %r13,0x48(%rsp)'),
        57284136: ('4d89dd', 'mov    %r11,%r13'),
        57284139: ('4d85c0', 'test   %r8,%r8'),
        57284142: ('0f85d2000000', 'jne    0x36a1706'),
        57284148: ('e9e2000000', 'jmp    0x36a171b'),
        57284153: ('4c8b8b80000000', 'mov    0x80(%rbx),%r9'),
        57284160: ('4885c0', 'test   %rax,%rax'),
        57284163: ('0f8473010000', 'je     0x36a17bc'),
        57284169: ('83f801', 'cmp    $0x1,%eax'),
        57284172: ('0f8554030000', 'jne    0x36a19a6'),
        57284178: ('48c74424080000', 'movq   $0x0,0x8(%rsp)'),
        57284185: ('0000', ''),
        57284187: ('4531c9', 'xor    %r9d,%r9d'),
        57284190: ('4d85db', 'test   %r11,%r11'),
        57284193: ('0f8551030000', 'jne    0x36a19b8'),
        57284199: ('e950010000', 'jmp    0x36a17bc'),
        57284204: ('48c78424e00000', 'movq   $0x1,0xe0(%rsp)'),
        57284211: ('0001000000', ''),
        57284216: ('488b442458', 'mov    0x58(%rsp),%rax'),
        57284221: ('48898424e80000', 'mov    %rax,0xe8(%rsp)'),
        57284228: ('00', ''),
        57284229: ('48837c240801', 'cmpq   $0x1,0x8(%rsp)'),
        57284235: ('0f8569ffffff', 'jne    0x36a15fa'),
        57284241: ('488b442460', 'mov    0x60(%rsp),%rax'),
        57284246: ('48898424280100', 'mov    %rax,0x128(%rsp)'),
        57284253: ('00', ''),
        57284254: ('48837c241801', 'cmpq   $0x1,0x18(%rsp)'),
        57284260: ('0f855cffffff', 'jne    0x36a1606'),
        57284266: ('488b442468', 'mov    0x68(%rsp),%rax'),
        57284271: ('48898424480100', 'mov    %rax,0x148(%rsp)'),
        57284278: ('00', ''),
        57284279: ('4983fd01', 'cmp    $0x1,%r13'),
        57284283: ('0f854fffffff', 'jne    0x36a1610'),
        57284289: ('4889ac24300100', 'mov    %rbp,0x130(%rsp)'),
        57284296: ('00', ''),
        57284297: ('4983fc01', 'cmp    $0x1,%r12'),
        57284301: ('0f8547ffffff', 'jne    0x36a161a'),
        57284307: ('4c89b424500100', 'mov    %r14,0x150(%rsp)'),
        57284314: ('00', ''),
        57284315: ('4d85d2', 'test   %r10,%r10'),
        57284318: ('0f843fffffff', 'je     0x36a1623'),
        57284324: ('4183fa01', 'cmp    $0x1,%r10d'),
        57284328: ('7504', 'jne    0x36a16ee'),
        57284330: ('31c0', 'xor    %eax,%eax'),
        57284332: ('eb03', 'jmp    0x36a16f1'),
        57284334: ('4c89c8', 'mov    %r9,%rax'),
        57284337: ('48898424100100', 'mov    %rax,0x110(%rsp)'),
        57284344: ('00', ''),
        57284345: ('4c896c2448', 'mov    %r13,0x48(%rsp)'),
        57284350: ('4d89dd', 'mov    %r11,%r13'),
        57284353: ('4d85c0', 'test   %r8,%r8'),
        57284356: ('7415', 'je     0x36a171b'),
        57284358: ('4183f801', 'cmp    $0x1,%r8d'),
        57284362: ('7504', 'jne    0x36a1710'),
        57284364: ('31c0', 'xor    %eax,%eax'),
        57284366: ('eb03', 'jmp    0x36a1713'),
        57284368: ('4889f8', 'mov    %rdi,%rax'),
        57284371: ('48898424180100', 'mov    %rax,0x118(%rsp)'),
        57284378: ('00', ''),
        57284379: ('4889ac24d00000', 'mov    %rbp,0xd0(%rsp)'),
        57284386: ('00', ''),
        57284387: ('4c89a424d80000', 'mov    %r12,0xd8(%rsp)'),
        57284394: ('00', ''),
        57284395: ('4c89742438', 'mov    %r14,0x38(%rsp)'),
        57284400: ('4c89542440', 'mov    %r10,0x40(%rsp)'),
        57284405: ('4c89cd', 'mov    %r9,%rbp'),
        57284408: ('4d89c4', 'mov    %r8,%r12'),
        57284411: ('4989fe', 'mov    %rdi,%r14'),
        57284414: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        57284421: ('00', ''),
        57284422: ('488d9424e00000', 'lea    0xe0(%rsp),%rdx'),
        57284429: ('00', ''),
        57284430: ('4c89fe', 'mov    %r15,%rsi'),
        57284433: ('488b4c2478', 'mov    0x78(%rsp),%rcx'),
        57284438: ('e8f5e1ffff', 'call   0x369f950'),
        57284443: ('4c8bbc24900000', 'mov    0x90(%rsp),%r15'),
        57284450: ('00', ''),
        57284451: ('4d85ff', 'test   %r15,%r15'),
        57284454: ('745b', 'je     0x36a17c3'),
        57284456: ('488b9c24880000', 'mov    0x88(%rsp),%rbx'),
        57284463: ('00', ''),
        57284464: ('4c8d7308', 'lea    0x8(%rbx),%r14'),
        57284468: ('4c8b2525dde302', 'mov    0x2e3dd25(%rip),%r12'),
        57284475: ('eb0c', 'jmp    0x36a1789'),
        57284477: ('0f1f00', 'nopl   (%rax)'),
        57284480: ('4983c618', 'add    $0x18,%r14'),
        57284484: ('49ffcf', 'dec    %r15'),
        57284487: ('7413', 'je     0x36a179c'),
        57284489: ('498b76f8', 'mov    -0x8(%r14),%rsi'),
        57284493: ('4885f6', 'test   %rsi,%rsi'),
        57284496: ('74ee', 'je     0x36a1780'),
        57284498: ('498b3e', 'mov    (%r14),%rdi'),
        57284501: ('31d2', 'xor    %edx,%edx'),
        57284503: ('41ffd4', 'call   *%r12'),
        57284506: ('ebe4', 'jmp    0x36a1780'),
        57284508: ('488b8424800000', 'mov    0x80(%rsp),%rax'),
        57284515: ('00', ''),
        57284516: ('4885c0', 'test   %rax,%rax'),
        57284519: ('7413', 'je     0x36a17bc'),
        57284521: ('48c1e003', 'shl    $0x3,%rax'),
        57284525: ('488d3440', 'lea    (%rax,%rax,2),%rsi'),
        57284529: ('4889df', 'mov    %rbx,%rdi'),
        57284532: ('31d2', 'xor    %edx,%edx'),
        57284534: ('ff15e4dce302', 'call   *0x2e3dce4(%rip)'),
        57284540: ('b004', 'mov    $0x4,%al'),
        57284542: ('e9d1010000', 'jmp    0x36a1994'),
        57284547: ('4d85ed', 'test   %r13,%r13'),
        57284550: ('0f84b6000000', 'je     0x36a1882'),
        57284556: ('4869442450b000', 'imul   $0xb0,0x50(%rsp),%rax'),
        57284563: ('0000', ''),
        57284565: ('4901c5', 'add    %rax,%r13'),
        57284568: ('488b742440', 'mov    0x40(%rsp),%rsi'),
        57284573: ('4c8b442438', 'mov    0x38(%rsp),%r8'),
        57284578: ('4c8b5c2448', 'mov    0x48(%rsp),%r11'),
        57284583: ('f644247001', 'testb  $0x1,0x70(%rsp)'),
        57284588: ('4c8b8c24d80000', 'mov    0xd8(%rsp),%r9'),
        57284595: ('00', ''),
        57284596: ('4c8b9424d00000', 'mov    0xd0(%rsp),%r10'),
        57284603: ('00', ''),
        57284604: ('7417', 'je     0x36a1815'),
        57284606: ('0f1003', 'movups (%rbx),%xmm0'),
        57284609: ('0f104b10', 'movups 0x10(%rbx),%xmm1'),
        57284613: ('410f118d900000', 'movups %xmm1,0x90(%r13)'),
        57284620: ('00', ''),
        57284621: ('410f1185800000', 'movups %xmm0,0x80(%r13)'),
        57284628: ('00', ''),
        57284629: ('488b5c2410', 'mov    0x10(%rsp),%rbx'),
        57284634: ('83fb02', 'cmp    $0x2,%ebx'),
        57284637: ('0f84cb000000', 'je     0x36a18ee'),
        57284643: ('83fb01', 'cmp    $0x1,%ebx'),
        57284646: ('7508', 'jne    0x36a1830'),
        57284648: ('49c74500000000', 'movq   $0x0,0x0(%r13)'),
        57284655: ('00', ''),
        57284656: ('f644240801', 'testb  $0x1,0x8(%rsp)'),
        57284661: ('0f85cf000000', 'jne    0x36a190a'),
        57284667: ('f644241801', 'testb  $0x1,0x18(%rsp)'),
        57284672: ('0f85d8000000', 'jne    0x36a191e'),
        57284678: ('41f6c301', 'test   $0x1,%r11b'),
        57284682: ('0f85e1000000', 'jne    0x36a1931'),
        57284688: ('41f6c101', 'test   $0x1,%r9b'),
        57284692: ('0f85e5000000', 'jne    0x36a193f'),
        57284698: ('4885f6', 'test   %rsi,%rsi'),
        57284701: ('0f85e9000000', 'jne    0x36a194c'),
        57284707: ('4d85e4', 'test   %r12,%r12'),
        57284710: ('0f85f4000000', 'jne    0x36a1960'),
        57284716: ('488b8424800000', 'mov    0x80(%rsp),%rax'),
        57284723: ('00', ''),
        57284724: ('4885c0', 'test   %rax,%rax'),
        57284727: ('0f85fd000000', 'jne    0x36a197a'),
        57284733: ('e910010000', 'jmp    0x36a1992'),
        57284738: ('488b742450', 'mov    0x50(%rsp),%rsi'),
        57284743: ('488bbc24c80000', 'mov    0xc8(%rsp),%rdi'),
        57284750: ('00', ''),
        57284751: ('483b7718', 'cmp    0x18(%rdi),%rsi'),
        57284755: ('4c8b5c2448', 'mov    0x48(%rsp),%r11'),
        57284760: ('0f8316030000', 'jae    0x36a1bb4'),
        57284766: ('48037710', 'add    0x10(%rdi),%rsi'),
        57284770: ('488b07', 'mov    (%rdi),%rax'),
        57284773: ('31c9', 'xor    %ecx,%ecx'),
        57284775: ('4839c6', 'cmp    %rax,%rsi'),
        57284778: ('480f43c8', 'cmovae %rax,%rcx'),
        57284782: ('488b4708', 'mov    0x8(%rdi),%rax'),
        57284786: ('4829ce', 'sub    %rcx,%rsi'),
        57284789: ('4869ceb8000000', 'imul   $0xb8,%rsi,%rcx'),
        57284796: ('4c8d2c08', 'lea    (%rax,%rcx,1),%r13'),
        57284800: ('4983c508', 'add    $0x8,%r13'),
        57284804: ('488b742440', 'mov    0x40(%rsp),%rsi'),
        57284809: ('4c8b442438', 'mov    0x38(%rsp),%r8'),
        57284814: ('f644247001', 'testb  $0x1,0x70(%rsp)'),
        57284819: ('4c8b8c24d80000', 'mov    0xd8(%rsp),%r9'),
        57284826: ('00', ''),
        57284827: ('4c8b9424d00000', 'mov    0xd0(%rsp),%r10'),
        57284834: ('00', ''),
        57284835: ('0f8515ffffff', 'jne    0x36a17fe'),
        57284841: ('e927ffffff', 'jmp    0x36a1815'),
        57284846: ('49c74500010000', 'movq   $0x1,0x0(%r13)'),
        57284853: ('00', ''),
        57284854: ('488b5c2458', 'mov    0x58(%rsp),%rbx'),
        57284859: ('49895d08', 'mov    %rbx,0x8(%r13)'),
        57284863: ('f644240801', 'testb  $0x1,0x8(%rsp)'),
        57284868: ('0f8431ffffff', 'je     0x36a183b'),
        57284874: ('488b5c2460', 'mov    0x60(%rsp),%rbx'),
        57284879: ('49895d48', 'mov    %rbx,0x48(%r13)'),
        57284883: ('f644241801', 'testb  $0x1,0x18(%rsp)'),
        57284888: ('0f8428ffffff', 'je     0x36a1846'),
        57284894: ('488b5c2468', 'mov    0x68(%rsp),%rbx'),
        57284899: ('49895d68', 'mov    %rbx,0x68(%r13)'),
        57284903: ('41f6c301', 'test   $0x1,%r11b'),
        57284907: ('0f841fffffff', 'je     0x36a1850'),
        57284913: ('4d895550', 'mov    %r10,0x50(%r13)'),
        57284917: ('41f6c101', 'test   $0x1,%r9b'),
        57284921: ('0f841bffffff', 'je     0x36a185a'),
        57284927: ('4d894570', 'mov    %r8,0x70(%r13)'),
        57284931: ('4885f6', 'test   %rsi,%rsi'),
        57284934: ('0f8417ffffff', 'je     0x36a1863'),
        57284940: ('83fe01', 'cmp    $0x1,%esi'),
        57284943: ('7502', 'jne    0x36a1953'),
        57284945: ('31ed', 'xor    %ebp,%ebp'),
        57284947: ('49896d30', 'mov    %rbp,0x30(%r13)'),
        57284951: ('4d85e4', 'test   %r12,%r12'),
        57284954: ('0f840cffffff', 'je     0x36a186c'),
        57284960: ('4183fc01', 'cmp    $0x1,%r12d'),
        57284964: ('7503', 'jne    0x36a1969'),
        57284966: ('4531f6', 'xor    %r14d,%r14d'),
        57284969: ('4d897538', 'mov    %r14,0x38(%r13)'),
        57284973: ('488b8424800000', 'mov    0x80(%rsp),%rax'),
        57284980: ('00', ''),
        57284981: ('4885c0', 'test   %rax,%rax'),
        57284984: ('7418', 'je     0x36a1992'),
        57284986: ('488bbc24880000', 'mov    0x88(%rsp),%rdi'),
        57284993: ('00', ''),
        57284994: ('48c1e003', 'shl    $0x3,%rax'),
        57284998: ('488d3440', 'lea    (%rax,%rax,2),%rsi'),
        57285002: ('31d2', 'xor    %edx,%edx'),
        57285004: ('ff150edbe302', 'call   *0x2e3db0e(%rip)'),
        57285010: ('b011', 'mov    $0x11,%al'),
        57285012: ('4881c478020000', 'add    $0x278,%rsp'),
        57285019: ('5b', 'pop    %rbx'),
        57285020: ('415c', 'pop    %r12'),
        57285022: ('415d', 'pop    %r13'),
        57285024: ('415e', 'pop    %r14'),
        57285026: ('415f', 'pop    %r15'),
        57285028: ('5d', 'pop    %rbp'),
        57285029: ('c3', 'ret'),
        57285030: ('48c74424080000', 'movq   $0x0,0x8(%rsp)'),
        57285037: ('0000', ''),
        57285039: ('4d85db', 'test   %r11,%r11'),
        57285042: ('0f8404feffff', 'je     0x36a17bc'),
        57285048: ('4183fb01', 'cmp    $0x1,%r11d'),
        57285052: ('7502', 'jne    0x36a19c0'),
        57285054: ('31c9', 'xor    %ecx,%ecx'),
        57285056: ('4983fe01', 'cmp    $0x1,%r14'),
        57285060: ('0f85f2fdffff', 'jne    0x36a17bc'),
        57285066: ('40f6c501', 'test   $0x1,%bpl'),
        57285070: ('0f84e8fdffff', 'je     0x36a17bc'),
        57285076: ('41f6c501', 'test   $0x1,%r13b'),
        57285080: ('0f84defdffff', 'je     0x36a17bc'),
        57285086: ('41f6c401', 'test   $0x1,%r12b'),
        57285090: ('0f84d4fdffff', 'je     0x36a17bc'),
        57285096: ('41f6c201', 'test   $0x1,%r10b'),
        57285100: ('0f84cafdffff', 'je     0x36a17bc'),
        57285106: ('488d83a0000000', 'lea    0xa0(%rbx),%rax'),
        57285113: ('4883c308', 'add    $0x8,%rbx'),
        57285117: ('0f1003', 'movups (%rbx),%xmm0'),
        57285120: ('0f104b10', 'movups 0x10(%rbx),%xmm1'),
        57285124: ('0f118c24580200', 'movups %xmm1,0x258(%rsp)'),
        57285131: ('00', ''),
        57285132: ('0f118424480200', 'movups %xmm0,0x248(%rsp)'),
        57285139: ('00', ''),
        57285140: ('4c8b10', 'mov    (%rax),%r10'),
        57285143: ('4c899424680200', 'mov    %r10,0x268(%rsp)'),
        57285150: ('00', ''),
        57285151: ('8b4008', 'mov    0x8(%rax),%eax'),
        57285154: ('89842470020000', 'mov    %eax,0x270(%rsp)'),
        57285161: ('48c78424080200', 'movq   $0x0,0x208(%rsp)'),
        57285168: ('0000000000', ''),
        57285173: ('4889b424100200', 'mov    %rsi,0x210(%rsp)'),
        57285180: ('00', ''),
        57285181: ('4c898424180200', 'mov    %r8,0x218(%rsp)'),
        57285188: ('00', ''),
        57285189: ('48b800407a10f3', 'movabs $0x5af3107a4000,%rax'),
        57285196: ('5a0000', ''),
        57285199: ('48898424200200', 'mov    %rax,0x220(%rsp)'),
        57285206: ('00', ''),
        57285207: ('48c78424280200', 'movq   $0x0,0x228(%rsp)'),
        57285214: ('0000000000', ''),
        57285219: ('48899424300200', 'mov    %rdx,0x230(%rsp)'),
        57285226: ('00', ''),
        57285227: ('4889bc24380200', 'mov    %rdi,0x238(%rsp)'),
        57285234: ('00', ''),
        57285235: ('48898424400200', 'mov    %rax,0x240(%rsp)'),
        57285242: ('00', ''),
        57285243: ('0f57c0', 'xorps  %xmm0,%xmm0'),
        57285246: ('0f118424e00100', 'movups %xmm0,0x1e0(%rsp)'),
        57285253: ('00', ''),
        57285254: ('48c78424f00100', 'movq   $0x0,0x1f0(%rsp)'),
        57285261: ('0000000000', ''),
        57285266: ('488b442408', 'mov    0x8(%rsp),%rax'),
        57285271: ('48898424c80100', 'mov    %rax,0x1c8(%rsp)'),
        57285278: ('00', ''),
        57285279: ('488b442410', 'mov    0x10(%rsp),%rax'),
        57285284: ('48898424d00100', 'mov    %rax,0x1d0(%rsp)'),
        57285291: ('00', ''),
        57285292: ('488b442418', 'mov    0x18(%rsp),%rax'),
        57285297: ('48898424d80100', 'mov    %rax,0x1d8(%rsp)'),
        57285304: ('00', ''),
        57285305: ('4c898c24f80100', 'mov    %r9,0x1f8(%rsp)'),
        57285312: ('00', ''),
        57285313: ('48898c24000200', 'mov    %rcx,0x200(%rsp)'),
        57285320: ('00', ''),
        57285321: ('488d9c24e00000', 'lea    0xe0(%rsp),%rbx'),
        57285328: ('00', ''),
        57285329: ('488db424c80100', 'lea    0x1c8(%rsp),%rsi'),
        57285336: ('00', ''),
        57285337: ('bab0000000', 'mov    $0xb0,%edx'),
        57285342: ('4889df', 'mov    %rbx,%rdi'),
        57285345: ('ff1521dae302', 'call   *0x2e3da21(%rip)'),
        57285351: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        57285356: ('4c89fe', 'mov    %r15,%rsi'),
        57285359: ('4889da', 'mov    %rbx,%rdx'),
        57285362: ('488b4c2478', 'mov    0x78(%rsp),%rcx'),
        57285367: ('e854deffff', 'call   0x369f950'),
        57285372: ('4c8b742430', 'mov    0x30(%rsp),%r14'),
        57285377: ('4d85f6', 'test   %r14,%r14'),
        57285380: ('7449', 'je     0x36a1b4f'),
        57285382: ('488b5c2428', 'mov    0x28(%rsp),%rbx'),
        57285387: ('4c8d7b08', 'lea    0x8(%rbx),%r15'),
        57285391: ('4c8b258ad9e302', 'mov    0x2e3d98a(%rip),%r12'),
        57285398: ('eb11', 'jmp    0x36a1b29'),
        57285400: ('0f1f8400000000', 'nopl   0x0(%rax,%rax,1)'),
        57285407: ('00', ''),
        57285408: ('4983c718', 'add    $0x18,%r15'),
        57285412: ('49ffce', 'dec    %r14'),
        57285415: ('7413', 'je     0x36a1b3c'),
        57285417: ('498b77f8', 'mov    -0x8(%r15),%rsi'),
        57285421: ('4885f6', 'test   %rsi,%rsi'),
        57285424: ('74ee', 'je     0x36a1b20'),
        57285426: ('498b3f', 'mov    (%r15),%rdi'),
        57285429: ('31d2', 'xor    %edx,%edx'),
        57285431: ('41ffd4', 'call   *%r12'),
        57285434: ('ebe4', 'jmp    0x36a1b20'),
        57285436: ('488b442420', 'mov    0x20(%rsp),%rax'),
        57285441: ('4885c0', 'test   %rax,%rax'),
        57285444: ('0f855ffcffff', 'jne    0x36a17a9'),
        57285450: ('e96dfcffff', 'jmp    0x36a17bc'),
        57285455: ('488db424a00100', 'lea    0x1a0(%rsp),%rsi'),
        57285462: ('00', ''),
        57285463: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        57285470: ('00', ''),
        57285471: ('488d9424c80100', 'lea    0x1c8(%rsp),%rdx'),
        57285478: ('00', ''),
        57285479: ('e8e4858700', 'call   0x3f1a150'),
        57285484: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        57285491: ('00', ''),
        57285492: ('e8078b8700', 'call   0x3f1a680'),
        57285497: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        57285502: ('e82d2f7000', 'call   0x3da4ab0'),
        57285507: ('488b442420', 'mov    0x20(%rsp),%rax'),
        57285512: ('4885c0', 'test   %rax,%rax'),
        57285515: ('0f8401feffff', 'je     0x36a1992'),
        57285521: ('488b7c2428', 'mov    0x28(%rsp),%rdi'),
        57285526: ('e9e7fdffff', 'jmp    0x36a1982'),
        57285531: ('488d3dab4612fd', 'lea    -0x2edb955(%rip),%rdi'),
        57285538: ('488d15c7c0dd02', 'lea    0x2ddc0c7(%rip),%rdx'),
        57285545: ('be14000000', 'mov    $0x14,%esi'),
        57285550: ('ff15bcdbe302', 'call   *0x2e3dbbc(%rip)'),
        57285556: ('488d3d924612fd', 'lea    -0x2edb96e(%rip),%rdi'),
        57285563: ('488d15c6c0dd02', 'lea    0x2ddc0c6(%rip),%rdx'),
        57285570: ('be14000000', 'mov    $0x14,%esi'),
        57285575: ('ff15a3dbe302', 'call   *0x2e3dba3(%rip)'),
        57285581: ('0f0b', 'ud2'),
        57285583: ('4889c3', 'mov    %rax,%rbx'),
        57285586: ('488b442420', 'mov    0x20(%rsp),%rax'),
        57285591: ('4885c0', 'test   %rax,%rax'),
        57285594: ('7437', 'je     0x36a1c13'),
        57285596: ('488b7c2428', 'mov    0x28(%rsp),%rdi'),
        57285601: ('48c1e003', 'shl    $0x3,%rax'),
        57285605: ('488d3440', 'lea    (%rax,%rax,2),%rsi'),
        57285609: ('31d2', 'xor    %edx,%edx'),
        57285611: ('ff15afd8e302', 'call   *0x2e3d8af(%rip)'),
        57285617: ('4889df', 'mov    %rbx,%rdi'),
        57285620: ('e857eed402', 'call   0x63f0a50'),
        57285625: ('4889c3', 'mov    %rax,%rbx'),
        57285628: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        57285633: ('eb0b', 'jmp    0x36a1c0e'),
        57285635: ('4889c3', 'mov    %rax,%rbx'),
        57285638: ('488dbc24800000', 'lea    0x80(%rsp),%rdi'),
        57285645: ('00', ''),
        57285646: ('e8adcc0300', 'call   0x36de8c0'),
        57285651: ('4889df', 'mov    %rbx,%rdi'),
        57285654: ('e835eed402', 'call   0x63f0a50'),
    },
    's1': {
        57254864: ('4157', 'push   %r15'),
        57254866: ('4156', 'push   %r14'),
        57254868: ('53', 'push   %rbx'),
        57254869: ('4881ecd0000000', 'sub    $0xd0,%rsp'),
        57254876: ('4889d1', 'mov    %rdx,%rcx'),
        57254879: ('4989f6', 'mov    %rsi,%r14'),
        57254882: ('4889fb', 'mov    %rdi,%rbx'),
        57254885: ('488b92e8000000', 'mov    0xe8(%rdx),%rdx'),
        57254892: ('8b8100010000', 'mov    0x100(%rcx),%eax'),
        57254898: ('89442410', 'mov    %eax,0x10(%rsp)'),
        57254902: ('0f1081f0000000', 'movups 0xf0(%rcx),%xmm0'),
        57254909: ('0f290424', 'movaps %xmm0,(%rsp)'),
        57254913: ('4c8db9b0000000', 'lea    0xb0(%rcx),%r15'),
        57254920: ('4883c658', 'add    $0x58,%rsi'),
        57254924: ('488d7c2420', 'lea    0x20(%rsp),%rdi'),
        57254929: ('e89a716400', 'call   0x3ce15b0'),
        57254934: ('4981c688000000', 'add    $0x88,%r14'),
        57254941: ('498b4730', 'mov    0x30(%r15),%rax'),
        57254945: ('4889442450', 'mov    %rax,0x50(%rsp)'),
        57254950: ('410f1007', 'movups (%r15),%xmm0'),
        57254954: ('410f104f10', 'movups 0x10(%r15),%xmm1'),
        57254959: ('410f105720', 'movups 0x20(%r15),%xmm2'),
        57254964: ('0f29542440', 'movaps %xmm2,0x40(%rsp)'),
        57254969: ('0f294c2430', 'movaps %xmm1,0x30(%rsp)'),
        57254974: ('0f29442420', 'movaps %xmm0,0x20(%rsp)'),
        57254979: ('4889e2', 'mov    %rsp,%rdx'),
        57254982: ('488d4c2420', 'lea    0x20(%rsp),%rcx'),
        57254987: ('4889df', 'mov    %rbx,%rdi'),
        57254990: ('4c89f6', 'mov    %r14,%rsi'),
        57254993: ('e8aa8f6400', 'call   0x3ce3400'),
        57254998: ('4889d8', 'mov    %rbx,%rax'),
        57255001: ('4881c4d0000000', 'add    $0xd0,%rsp'),
        57255008: ('5b', 'pop    %rbx'),
        57255009: ('415e', 'pop    %r14'),
        57255011: ('415f', 'pop    %r15'),
        57255013: ('c3', 'ret'),
        57255014: ('4889c3', 'mov    %rax,%rbx'),
        57255017: ('4c89ff', 'mov    %r15,%rdi'),
        57255020: ('e85f1e0400', 'call   0x36dc2d0'),
        57255025: ('4889df', 'mov    %rbx,%rdi'),
        57255028: ('e8d765d502', 'call   0x63f0a50'),
        57255033: ('ff154150e402', 'call   *0x2e45041(%rip)'),
    },
    's2': {
        57259600: ('55', 'push   %rbp'),
        57259601: ('4157', 'push   %r15'),
        57259603: ('4156', 'push   %r14'),
        57259605: ('4155', 'push   %r13'),
        57259607: ('4154', 'push   %r12'),
        57259609: ('53', 'push   %rbx'),
        57259610: ('4881ece8000000', 'sub    $0xe8,%rsp'),
        57259617: ('89d5', 'mov    %edx,%ebp'),
        57259619: ('4889f2', 'mov    %rsi,%rdx'),
        57259622: ('488b81b0000000', 'mov    0xb0(%rcx),%rax'),
        57259629: ('4889442408', 'mov    %rax,0x8(%rsp)'),
        57259634: ('4c8bb1b8000000', 'mov    0xb8(%rcx),%r14'),
        57259641: ('488b99c0000000', 'mov    0xc0(%rcx),%rbx'),
        57259648: ('48897c2410', 'mov    %rdi,0x10(%rsp)'),
        57259653: ('488d7758', 'lea    0x58(%rdi),%rsi'),
        57259657: ('488d7c2438', 'lea    0x38(%rsp),%rdi'),
        57259662: ('4889542418', 'mov    %rdx,0x18(%rsp)'),
        57259667: ('e8185f6400', 'call   0x3ce15b0'),
        57259672: ('4885db', 'test   %rbx,%rbx'),
        57259675: ('747b', 'je     0x369b718'),
        57259677: ('48c1e305', 'shl    $0x5,%rbx'),
        57259681: ('48814424108800', 'addq   $0x88,0x10(%rsp)'),
        57259688: ('0000', ''),
        57259690: ('4080f501', 'xor    $0x1,%bpl'),
        57259694: ('400fb6ed', 'movzbl %bpl,%ebp'),
        57259698: ('c1e504', 'shl    $0x4,%ebp'),
        57259701: ('4531ff', 'xor    %r15d,%r15d'),
        57259704: ('4c8d6c2438', 'lea    0x38(%rsp),%r13'),
        57259709: ('0f1f00', 'nopl   (%rax)'),
        57259712: ('4f8b643e18', 'mov    0x18(%r14,%r15,1),%r12'),
        57259717: ('438b443e10', 'mov    0x10(%r14,%r15,1),%eax'),
        57259722: ('89442430', 'mov    %eax,0x30(%rsp)'),
        57259726: ('430f10043e', 'movups (%r14,%r15,1),%xmm0'),
        57259731: ('0f29442420', 'movaps %xmm0,0x20(%rsp)'),
        57259736: ('4c89ef', 'mov    %r13,%rdi'),
        57259739: ('488b742410', 'mov    0x10(%rsp),%rsi'),
        57259744: ('488d542420', 'lea    0x20(%rsp),%rdx'),
        57259749: ('e806936300', 'call   0x3cd49f0'),
        57259754: ('4c89ef', 'mov    %r13,%rdi'),
        57259757: ('e88ec98700', 'call   0x3f18080'),
        57259762: ('4c89ef', 'mov    %r13,%rdi'),
        57259765: ('4889c6', 'mov    %rax,%rsi'),
        57259768: ('488b542418', 'mov    0x18(%rsp),%rdx'),
        57259773: ('e87efc6200', 'call   0x3ccb380'),
        57259778: ('4c89ef', 'mov    %r13,%rdi'),
        57259781: ('e8c6958700', 'call   0x3f14cd0'),
        57259786: ('4c89642808', 'mov    %r12,0x8(%rax,%rbp,1)'),
        57259791: ('4983c720', 'add    $0x20,%r15'),
        57259795: ('4c39fb', 'cmp    %r15,%rbx'),
        57259798: ('75a8', 'jne    0x369b6c0'),
        57259800: ('488b742408', 'mov    0x8(%rsp),%rsi'),
        57259805: ('4885f6', 'test   %rsi,%rsi'),
        57259808: ('740f', 'je     0x369b731'),
        57259810: ('48c1e605', 'shl    $0x5,%rsi'),
        57259814: ('4c89f7', 'mov    %r14,%rdi'),
        57259817: ('31d2', 'xor    %edx,%edx'),
        57259819: ('ff156f3de402', 'call   *0x2e43d6f(%rip)'),
        57259825: ('4881c4e8000000', 'add    $0xe8,%rsp'),
        57259832: ('5b', 'pop    %rbx'),
        57259833: ('415c', 'pop    %r12'),
        57259835: ('415d', 'pop    %r13'),
        57259837: ('415e', 'pop    %r14'),
        57259839: ('415f', 'pop    %r15'),
        57259841: ('5d', 'pop    %rbp'),
        57259842: ('c3', 'ret'),
        57259843: ('eb00', 'jmp    0x369b745'),
        57259845: ('4989c7', 'mov    %rax,%r15'),
        57259848: ('48837c240800', 'cmpq   $0x0,0x8(%rsp)'),
        57259854: ('7414', 'je     0x369b764'),
        57259856: ('488b742408', 'mov    0x8(%rsp),%rsi'),
        57259861: ('48c1e605', 'shl    $0x5,%rsi'),
        57259865: ('4c89f7', 'mov    %r14,%rdi'),
        57259868: ('31d2', 'xor    %edx,%edx'),
        57259870: ('ff153c3de402', 'call   *0x2e43d3c(%rip)'),
        57259876: ('4c89ff', 'mov    %r15,%rdi'),
        57259879: ('e8e452d502', 'call   0x63f0a50'),
    },
    's3': {
        66128576: ('55', 'push   %rbp'),
        66128577: ('4157', 'push   %r15'),
        66128579: ('4156', 'push   %r14'),
        66128581: ('4155', 'push   %r13'),
        66128583: ('4154', 'push   %r12'),
        66128585: ('53', 'push   %rbx'),
        66128586: ('4881ecd8000000', 'sub    $0xd8,%rsp'),
        66128593: ('833f02', 'cmpl   $0x2,(%rdi)'),
        66128596: ('7508', 'jne    0x3f10ade'),
        66128598: ('4531f6', 'xor    %r14d,%r14d'),
        66128601: ('e9f0000000', 'jmp    0x3f10bce'),
        66128606: ('4889f3', 'mov    %rsi,%rbx'),
        66128609: ('4989ff', 'mov    %rdi,%r15'),
        66128612: ('4889542408', 'mov    %rdx,0x8(%rsp)'),
        66128617: ('4c8da7b0000000', 'lea    0xb0(%rdi),%r12'),
        66128624: ('488b87e8000000', 'mov    0xe8(%rdi),%rax'),
        66128631: ('48890424', 'mov    %rax,(%rsp)'),
        66128635: ('4c8bb7f0000000', 'mov    0xf0(%rdi),%r14'),
        66128642: ('488b06', 'mov    (%rsi),%rax'),
        66128645: ('4889c1', 'mov    %rax,%rcx'),
        66128648: ('48f7d9', 'neg    %rcx'),
        66128651: ('713e', 'jno    0x3f10b4b'),
        66128653: ('488b4b08', 'mov    0x8(%rbx),%rcx'),
        66128657: ('4885c9', 'test   %rcx,%rcx'),
        66128660: ('744d', 'je     0x3f10b63'),
        66128662: ('488b5310', 'mov    0x10(%rbx),%rdx'),
        66128666: ('488b4318', 'mov    0x18(%rbx),%rax'),
        66128670: ('48c74424300000', 'movq   $0x0,0x30(%rsp)'),
        66128677: ('0000', ''),
        66128679: ('48894c2438', 'mov    %rcx,0x38(%rsp)'),
        66128684: ('4889542440', 'mov    %rdx,0x40(%rsp)'),
        66128689: ('48c74424500000', 'movq   $0x0,0x50(%rsp)'),
        66128696: ('0000', ''),
        66128698: ('48894c2458', 'mov    %rcx,0x58(%rsp)'),
        66128703: ('4889542460', 'mov    %rdx,0x60(%rsp)'),
        66128708: ('b901000000', 'mov    $0x1,%ecx'),
        66128713: ('eb1c', 'jmp    0x3f10b67'),
        66128715: ('7346', 'jae    0x3f10b93'),
        66128717: ('488b7b08', 'mov    0x8(%rbx),%rdi'),
        66128721: ('48c1e003', 'shl    $0x3,%rax'),
        66128725: ('488d3480', 'lea    (%rax,%rax,4),%rsi'),
        66128729: ('31d2', 'xor    %edx,%edx'),
        66128731: ('ff153fe95c02', 'call   *0x25ce93f(%rip)'),
        66128737: ('eb30', 'jmp    0x3f10b93'),
        66128739: ('31c9', 'xor    %ecx,%ecx'),
        66128741: ('31c0', 'xor    %eax,%eax'),
        66128743: ('48894c2428', 'mov    %rcx,0x28(%rsp)'),
        66128748: ('48894c2448', 'mov    %rcx,0x48(%rsp)'),
        66128753: ('4889442468', 'mov    %rax,0x68(%rsp)'),
        66128758: ('488d6c2410', 'lea    0x10(%rsp),%rbp'),
        66128763: ('4c8d6c2428', 'lea    0x28(%rsp),%r13'),
        66128768: ('4889ef', 'mov    %rbp,%rdi'),
        66128771: ('4c89ee', 'mov    %r13,%rsi'),
        66128774: ('e8356c9fff', 'call   0x39077c0'),
        66128779: ('48837c241000', 'cmpq   $0x0,0x10(%rsp)'),
        66128785: ('75ed', 'jne    0x3f10b80'),
        66128787: ('498b442430', 'mov    0x30(%r12),%rax'),
        66128792: ('48894330', 'mov    %rax,0x30(%rbx)'),
        66128796: ('410f100424', 'movups (%r12),%xmm0'),
        66128801: ('410f104c2410', 'movups 0x10(%r12),%xmm1'),
        66128807: ('410f10542420', 'movups 0x20(%r12),%xmm2'),
        66128813: ('0f115320', 'movups %xmm2,0x20(%rbx)'),
        66128817: ('0f114b10', 'movups %xmm1,0x10(%rbx)'),
        66128821: ('0f1103', 'movups %xmm0,(%rbx)'),
        66128824: ('488d7c2428', 'lea    0x28(%rsp),%rdi'),
        66128829: ('488b742408', 'mov    0x8(%rsp),%rsi'),
        66128834: ('488b1424', 'mov    (%rsp),%rdx'),
        66128838: ('4c89f9', 'mov    %r15,%rcx'),
        66128841: ('e8e209ddff', 'call   0x3ce15b0'),
        66128846: ('4c89f0', 'mov    %r14,%rax'),
        66128849: ('4881c4d8000000', 'add    $0xd8,%rsp'),
        66128856: ('5b', 'pop    %rbx'),
        66128857: ('415c', 'pop    %r12'),
        66128859: ('415d', 'pop    %r13'),
        66128861: ('415e', 'pop    %r14'),
        66128863: ('415f', 'pop    %r15'),
        66128865: ('5d', 'pop    %rbp'),
        66128866: ('c3', 'ret'),
        66128867: ('498b4c2430', 'mov    0x30(%r12),%rcx'),
        66128872: ('48894b30', 'mov    %rcx,0x30(%rbx)'),
        66128876: ('410f100424', 'movups (%r12),%xmm0'),
        66128881: ('410f104c2410', 'movups 0x10(%r12),%xmm1'),
        66128887: ('410f10542420', 'movups 0x20(%r12),%xmm2'),
        66128893: ('0f115320', 'movups %xmm2,0x20(%rbx)'),
        66128897: ('0f114b10', 'movups %xmm1,0x10(%rbx)'),
        66128901: ('0f1103', 'movups %xmm0,(%rbx)'),
        66128904: ('4889c7', 'mov    %rax,%rdi'),
        66128907: ('e840fe4d02', 'call   0x63f0a50'),
    },
    'helper_ca': {
        41297264: ('55', 'push   %rbp'),
        41297265: ('4157', 'push   %r15'),
        41297267: ('4156', 'push   %r14'),
        41297269: ('4155', 'push   %r13'),
        41297271: ('4154', 'push   %r12'),
        41297273: ('53', 'push   %rbx'),
        41297274: ('4881ecc8020000', 'sub    $0x2c8,%rsp'),
        41297281: ('4889f0', 'mov    %rsi,%rax'),
        41297284: ('4889fb', 'mov    %rdi,%rbx'),
        41297287: ('4c8b7a30', 'mov    0x30(%rdx),%r15'),
        41297291: ('0f100a', 'movups (%rdx),%xmm1'),
        41297294: ('0f105210', 'movups 0x10(%rdx),%xmm2'),
        41297298: ('4c8b4210', 'mov    0x10(%rdx),%r8'),
        41297302: ('0fb66a60', 'movzbl 0x60(%rdx),%ebp'),
        41297306: ('440fb66a61', 'movzbl 0x61(%rdx),%r13d'),
        41297311: ('4c8b5220', 'mov    0x20(%rdx),%r10'),
        41297315: ('4c8b7228', 'mov    0x28(%rdx),%r14'),
        41297319: ('488b7238', 'mov    0x38(%rdx),%rsi'),
        41297323: ('0fb6884c010000', 'movzbl 0x14c(%rax),%ecx'),
        41297330: ('0fb6b84d010000', 'movzbl 0x14d(%rax),%edi'),
        41297337: ('4c8d0db831e9fd', 'lea    -0x216ce48(%rip),%r9'),
        41297344: ('4f630481', 'movslq (%r9,%r8,4),%r8'),
        41297348: ('4d01c8', 'add    %r9,%r8'),
        41297351: ('41ffe0', 'jmp    *%r8'),
        41297354: ('f6c101', 'test   $0x1,%cl'),
        41297357: ('751a', 'jne    0x27625e9'),
        41297359: ('c643080a', 'movb   $0xa,0x8(%rbx)'),
        41297363: ('48c70303000000', 'movq   $0x3,(%rbx)'),
        41297370: ('e97d010000', 'jmp    0x276275c'),
        41297375: ('f6d1', 'not    %cl'),
        41297377: ('4008f9', 'or     %dil,%cl'),
        41297380: ('f6c101', 'test   $0x1,%cl'),
        41297383: ('75e6', 'jne    0x27625cf'),
        41297385: ('4c8d624c', 'lea    0x4c(%rdx),%r12'),
        41297389: ('4883c240', 'add    $0x40,%rdx'),
        41297393: ('4885f6', 'test   %rsi,%rsi'),
        41297396: ('7556', 'jne    0x276264c'),
        41297398: ('418b4c2410', 'mov    0x10(%r12),%ecx'),
        41297403: ('894c2420', 'mov    %ecx,0x20(%rsp)'),
        41297407: ('410f100424', 'movups (%r12),%xmm0'),
        41297412: ('0f29442410', 'movaps %xmm0,0x10(%rsp)'),
        41297417: ('488d742410', 'lea    0x10(%rsp),%rsi'),
        41297422: ('4889c7', 'mov    %rax,%rdi'),
        41297425: ('4c893c24', 'mov    %r15,(%rsp)'),
        41297429: ('4889542408', 'mov    %rdx,0x8(%rsp)'),
        41297434: ('4d89d7', 'mov    %r10,%r15'),
        41297437: ('0f298c24800000', 'movaps %xmm1,0x80(%rsp)'),
        41297444: ('00', ''),
        41297445: ('0f29542470', 'movaps %xmm2,0x70(%rsp)'),
        41297450: ('ff15683ed803', 'call   *0x3d83e68(%rip)'),
        41297456: ('0f28542470', 'movaps 0x70(%rsp),%xmm2'),
        41297461: ('0f288c24800000', 'movaps 0x80(%rsp),%xmm1'),
        41297468: ('00', ''),
        41297469: ('4d89fa', 'mov    %r15,%r10'),
        41297472: ('488b542408', 'mov    0x8(%rsp),%rdx'),
        41297477: ('4c8b3c24', 'mov    (%rsp),%r15'),
        41297481: ('4889c6', 'mov    %rax,%rsi'),
        41297484: ('4c891424', 'mov    %r10,(%rsp)'),
        41297488: ('498d4210', 'lea    0x10(%r10),%rax'),
        41297492: ('8b4a08', 'mov    0x8(%rdx),%ecx'),
        41297495: ('894c2450', 'mov    %ecx,0x50(%rsp)'),
        41297499: ('488b0a', 'mov    (%rdx),%rcx'),
        41297502: ('48894c2448', 'mov    %rcx,0x48(%rsp)'),
        41297507: ('410f100424', 'movups (%r12),%xmm0'),
        41297512: ('0f11442454', 'movups %xmm0,0x54(%rsp)'),
        41297517: ('418b4c2410', 'mov    0x10(%r12),%ecx'),
        41297522: ('894c2464', 'mov    %ecx,0x64(%rsp)'),
        41297526: ('4c897c2440', 'mov    %r15,0x40(%rsp)'),
        41297531: ('0f29542420', 'movaps %xmm2,0x20(%rsp)'),
        41297536: ('40886c2468', 'mov    %bpl,0x68(%rsp)'),
        41297541: ('44886c2469', 'mov    %r13b,0x69(%rsp)'),
        41297546: ('4c89742430', 'mov    %r14,0x30(%rsp)'),
        41297551: ('0f294c2410', 'movaps %xmm1,0x10(%rsp)'),
        41297556: ('4889442438', 'mov    %rax,0x38(%rsp)'),
        41297561: ('488dbc24900000', 'lea    0x90(%rsp),%rdi'),
        41297568: ('00', ''),
        41297569: ('488d542410', 'lea    0x10(%rsp),%rdx'),
        41297574: ('e8c54b4500', 'call   0x2bb7270'),
        41297579: ('4c8bb424900000', 'mov    0x90(%rsp),%r14'),
        41297586: ('00', ''),
        41297587: ('0fb6ac24980000', 'movzbl 0x98(%rsp),%ebp'),
        41297594: ('00', ''),
        41297595: ('4983fe03', 'cmp    $0x3,%r14'),
        41297599: ('7510', 'jne    0x27626d1'),
        41297601: ('40886b08', 'mov    %bpl,0x8(%rbx)'),
        41297605: ('48c70303000000', 'movq   $0x3,(%rbx)'),
        41297612: ('e98b000000', 'jmp    0x276275c'),
        41297617: ('488db424990000', 'lea    0x99(%rsp),%rsi'),
        41297624: ('00', ''),
        41297625: ('488dbc24b90100', 'lea    0x1b9(%rsp),%rdi'),
        41297632: ('00', ''),
        41297633: ('ba0f010000', 'mov    $0x10f,%edx'),
        41297638: ('ff151cced703', 'call   *0x3d7ce1c(%rip)'),
        41297644: ('4c89b424b00100', 'mov    %r14,0x1b0(%rsp)'),
        41297651: ('00', ''),
        41297652: ('4088ac24b80100', 'mov    %bpl,0x1b8(%rsp)'),
        41297659: ('00', ''),
        41297660: ('4983fe02', 'cmp    $0x2,%r14'),
        41297664: ('7444', 'je     0x2762746'),
        41297666: ('80bc24c0020000', 'cmpb   $0x0,0x2c0(%rsp)'),
        41297673: ('00', ''),
        41297674: ('743a', 'je     0x2762746'),
        41297676: ('488b8c24b80200', 'mov    0x2b8(%rsp),%rcx'),
        41297683: ('00', ''),
        41297684: ('418b442410', 'mov    0x10(%r12),%eax'),
        41297689: ('898424a0000000', 'mov    %eax,0xa0(%rsp)'),
        41297696: ('410f100424', 'movups (%r12),%xmm0'),
        41297701: ('0f298424900000', 'movaps %xmm0,0x90(%rsp)'),
        41297708: ('00', ''),
        41297709: ('488db424900000', 'lea    0x90(%rsp),%rsi'),
        41297716: ('00', ''),
        41297717: ('488b3c24', 'mov    (%rsp),%rdi'),
        41297721: ('4c89fa', 'mov    %r15,%rdx'),
        41297724: ('ff155e3dd803', 'call   *0x3d83d5e(%rip)'),
        41297730: ('84c0', 'test   %al,%al'),
        41297732: ('742b', 'je     0x2762771'),
        41297734: ('488db424b00100', 'lea    0x1b0(%rsp),%rsi'),
        41297741: ('00', ''),
        41297742: ('ba18010000', 'mov    $0x118,%edx'),
        41297747: ('4889df', 'mov    %rbx,%rdi'),
        41297750: ('ff15accdd703', 'call   *0x3d7cdac(%rip)'),
        41297756: ('4889d8', 'mov    %rbx,%rax'),
        41297759: ('4881c4c8020000', 'add    $0x2c8,%rsp'),
        41297766: ('5b', 'pop    %rbx'),
        41297767: ('415c', 'pop    %r12'),
        41297769: ('415d', 'pop    %r13'),
        41297771: ('415e', 'pop    %r14'),
        41297773: ('415f', 'pop    %r15'),
        41297775: ('5d', 'pop    %rbp'),
        41297776: ('c3', 'ret'),
        41297777: ('c643080c', 'movb   $0xc,0x8(%rbx)'),
        41297781: ('48c70303000000', 'movq   $0x3,(%rbx)'),
        41297788: ('488b8424600200', 'mov    0x260(%rsp),%rax'),
        41297795: ('00', ''),
        41297796: ('4889c1', 'mov    %rax,%rcx'),
        41297799: ('48f7d9', 'neg    %rcx'),
        41297802: ('715c', 'jno    0x27627e8'),
        41297804: ('488b8c24680200', 'mov    0x268(%rsp),%rcx'),
        41297811: ('00', ''),
        41297812: ('4885c9', 'test   %rcx,%rcx'),
        41297815: ('7472', 'je     0x276280b'),
        41297817: ('488b9424700200', 'mov    0x270(%rsp),%rdx'),
        41297824: ('00', ''),
        41297825: ('488b8424780200', 'mov    0x278(%rsp),%rax'),
        41297832: ('00', ''),
        41297833: ('48c78424980000', 'movq   $0x0,0x98(%rsp)'),
        41297840: ('0000000000', ''),
        41297845: ('48898c24a00000', 'mov    %rcx,0xa0(%rsp)'),
        41297852: ('00', ''),
        41297853: ('48899424a80000', 'mov    %rdx,0xa8(%rsp)'),
        41297860: ('00', ''),
        41297861: ('48c78424b80000', 'movq   $0x0,0xb8(%rsp)'),
        41297868: ('0000000000', ''),
        41297873: ('48898c24c00000', 'mov    %rcx,0xc0(%rsp)'),
        41297880: ('00', ''),
        41297881: ('48899424c80000', 'mov    %rdx,0xc8(%rsp)'),
        41297888: ('00', ''),
        41297889: ('b901000000', 'mov    $0x1,%ecx'),
        41297894: ('eb27', 'jmp    0x276280f'),
        41297896: ('0f836effffff', 'jae    0x276275c'),
        41297902: ('488bbc24680200', 'mov    0x268(%rsp),%rdi'),
        41297909: ('00', ''),
        41297910: ('48c1e003', 'shl    $0x3,%rax'),
        41297914: ('488d3480', 'lea    (%rax,%rax,4),%rsi'),
        41297918: ('31d2', 'xor    %edx,%edx'),
        41297920: ('ff159accd703', 'call   *0x3d7cc9a(%rip)'),
        41297926: ('e951ffffff', 'jmp    0x276275c'),
        41297931: ('31c9', 'xor    %ecx,%ecx'),
        41297933: ('31c0', 'xor    %eax,%eax'),
        41297935: ('48898c24900000', 'mov    %rcx,0x90(%rsp)'),
        41297942: ('00', ''),
        41297943: ('48898c24b00000', 'mov    %rcx,0xb0(%rsp)'),
        41297950: ('00', ''),
        41297951: ('48898424d00000', 'mov    %rax,0xd0(%rsp)'),
        41297958: ('00', ''),
        41297959: ('4c8d742410', 'lea    0x10(%rsp),%r14'),
        41297964: ('4c8dbc24900000', 'lea    0x90(%rsp),%r15'),
        41297971: ('00', ''),
        41297972: ('6666662e0f1f84', 'data16 data16 cs nopw 0x0(%rax,%rax,1)'),
        41297979: ('0000000000', ''),
        41297984: ('4c89f7', 'mov    %r14,%rdi'),
        41297987: ('4c89fe', 'mov    %r15,%rsi'),
        41297990: ('e85527ceff', 'call   0x2444fa0'),
        41297995: ('48837c241000', 'cmpq   $0x0,0x10(%rsp)'),
        41298001: ('75ed', 'jne    0x2762840'),
        41298003: ('e904ffffff', 'jmp    0x276275c'),
        41298008: ('4889c3', 'mov    %rax,%rbx'),
        41298011: ('488dbc24b00100', 'lea    0x1b0(%rsp),%rdi'),
        41298018: ('00', ''),
        41298019: ('e878e30100', 'call   0x2780be0'),
        41298024: ('4889df', 'mov    %rbx,%rdi'),
        41298027: ('e8e0e1c803', 'call   0x63f0a50'),
        41298032: ('ff154accd703', 'call   *0x3d7cc4a(%rip)'),
    },
}

PINNED_ROWS_PARTIAL = {
    'big1': {
        46549104: ('55', 'push   %rbp'),
        46549105: ('4157', 'push   %r15'),
        46549107: ('4156', 'push   %r14'),
        46549109: ('4155', 'push   %r13'),
        46549111: ('4154', 'push   %r12'),
        46549113: ('53', 'push   %rbx'),
        46549114: ('4881ec48040000', 'sub    $0x448,%rsp'),
        46549121: ('44894c247c', 'mov    %r9d,0x7c(%rsp)'),
        46549126: ('894c2414', 'mov    %ecx,0x14(%rsp)'),
        46549130: ('4889542420', 'mov    %rdx,0x20(%rsp)'),
        46549135: ('4889bc24a80200', 'mov    %rdi,0x2a8(%rsp)'),
        46549142: ('00', ''),
        46549689: ('488dbc24f00200', 'lea    0x2f0(%rsp),%rdi'),
        46549696: ('00', ''),
        46549697: ('488b742418', 'mov    0x18(%rsp),%rsi'),
        46549702: ('4c89e2', 'mov    %r12,%rdx'),
        46549705: ('488d8c24400100', 'lea    0x140(%rsp),%rcx'),
        46549712: ('00', ''),
        46549713: ('e80af0e1ff', 'call   0x2a83ae0'),
        46549970: ('488dbc24f00200', 'lea    0x2f0(%rsp),%rdi'),
        46549977: ('00', ''),
        46549978: ('e8410480ff', 'call   0x2465020'),
        46551722: ('baf8000000', 'mov    $0xf8,%edx'),
        46551727: ('488dbc24f00200', 'lea    0x2f0(%rsp),%rdi'),
        46551734: ('00', ''),
        46551735: ('4c89e6', 'mov    %r12,%rsi'),
        46551738: ('ff1548a28703', 'call   *0x387a248(%rip)'),
        46552022: ('4c89e7', 'mov    %r12,%rdi'),
        46552025: ('488db424180100', 'lea    0x118(%rsp),%rsi'),
        46552032: ('00', ''),
        46552033: ('4889da', 'mov    %rbx,%rdx'),
        46552036: ('488d8c24f00200', 'lea    0x2f0(%rsp),%rcx'),
        46552043: ('00', ''),
        46552044: ('e8bfc10701', 'call   0x3ce15b0'),
        46552181: ('baf8000000', 'mov    $0xf8,%edx'),
        46552186: ('488dbc24f00200', 'lea    0x2f0(%rsp),%rdi'),
        46552193: ('00', ''),
        46552194: ('4c89e6', 'mov    %r12,%rsi'),
        46552197: ('ff157da08703', 'call   *0x387a07d(%rip)'),
        46552203: ('83bc24f0020000', 'cmpl   $0x2,0x2f0(%rsp)'),
        46552210: ('02', ''),
        46552470: ('4c89e7', 'mov    %r12,%rdi'),
        46552473: ('488db424180100', 'lea    0x118(%rsp),%rsi'),
        46552480: ('00', ''),
        46552481: ('4c89f2', 'mov    %r14,%rdx'),
        46552484: ('488d8c24f00200', 'lea    0x2f0(%rsp),%rcx'),
        46552491: ('00', ''),
        46552492: ('e8ffbf0701', 'call   0x3ce15b0'),
    },
    'big2': {
        90060656: ('55', 'push   %rbp'),
        90060657: ('4157', 'push   %r15'),
        90060659: ('4156', 'push   %r14'),
        90060661: ('4155', 'push   %r13'),
        90060663: ('4154', 'push   %r12'),
        90060665: ('53', 'push   %rbx'),
        90060666: ('4881ec78040000', 'sub    $0x478,%rsp'),
        90060673: ('44894c247c', 'mov    %r9d,0x7c(%rsp)'),
        90060678: ('4889542410', 'mov    %rdx,0x10(%rsp)'),
        90060683: ('4889bc24100100', 'mov    %rdi,0x110(%rsp)'),
        90060690: ('00', ''),
        90060691: ('448844240f', 'mov    %r8b,0xf(%rsp)'),
        90062017: ('488b7308', 'mov    0x8(%rbx),%rsi'),
        90062021: ('4885f6', 'test   %rsi,%rsi'),
        90062024: ('0f84e80c0000', 'je     0x55e49b6'),
        90062030: ('488b5310', 'mov    0x10(%rbx),%rdx'),
        90062034: ('488dbc24600300', 'lea    0x360(%rsp),%rdi'),
        90062041: ('00', ''),
        90062042: ('e8d1b1c4ff', 'call   0x522eeb0'),
        90062047: ('48b80000000000', 'movabs $0x8000000000000000,%rax'),
        90062054: ('000080', ''),
        90063786: ('baf8000000', 'mov    $0xf8,%edx'),
        90063791: ('488dbc24600300', 'lea    0x360(%rsp),%rdi'),
        90063798: ('00', ''),
        90063799: ('4c89e6', 'mov    %r12,%rsi'),
        90063802: ('ff1548b1ef00', 'call   *0xefb148(%rip)'),
        90063808: ('83bc2460030000', 'cmpl   $0x2,0x360(%rsp)'),
        90063815: ('02', ''),
        90064086: ('4c89e7', 'mov    %r12,%rdi'),
        90064089: ('488db424280100', 'lea    0x128(%rsp),%rsi'),
        90064096: ('00', ''),
        90064097: ('4889da', 'mov    %rbx,%rdx'),
        90064100: ('488d8c24600300', 'lea    0x360(%rsp),%rcx'),
        90064107: ('00', ''),
        90064108: ('e8bfd06ffe', 'call   0x3ce15b0'),
        90064257: ('00', ''),
        90064258: ('4c89e6', 'mov    %r12,%rsi'),
        90064261: ('ff157dafef00', 'call   *0xefaf7d(%rip)'),
        90064267: ('83bc2460030000', 'cmpl   $0x2,0x360(%rsp)'),
        90064274: ('02', ''),
        90064275: ('7508', 'jne    0x55e459d'),
        90064534: ('4c89e7', 'mov    %r12,%rdi'),
        90064537: ('488db424280100', 'lea    0x128(%rsp),%rsi'),
        90064544: ('00', ''),
        90064545: ('4c89f2', 'mov    %r14,%rdx'),
        90064548: ('488d8c24600300', 'lea    0x360(%rsp),%rcx'),
        90064555: ('00', ''),
        90064556: ('e8ffce6ffe', 'call   0x3ce15b0'),
    },
    'big3': {
        90042320: ('55', 'push   %rbp'),
        90042321: ('4157', 'push   %r15'),
        90042323: ('4156', 'push   %r14'),
        90042325: ('4155', 'push   %r13'),
        90042327: ('4154', 'push   %r12'),
        90042329: ('53', 'push   %rbx'),
        90042330: ('4881ec880b0000', 'sub    $0xb88,%rsp'),
        90042337: ('4889742450', 'mov    %rsi,0x50(%rsp)'),
        90042342: ('48be0000000000', 'movabs $0x8000000000000000,%rsi'),
        90051263: ('4983fc04', 'cmp    $0x4,%r12'),
        90051267: ('7421', 'je     0x55e12e6'),
        90051269: ('488dbc24980700', 'lea    0x798(%rsp),%rdi'),
        90051276: ('00', ''),
        90051277: ('ba0f010000', 'mov    $0x10f,%edx'),
        90051282: ('488db424190400', 'lea    0x419(%rsp),%rsi'),
        90051289: ('00', ''),
        90051290: ('ff1528e2ef00', 'call   *0xefe228(%rip)'),
        90051296: ('4983fc03', 'cmp    $0x3,%r12'),
        90051300: ('7514', 'jne    0x55e12fa'),
        90051322: ('4c8dbc24e10500', 'lea    0x5e1(%rsp),%r15'),
        90051329: ('00', ''),
        90051330: ('488db424980700', 'lea    0x798(%rsp),%rsi'),
        90051337: ('00', ''),
        90051338: ('ba0f010000', 'mov    $0x10f,%edx'),
        90051343: ('4c89ff', 'mov    %r15,%rdi'),
        90051346: ('ff15f0e1ef00', 'call   *0xefe1f0(%rip)'),
        90051578: ('4c89a424980700', 'mov    %r12,0x798(%rsp)'),
        90051585: ('00', ''),
        90051586: ('8b442430', 'mov    0x30(%rsp),%eax'),
        90051590: ('888424a0070000', 'mov    %al,0x7a0(%rsp)'),
        90051597: ('488dbc24a10700', 'lea    0x7a1(%rsp),%rdi'),
        90051604: ('00', ''),
        90051605: ('4c8dbc24100400', 'lea    0x410(%rsp),%r15'),
        90051612: ('00', ''),
        90051613: ('baa7000000', 'mov    $0xa7,%edx'),
        90051618: ('4c89fe', 'mov    %r15,%rsi'),
        90051621: ('ff15dde0ef00', 'call   *0xefe0dd(%rip)'),
        90051989: ('488dbc24d80500', 'lea    0x5d8(%rsp),%rdi'),
        90051996: ('00', ''),
        90051997: ('488d8c24980700', 'lea    0x798(%rsp),%rcx'),
        90052004: ('00', ''),
        90052005: ('4889ee', 'mov    %rbp,%rsi'),
        90052008: ('4889da', 'mov    %rbx,%rdx'),
        90052011: ('e8f0167fff', 'call   0x4dd2ca0'),
    },
}

_LINE_RE = re.compile(r'^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s)+)(.*)$')


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_int(ARTIFACT_SIZE, "artifact size", 1 << 512, -(1 << 512))
    _exact_dict(BODIES, "bodies")
    _exact_pinned(BODIES, "bodies")
    _exact_dict(BUFFER_STORES, "buffer stores")
    _exact_pinned(BUFFER_STORES, "buffer stores")
    _exact_list(CA_S_STORES, "ca s stores")
    _exact_pinned(CA_S_STORES, "ca s stores")
    _exact_dict(CB2_FIELDS, "cb2 fields")
    _exact_pinned(CB2_FIELDS, "cb2 fields")
    _exact_dict(DRIVERS, "drivers")
    _exact_pinned(DRIVERS, "drivers")
    _exact_tuple(EIGHT, "eight")
    _exact_pinned(EIGHT, "eight")
    _exact_int(ELEMENT_SIZE, "element size", 1 << 512, -(1 << 512))
    _exact_tuple(EXACT_MEMCPY_FDES, "exact memcpy fdes")
    _exact_pinned(EXACT_MEMCPY_FDES, "exact memcpy fdes")
    _exact_dict(EXPECTED, "expected")
    _exact_pinned(EXPECTED, "expected")
    _exact_dict(EXPECTED_CALLERS, "expected callers")
    _exact_pinned(EXPECTED_CALLERS, "expected callers")
    _exact_tuple(EXPORTED, "exported")
    _exact_pinned(EXPORTED, "exported")
    _exact_dict(FILL_CALLS, "fill calls")
    _exact_pinned(FILL_CALLS, "fill calls")
    _exact_dict(MEMCPY_CALLS, "memcpy calls")
    _exact_pinned(MEMCPY_CALLS, "memcpy calls")
    _exact_int(MEMCPY_SLOT, "memcpy slot", 1 << 512, -(1 << 512))
    _exact_str(PACKET_ID, "packet id")
    _exact_dict(PINNED_ROWS, "pinned rows")
    _exact_pinned(PINNED_ROWS, "pinned rows")
    _exact_dict(PINNED_ROWS_PARTIAL, "pinned rows partial")
    _exact_pinned(PINNED_ROWS_PARTIAL, "pinned rows partial")
    _exact_dict(POINTER_REG, "pointer reg")
    _exact_pinned(POINTER_REG, "pointer reg")
    _exact_path(ROOT, "root")
    _exact_int(SCALE_1E14, "scale 1e14", 1 << 512, -(1 << 512))
    _exact_list(SITES, "sites")
    _exact_pinned(SITES, "sites")
    _exact_dict(STACK_BUFFERS, "stack buffers")
    _exact_pinned(STACK_BUFFERS, "stack buffers")
    if type(_LINE_RE).__name__ != "Pattern":
        raise ValueError(" line re must be an exact pattern")
    if type(_MEMFULL_RE).__name__ != "Pattern":
        raise ValueError(" memfull re must be an exact pattern")
    _exact_dict(_REG64, " reg64")
    _exact_pinned(_REG64, " reg64")
    _exact_dict(_REG_WIDTH, " reg width")
    _exact_pinned(_REG_WIDTH, " reg width")
    _exact_set(_STORE_BASES, " store bases")
    _exact_pinned(_STORE_BASES, " store bases")
    _exact_set(_XMM_STORES, " xmm stores")
    _exact_pinned(_XMM_STORES, " xmm stores")

def _hx(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return f'0x{value:x}'


def _section_bytes(data, secs, start, end):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    for sec in secs:
        if sec['type'] != 8 and sec['address'] <= start and end <= sec['address'] + sec['size']:
            off = sec['offset'] + (start - sec['address'])
            return data[off:off + end - start]
    raise AssertionError(f'no file-backed section covers {start:#x}..{end:#x}')


def _digest(data, secs, start, end):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    return hashlib.sha256(_section_bytes(data, secs, start, end)).hexdigest()


def _decode(data, secs, start, end):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    body = _section_bytes(data, secs, start, end)
    handle = tempfile.NamedTemporaryFile(suffix='.bin', delete=False)
    try:
        handle.write(body)
        handle.close()
        out = subprocess.check_output(
            ['objdump', '-D', '-b', 'binary', '-m', 'i386:x86-64',
             f'--adjust-vma={start:#x}', handle.name], text=True)
    finally:
        Path(handle.name).unlink()
    _foundation_decode(out, start, end, body)
    rows = {}
    for line in out.splitlines():
        match = _LINE_RE.match(line)
        if match:
            rows[int(match.group(1), 16)] = (
                re.sub(r'\s', '', match.group(2)),
                match.group(3).strip().split('#')[0].rstrip())
    return rows


def _check_pins(rows, pins, what):
    if type(rows) is bool or type(rows) is float or (isinstance(rows, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(rows) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("rows must be exact")
    if type(pins) is bool or type(pins) is float or (isinstance(pins, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(pins) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("pins must be exact")
    _exact_str(what, "what")
    if rows != pins:
        for address in sorted(set(rows) | set(pins)):
            if rows.get(address) != pins.get(address):
                raise AssertionError(
                    f'{what} instruction at {address:#x} differs: '
                    f'{rows.get(address)!r} != {pins.get(address)!r}')
        raise AssertionError(f'{what} instructions differ')
    return rows


def _check_pins_subset(rows, pins, what):
    if type(rows) is bool or type(rows) is float or (isinstance(rows, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(rows) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("rows must be exact")
    if type(pins) is bool or type(pins) is float or (isinstance(pins, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(pins) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("pins must be exact")
    _exact_str(what, "what")
    for address, want in pins.items():
        if rows.get(address) != want:
            raise AssertionError(
                f'{what} instruction at {address:#x} differs: '
                f'{rows.get(address)!r} != {want!r}')
    return rows


def _rela_entries(data, secs):
    """All (offset, type, sym, addend) tuples from SHT_RELA sections."""
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    entries = []
    for sec in secs:
        if sec['type'] != 4:
            continue
        blob = _section_bytes(data, secs, sec['address'],
                              sec['address'] + sec['size'])
        for off in range(0, len(blob) - 23, 24):
            r_offset, r_info, r_addend = struct.unpack_from('<QQq', blob, off)
            entries.append((r_offset, r_info & 0xFFFFFFFF, r_info >> 32,
                            r_addend))
    return entries


def _dynsym_name(data, secs, index):
    """Resolve a .dynsym index to its symbol name via sh_link."""
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize = struct.unpack_from('<H', data, 58)[0]
    dynsym_idx = next(i for i, s in enumerate(secs) if s['type'] == 11)
    link = struct.unpack_from('<I', data, shoff + dynsym_idx * entsize + 40)[0]
    dynsym = secs[dynsym_idx]
    dynstr = secs[link]
    st_name = struct.unpack_from(
        '<I', data, dynsym['offset'] + index * 24)[0]
    table = _section_bytes(data, secs, dynstr['address'],
                           dynstr['address'] + dynstr['size'])
    end = table.find(b'\0', st_name)
    return table[st_name:end].decode('utf-8')


def _slot_fact(data, secs, relas, slot, want_type, want_addend=None,
               want_sym=None):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    if type(relas) not in (list, tuple):
        raise ValueError("relas must be an exact list or tuple")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    _exact_int(want_type, "want_type", 1 << 512, -(1 << 512))
    if want_addend is not None:
        _exact_int(want_addend, "want_addend", 1 << 512, -(1 << 512))
    if want_sym is not None:
        _exact_str(want_sym, "want_sym")
    hits = [e for e in relas if e[0] == slot]
    if len(hits) != 1:
        raise AssertionError(f'slot {_hx(slot)} has {len(hits)} relocations')
    _off, rtype, sym, addend = hits[0]
    if rtype != want_type:
        raise AssertionError(f'slot {_hx(slot)} relocation type is {rtype}')
    fact = {'slot': _hx(slot), 'rela_type': rtype}
    if want_addend is not None:
        if addend != want_addend:
            raise AssertionError(
                f'slot {_hx(slot)} relocation addend is {_hx(addend)}')
        fact['rela_addend'] = _hx(addend)
    if want_sym is not None:
        name = _dynsym_name(data, secs, sym)
        if name != want_sym:
            raise AssertionError(
                f'slot {_hx(slot)} binds {name!r}, not {want_sym!r}')
        fact['symbol'] = name
    content = struct.unpack_from(
        '<Q', _section_bytes(data, secs, slot, slot + 8), 0)[0]
    if content != 0:
        raise AssertionError(f'slot {_hx(slot)} initialised content is not zero')
    fact['initialised_content'] = '0x0'
    return fact


_REG64 = {}
for _full, _base in [('rax', 'rax'), ('eax', 'rax'), ('ax', 'rax'),
                     ('al', 'rax'), ('ah', 'rax'), ('rbx', 'rbx'),
                     ('ebx', 'rbx'), ('bx', 'rbx'), ('bl', 'rbx'),
                     ('bh', 'rbx'), ('rcx', 'rcx'), ('ecx', 'rcx'),
                     ('cx', 'rcx'), ('cl', 'rcx'), ('ch', 'rcx'),
                     ('rdx', 'rdx'), ('edx', 'rdx'), ('dx', 'rdx'),
                     ('dl', 'rdx'), ('dh', 'rdx'), ('rsi', 'rsi'),
                     ('esi', 'rsi'), ('si', 'rsi'), ('sil', 'rsi'),
                     ('rdi', 'rdi'), ('edi', 'rdi'), ('di', 'rdi'),
                     ('dil', 'rdi'), ('rbp', 'rbp'), ('ebp', 'rbp'),
                     ('bp', 'rbp'), ('bpl', 'rbp'), ('rsp', 'rsp'),
                     ('esp', 'rsp'), ('sp', 'rsp'), ('spl', 'rsp')]:
    _REG64[_full] = _base
for _i in range(8, 16):
    for _suf in ('', 'd', 'w', 'b'):
        _REG64[f'r{_i}{_suf}'] = f'r{_i}'

_REG_WIDTH = {}
for _base in ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp'):
    _REG_WIDTH[_base] = 8
for _i in range(8, 16):
    _REG_WIDTH[f'r{_i}'] = 8
for _n32 in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'):
    _REG_WIDTH[_n32] = 4
for _i in range(8, 16):
    _REG_WIDTH[f'r{_i}d'] = 4
    _REG_WIDTH[f'r{_i}w'] = 2
    _REG_WIDTH[f'r{_i}b'] = 1
for _n16 in ('ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'sp'):
    _REG_WIDTH[_n16] = 2
for _n8 in ('al', 'ah', 'bl', 'bh', 'cl', 'ch', 'dl', 'dh',
            'sil', 'dil', 'bpl', 'spl'):
    _REG_WIDTH[_n8] = 1

_MEMFULL_RE = re.compile(
    r'^(-?0x[0-9a-f]+)?\(%([a-z0-9]+)(?:,%([a-z0-9]+)(?:,([0-9]+))?)?\)$')
_STORE_BASES = {'mov', 'movabs', 'movups', 'movaps', 'movdqa', 'movdqu',
                'movupd', 'movapd', 'movsd', 'movss'}
_XMM_STORES = {'movups', 'movaps', 'movdqa', 'movdqu', 'movupd', 'movapd'}


def _split_ops(text):
    _exact_str(text, "text")
    parts = text.split(None, 1)
    if len(parts) < 2:
        return (parts[0] if parts else ''), []
    ops, depth, cur = [], 0, ''
    for ch in parts[1]:
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        if ch == ',' and depth == 0:
            ops.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        ops.append(cur.strip())
    return parts[0], ops


def _base_mnem(mnem):
    _exact_str(mnem, "mnem")
    if mnem in _STORE_BASES:
        return mnem
    if mnem and mnem[-1] in 'bwlq' and mnem[:-1] in _STORE_BASES:
        return mnem[:-1]
    return mnem


def _store_width(mnem, base_mnem, src_tok):
    _exact_str(mnem, "mnem")
    _exact_str(base_mnem, "base_mnem")
    _exact_str(src_tok, "src_tok")
    if base_mnem in _XMM_STORES:
        return 16
    if mnem != base_mnem and mnem[-1] in 'bwlq':
        return {'b': 1, 'w': 2, 'l': 4, 'q': 8}[mnem[-1]]
    if src_tok.startswith('%xmm'):
        return 16
    if src_tok.startswith('%'):
        return _REG_WIDTH.get(src_tok[1:], 8)
    return 8


def _stores(rows):
    """All stores to memory: (addr, disp, base_reg, width, text)."""
    if type(rows) is bool or type(rows) is float or (isinstance(rows, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(rows) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("rows must be exact")
    out = []
    for addr in sorted(rows):
        _b, text = rows[addr]
        mnem, ops = _split_ops(text)
        base_mnem = _base_mnem(mnem)
        if base_mnem not in _STORE_BASES or len(ops) < 2:
            continue
        match = _MEMFULL_RE.match(ops[-1])
        if not match:
            continue
        disp = int(match.group(1), 16) if match.group(1) else 0
        if match.group(1) and match.group(1).startswith('-'):
            disp = -int(match.group(1)[1:], 16)
        base = _REG64.get(match.group(2), match.group(2))
        out.append((addr, disp, base,
                    _store_width(mnem, base_mnem, ops[0]), text))
    return out


def _slot_calls(rows, slot):
    """Addresses of `call *disp(%rip)` rows whose target is `slot`."""
    if type(rows) is bool or type(rows) is float or (isinstance(rows, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(rows) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("rows must be exact")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    out = []
    for addr in sorted(rows):
        raw, text = rows[addr]
        if raw.startswith('ff15') and len(raw) == 12:
            disp = struct.unpack('<i', bytes.fromhex(raw[4:]))[0]
            if addr + 6 + disp == slot:
                out.append(addr)
    return out


def _binding_before(rows, reg, before, window=8):
    """Most recent binding of %reg within `window` rows before `before`.

    Returns ('stack', disp) for an rsp-relative lea, the source
    register name for a register move, the immediate for a constant
    load, or None when no binding is found in the window.
    """
    if type(rows) is bool or type(rows) is float or (isinstance(rows, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(rows) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("rows must be exact")
    _exact_str(reg, "reg")
    _exact_int(before, "before", 1 << 512, -(1 << 512))
    _exact_int(window, "window", 1 << 512, -(1 << 512))
    addrs = [a for a in sorted(rows) if a < before][-window:]
    found = {}
    for addr in addrs:
        _b, text = rows[addr]
        mnem, ops = _split_ops(text)
        if len(ops) < 2:
            continue
        dst = ops[-1]
        if not dst.startswith('%'):
            continue
        dst_reg = _REG64.get(dst[1:])
        if dst_reg is None:
            continue
        src = ops[0]
        lea = _MEMFULL_RE.match(src)
        if mnem == 'lea' and lea and _REG64.get(lea.group(2)) == 'rsp' \
                and not lea.group(3):
            disp = int(lea.group(1), 16) if lea.group(1) else 0
            found[dst_reg] = ('stack', disp)
        elif src.startswith('%'):
            src_reg = _REG64.get(src[1:])
            if src_reg in found:
                found[dst_reg] = found[src_reg]
            else:
                found[dst_reg] = ('reg', src_reg)
        elif src.startswith('$'):
            found[dst_reg] = ('imm', int(src[1:], 16))
        else:
            found.pop(dst_reg, None)
    got = found.get(reg)
    if got is None:
        return None
    kind, value = got
    if kind == 'stack':
        return value
    if kind == 'imm':
        return value
    return value


def _memcpy_args(rows, call_addr):
    """(dst, src, size) for a memcpy-slot call from its setup rows."""
    if type(rows) is bool or type(rows) is float or (isinstance(rows, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(rows) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("rows must be exact")
    _exact_int(call_addr, "call_addr", 1 << 512, -(1 << 512))
    dst = _binding_before(rows, 'rdi', call_addr)
    src = _binding_before(rows, 'rsi', call_addr)
    size = _binding_before(rows, 'rdx', call_addr)
    return dst, src, size


def _value_writes(rows, reg, before):
    """Addresses of value writes to %reg before `before` (push/pop of
    the callee-save frame excluded)."""
    if type(rows) is bool or type(rows) is float or (isinstance(rows, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(rows) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("rows must be exact")
    _exact_str(reg, "reg")
    _exact_int(before, "before", 1 << 512, -(1 << 512))
    aliases = {name for name, base in _REG64.items() if base == reg}
    out = []
    for addr in sorted(rows):
        if addr >= before:
            break
        _b, text = rows[addr]
        mnem, ops = _split_ops(text)
        if mnem in ('push', 'pop') or not ops:
            continue
        dst = ops[-1]
        if dst.startswith('%') and dst[1:] in aliases:
            out.append(addr)
    return out


def _e8_callers(data, secs, ordered, targets):
    """Binary-wide E8 census: target -> [(site, (fde_start, fde_end))]."""
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    if type(ordered) not in (list, tuple):
        raise ValueError("ordered must be an exact list or tuple")
    if type(targets) is bool or type(targets) is float or (isinstance(targets, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(targets) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("targets must be exact")
    text_sec = next(s for s in secs if s['name'] == '.text')
    tbody = _section_bytes(data, secs, text_sec['address'],
                           text_sec['address'] + text_sec['size'])
    tva = text_sec['address']
    starts = [o['start'] for o in ordered]
    import bisect

    def fde_of(va):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and ordered[i]['start'] <= va < ordered[i]['end']:
            return (ordered[i]['start'], ordered[i]['end'])
        return None

    want = {v: k for k, v in targets.items()}
    hits = {k: [] for k in targets}
    pos = 0
    while True:
        j = tbody.find(b'\xe8', pos)
        if j < 0:
            break
        rel = struct.unpack_from('<i', tbody, j + 1)[0]
        tgt = tva + j + 5 + rel
        if tgt in want:
            hits[want[tgt]].append((tva + j, fde_of(tva + j)))
        pos = j + 1
    return hits


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    secs = sections(data)
    summary, ordered, _gaps = fde_extents(data)
    by_start = {o['start']: o for o in ordered}
    all_bodies = dict(DRIVERS)
    all_bodies.update(BODIES)
    for name, body in all_bodies.items():
        start, end = body['range']
        if start not in by_start or by_start[start]['end'] != end:
            raise AssertionError(f'{name} range is not an FDE extent')
        if _digest(data, secs, start, end) != body['sha256']:
            raise AssertionError(f'{name} differs from its pinned digest')
    decoded = {}
    for name, body in BODIES.items():
        start, end = body['range']
        rows = _decode(data, secs, start, end)
        if name in PINNED_ROWS:
            _check_pins(rows, PINNED_ROWS[name], name)
        if name in PINNED_ROWS_PARTIAL:
            _check_pins_subset(rows, PINNED_ROWS_PARTIAL[name], name)
        decoded[name] = rows
    relas = _rela_entries(data, secs)
    slots = {'memcpy': _slot_fact(data, secs, relas, MEMCPY_SLOT, 6,
                                  want_sym='memcpy')}
    targets = {name: body['range'][0] for name, body in DRIVERS.items()}
    callers = _e8_callers(data, secs, ordered, targets)
    call_graph = {}
    for name in DRIVERS:
        got = sorted((site, fde[0]) for site, fde in callers[name])
        want = sorted(EXPECTED_CALLERS[name])
        if got != want:
            raise AssertionError(
                f'E8 callers of {name} differ: {got!r} != {want!r}')
        call_graph[name] = [
            {'site': _hx(site),
             'caller_fde': [_hx(fde[0]), _hx(fde[1])]
             } for site, fde in sorted(callers[name])]

    counters = {'bodies': len(all_bodies),
                'rows': sum(len(r) for r in decoded.values()),
                'sites': sum(len(v) for v in call_graph.values()),
                'kind_a': 0, 'kind_b': 0, 'kind_c': 0,
                'pointer_stores': 0, 'helper_rdx_stores': 0,
                'ca_s_tail_stores': 0}
    site_records = []
    fde_records = {}

    # (c)-kind FDEs: no store through the element register, and the
    # register's only value write before the site is its binding.
    bind_expect = {'jc1': [0x2a89516], 'jc2': [0x55a07f6],
                   'jc3': [0x55a12f6], 's1': [0x369a3dc], 's2': [],
                   's3': [0x3f10ae1]}
    for name, reg in POINTER_REG.items():
        rows = decoded[name]
        stores = [s for s in _stores(rows) if s[2] == reg]
        counters['pointer_stores'] += len(stores)
        if stores:
            raise AssertionError(
                f'{name} stores through its element register %{reg}: '
                f'{stores!r}')
        site = next(s['site'] for s in SITES if s['fde'] == name)
        writes = _value_writes(rows, reg, site)
        if writes != bind_expect[name]:
            raise AssertionError(
                f'{name} value writes to %{reg} before its site differ: '
                f'{writes!r} != {bind_expect[name]!r}')
        fde_records[name] = {
            'stores_through_element_register': 0,
            'value_writes_before_site': [_hx(a) for a in writes]}
    for name in ('jc1', 'jc2', 'jc3'):
        site = next(s['site'] for s in SITES if s['fde'] == name)
        text = decoded[name][site + 5][1]
        if 'add' not in text or '0xb0' not in text or '%rbp' not in text:
            raise AssertionError(
                f'{name} post-call cursor step at {site + 5:#x} is '
                f'unexpected: {text!r}')

    # ca + helper_ca: the helper never stores through its rdx query
    # record; ca's query-record stores are exactly the censused 12 and
    # none touches the S tail that would feed element +0x78..+0x98 if
    # the query were the element (it is not: the element is staged
    # from the helper's result record).
    helper_stores = _stores(decoded['helper_ca'])
    rdx_stores = [s for s in helper_stores if s[2] == 'rdx']
    counters['helper_rdx_stores'] = len(rdx_stores)
    if rdx_stores:
        raise AssertionError(
            f'helper_ca stores through %rdx: {rdx_stores!r}')
    ca_stores = _stores(decoded['ca'])
    s_stores = sorted(s[0] for s in ca_stores if s[2] == 'rsp'
                      and s[1] < 0x100 and s[1] + s[3] > 0x20)
    if s_stores != CA_S_STORES:
        raise AssertionError(
            f'ca query-record stores differ: {s_stores!r}')
    tail = [s for s in ca_stores if s[2] == 'rsp'
            and s[1] < 0xb8 and s[1] + s[3] > 0x90]
    counters['ca_s_tail_stores'] = len(tail)
    if tail:
        raise AssertionError(f'ca stores into the S tail: {tail!r}')
    fde_records['ca'] = {
        'query_record_stores': [_hx(a) for a in s_stores],
        'query_record_tail_stores': 0}
    fde_records['helper_ca'] = {
        'stores_through_rdx': 0,
        'result_record_memcpy': '0x118 bytes into rdi at 0x2762756'}

    # Stack-buffer FDEs: direct stores into the element buffer and its
    # memcpy fills are exactly the censused sets.
    for name, base in STACK_BUFFERS.items():
        rows = decoded[name]
        buf_stores = [s for s in _stores(rows) if s[2] == 'rsp'
                      and s[1] < base + ELEMENT_SIZE
                      and s[1] + s[3] > base]
        stores = sorted(s[0] for s in buf_stores)
        if stores != BUFFER_STORES[name]:
            raise AssertionError(
                f'{name} element-buffer stores differ: {stores!r} != '
                f'{BUFFER_STORES[name]!r}')
        got = []
        for addr in _slot_calls(rows, MEMCPY_SLOT):
            args = _memcpy_args(rows, addr)
            got.append((addr,) + args)
        want = [tuple(w) for w in MEMCPY_CALLS[name]]
        if name in EXACT_MEMCPY_FDES:
            if got != want:
                raise AssertionError(
                    f'{name} memcpy calls differ: {got!r} != {want!r}')
        else:
            for w in want:
                if w not in got:
                    raise AssertionError(
                        f'{name} memcpy calls miss {w!r}: {got!r}')
        covered = set()
        for _a, disp, _base, width, _t in buf_stores:
            for field in EIGHT:
                if disp <= base + field < disp + width:
                    covered.add(field)
        rec = fde_records.setdefault(name, {})
        rec.update({
            'element_buffer_rsp': _hx(base),
            'direct_stores': [_hx(a) for a in stores],
            'memcpy_calls': [
                {'site': _hx(a),
                 'dst': _hx(d) if isinstance(d, int) else d,
                 'src': _hx(s) if isinstance(s, int) else s,
                 'size': _hx(n) if isinstance(n, int) else n}
                for a, d, s, n in got],
            'eight_fields_covered_by_direct_stores':
                [_hx(f) for f in sorted(covered)]})
    # helper_ca's own memcpy calls (its result-record production).
    hgot = []
    for addr in _slot_calls(decoded['helper_ca'], MEMCPY_SLOT):
        hgot.append((addr,) + _memcpy_args(decoded['helper_ca'], addr))
    hwant = [tuple(w) for w in MEMCPY_CALLS['helper_ca']]
    if hgot != hwant:
        raise AssertionError(
            f'helper_ca memcpy calls differ: {hgot!r} != {hwant!r}')
    fde_records['helper_ca']['memcpy_calls'] = [
        {'site': _hx(a), 'dst': _hx(d) if isinstance(d, int) else d,
         'src': _hx(s) if isinstance(s, int) else s,
         'size': _hx(n) if isinstance(n, int) else n}
        for a, d, s, n in hgot]
    # cb2 covers all eight fields with direct stores; the buffer FDEs
    # other than cb2 cover none of them.
    cb2_cov = fde_records['cb2']['eight_fields_covered_by_direct_stores']
    if cb2_cov != [_hx(f) for f in EIGHT]:
        raise AssertionError(f'cb2 field coverage differs: {cb2_cov!r}')
    for name in ('ca', 'big1', 'big2', 'big3'):
        cov = fde_records[name]['eight_fields_covered_by_direct_stores']
        if name == 'ca':
            continue
        if cov:
            raise AssertionError(
                f'{name} direct stores cover element fields: {cov!r}')
    # big3's pre-call writes cover the whole element exactly.
    big3_writes = [(0x798, 8), (0x7a0, 1), (0x7a1, 0xa7)]
    span = sorted(big3_writes)
    pos = 0x798
    for disp, width in span:
        if disp != pos:
            raise AssertionError('big3 element coverage has a gap')
        pos += width
    if pos != 0x798 + ELEMENT_SIZE:
        raise AssertionError('big3 element coverage is incomplete')
    # big1/big2 decode fills that receive the element buffer as rdi.
    for name, want in FILL_CALLS.items():
        rows = decoded[name]
        got = []
        for addr in sorted(rows):
            _b, text = rows[addr]
            mnem, ops = _split_ops(text)
            if mnem != 'call' or not ops:
                continue
            try:
                target = int(ops[0], 16)
            except ValueError:
                continue
            if _binding_before(rows, 'rdi', addr) == STACK_BUFFERS[name]:
                got.append((addr, target))
        if got != want:
            raise AssertionError(
                f'{name} fill calls differ: {got!r} != {want!r}')
        fde_records[name]['decode_fill_calls'] = [
            {'site': _hx(a), 'target': _hx(t)} for a, t in got]

    for entry in SITES:
        counters[f"kind_{entry['kind']}"] += 1
        site_records.append({
            'site': _hx(entry['site']), 'driver': entry['driver'],
            'caller_fde': entry['fde'], 'kind': entry['kind'],
            'element_argument': entry['element'],
            'boundary': entry['boundary']})
    if counters != EXPECTED:
        raise AssertionError(f'counters differ: {counters!r} != {EXPECTED!r}')

    bodies_record = {}
    for name, body in all_bodies.items():
        start, end = body['range']
        bodies_record[name] = {
            'role': body['role'], 'range': [_hx(start), _hx(end)],
            'size': end - start, 'sha256': body['sha256']}
    records = {
        'packet': PACKET_ID,
        'node': {
            'artifact_sha256': ARTIFACT_SHA256,
            'artifact_size': ARTIFACT_SIZE,
            'authenticated_fdes': len(ordered),
        },
        'question': (
            'PR #2564 pinned the four insert-or-assign drivers and '
            'showed the 0xb0-byte element reaches them as a '
            'caller-supplied argument that is only forwarded or '
            'copied wholesale.  Who fills that argument at each of '
            'the drivers\' 13 direct E8 call sites?'),
        'duplicate_gate': (
            'open-PR sweep of lalalune/hyperliquid-source for the '
            'four driver addresses (2dc3900, 3ce15b0, 3f1a150, '
            '4dd2ca0), the boundary FDE addresses (2c62590, 36a1330, '
            '55defd0, 55e3770, 2c64870) and the phrase "element '
            'argument": no hits beyond the RE-006 predecessor packets '
            '(#2542, #2558, #2561, #2564); no open PR traces who '
            'fills the drivers\' element argument.'),
        'slots': slots,
        'bodies': bodies_record,
        'boundary': {
            'statement': (
                'the 13 direct E8 call sites of the four drivers, '
                're-derived binary-wide; identical to PR #2564\'s '
                'boundary census'),
            'driver_callers': call_graph},
        'sites': site_records,
        'fde_evidence': fde_records,
        'field_attribution_cb2': {
            _hx(field): {'stores': [_hx(a) for a in addrs],
                         'source': source}
            for field, (addrs, source) in CB2_FIELDS.items()},
        'ca_note': (
            'in FDE 0x2c62590 the 12 per-field stack stores build the '
            'lookup helper\'s QUERY record at [rsp+0x20] (the helper '
            'reads exactly those offsets through rdx and stores '
            'nothing through rdx); the element at [rsp+0x218] is '
            'staged from the helper\'s 0x118-byte RESULT record at '
            '[rsp+0x100]: tag qword stored directly, and bytes '
            '[8, 0xb0) copied through two memcpys (result+8 -> query '
            'buffer, 0xe0 bytes, at 0x2c62678; query buffer -> '
            'element+8, 0xa8 bytes, at 0x2c626b4), so element byte m '
            'equals result-record byte m for every m in [0, 0xb0)'),
        'driver_signature_note': (
            'caller_a, caller_b1 and caller_c take the element as '
            'the 4th argument (rcx; each saves rcx first in its '
            'prologue); caller_b2 takes it as the 3rd argument '
            '(rdx): its call site passes the element in rdx and its '
            'pinned body memcpys 0xb0 bytes from rdx on the miss '
            'arm.  This refines PR #2564\'s collective "4th '
            'argument" phrasing.'),
        'counters': counters,
        'verdict': (
            'of the 13 boundary sites, exactly one FDE fills the '
            'element per-field: 0x36a1330, on caller_b2\'s site, '
            'storing all eight join-callee fields on its stack '
            '(+0x40 = 0, +0x58 = 10^14, +0x60 = 0, +0x78 = 10^14, '
            '+0x80/+0x88/+0x90/+0x98 copied from its own incoming '
            'element argument at +0x8..+0x28).  Six sites pass an '
            'incoming argument unchanged (the three join-consumer '
            'clones\' 5th-argument array cursor; three adapters\' '
            '3rd/4th/1st arguments), and six stage a wholesale copy '
            '(the lookup helper\'s result record in 0x2c62590; the '
            'r12 record in 0x2c64870 and 0x55e3770, two sites each; '
            'the [rsp+0x410] record in 0x55defd0).  The first '
            'per-field writer above the remaining sites is whoever '
            'produces those incoming arrays, argument structs and '
            'records.'),
        'extractor': 'tools/element_argument_static.py',
    }
    return records


def _frames(data):
    _exact_image_data(data, "data")
    retained = {tuple(b['range']) for b in BODIES.values()}
    retained.update(tuple(b['range']) for b in DRIVERS.values())
    handle = tempfile.NamedTemporaryFile(suffix='.elf', delete=False)
    try:
        handle.write(data)
        handle.close()
        out = subprocess.check_output(
            ['readelf', '--debug-dump=frames', handle.name], text=True)
    finally:
        Path(handle.name).unlink()
    lines = []
    for line in out.splitlines():
        if ' FDE ' not in line:
            continue
        match = re.search(r'pc=([0-9a-f]+)\.\.([0-9a-f]+)', line)
        if match and (int(match.group(1), 16),
                      int(match.group(2), 16)) in retained:
            lines.append(line)
    if len(lines) != len(retained):
        raise AssertionError(
            f'frames cover {len(lines)} of {len(retained)} FDEs')
    return '\n'.join(lines) + '\n'


def _body_export(data, start, end):
    _exact_image_data(data, "data")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    handle = tempfile.NamedTemporaryFile(suffix='.elf', delete=False)
    try:
        handle.write(data)
        handle.close()
        out = subprocess.check_output(
            ['objdump', '-d', '-M', 'intel', '--insn-width=16',
             f'--start-address={start:#x}', f'--stop-address={end:#x}',
             handle.name], text=True)
    finally:
        Path(handle.name).unlink()
    return out.replace(handle.name, '<authenticated-node115>')


def _export_name(name, start, end):
    _exact_str(name, "name")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    return f'{name}_full_body_{start:x}_{end:x}_objdump.txt'


class PacketError(AssertionError):
    """The artifact does not authenticate against node 115."""


def generate(data, out_dir):
    _exact_image_data(data, "data")
    _exact_path_or_text(out_dir, "out_dir")
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != ARTIFACT_SHA256 \
            or len(data) != ARTIFACT_SIZE:
        raise PacketError('artifact SHA-256 mismatch')
    records = analyze(data)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / 'records.json').write_text(
        json.dumps(records, indent=1, sort_keys=True) + '\n')
    (out_dir / 'frames.txt').write_text(_frames(data))
    for name in EXPORTED:
        start, end = BODIES[name]['range']
        (out_dir / _export_name(name, start, end)).write_text(
            _body_export(data, start, end))
    return records


def main(argv):
    _exact_argv(argv)
    _exact_tables()
    if len(argv) != 3 or argv[1] != 'generate':
        raise SystemExit(
            'usage: element_argument_static.py generate <out-dir>')
    artifact = ROOT / 'artifacts/node/115/hl-node'
    generate(artifact.read_bytes(), argv[2])
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
