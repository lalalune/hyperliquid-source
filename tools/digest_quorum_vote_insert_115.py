#!/usr/bin/env python3
"""Bind who adds votes into the node #115 digest quorum store (64th stage).

Continues the digest quorum store packets (open PRs #6049, #6051). #6051
found that the walker 0x5374b70 resolves the per-height values in store
+0x18 by a 2/3 stake predicate. This tool binds the path that adds a vote:

1. four handlers check a signed vote message and call a store update:
   0x5862560 (layout A) and 0x5862770 (layout B) call 0x5afa7f0 on store
   box +0x3d98 / +0x4908; 0x5869400 (A) and 0x5869610 (B) call 0x5afadd0 on
   the second store box +0x3e50 / +0x49c0. Layout B offsets are layout A
   plus 0xb70 (#6006);
2. each handler hashes the message through 0x38d2920 (serialise, then
   BLAKE3 update/finalize via slots 0x64df510 / 0x64df518), passes the
   message +0x28 and that hash to slot 0x64e0ad8 (0x1536a90), returns error
   tag 0x7e on Err, compares the returned 20 bytes with the sender (r15)
   and returns error tag 0x12e on mismatch, and rejects height
   >= 0x0ccccccccccccccc;
3. the handler builds a record at rsp+0xb0: +0x0 message +0x28, +0x8 the
   height, +0x10..+0x30 message +0x0..+0x20 (the digest), +0x30..+0x44 the
   20-byte sender, and passes r8 = box +0x3f08 (B +0x4a78), r9 = box +0xd88
   (B +0x18f8), ecx = box byte +0xb9a (B +0x170a);
4. 0x5afa7f0 calls slot 0x64e6470 (0x3c3a3f0) with (r9, ecx, sender); when
   store byte +0x90 is 0, the record height equals box +0x10 and that call
   returned true, it sets store +0x91 = 1 and copies the digest to store
   +0x92..+0xb2; it looks the sender up in a B-tree at r9 +0x30 keyed by
   20-byte memcmp; it calls slot 0x64e6478 (0x36ca5b0) with [r8+0x58] and
   the sender (tag 0x1a2 + 32 bytes); then 0x57c9430(store, height,
   digest) and the vote insert 0x537b870(store, height, ...), the only call
   of 0x537b870, which takes store +0x18 at 0x537b96c;
5. 0x5afa7f0 returns tag 0x1a2 (byte +0x2 = changed), or 0x95.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import bisect
import struct
import sys
from pathlib import Path
from types import MappingProxyType

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import SHA256, fixed, render, rip_target, text

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-digest-quorum-vote-insert-115'

HANDLER_A, HANDLER_B, HANDLER2_A, HANDLER2_B = 0x5862560, 0x5862770, 0x5869400, 0x5869610
UPDATE, UPDATE2, VOTE_INSERT, MSG_HASH = 0x5afa7f0, 0x5afadd0, 0x537b870, 0x38d2920

FIXED = MappingProxyType({
    # handler A: hash, recover, compare, height bound
    0x58625b1: 'e86a0307fe',                    # call 0x38d2920
    0x58625c1: 'ff1511e5c700',                  # call [slot 0x64e0ad8]
    0x58625c7: '807c242001',                    # cmp byte [rsp+0x20], 1  (Err)
    0x58625d3: '66b97e00',                      # mov cx, 0x7e
    0x586260d: 'f3410f6f0f',                    # movdqu xmm1, [r15]       (sender 0..16)
    0x586261c: '66410f6e5710',                  # movd xmm2, [r15+0x10]    (sender 16..20)
    0x586262e: '3dffff0000',                    # cmp eax, 0xffff
    0x5862633: '7424',                          # je -> equal
    0x5862635: '66b92e01',                      # mov cx, 0x12e
    0x5862659: '48b8cccccccccccccc0c',          # movabs rax, 0x0ccccccccccccccc
    0x5862663: '4939c6',                        # cmp r14, rax
    0x5862666: '0f8399000000',                  # jae -> reject
    # handler A: record and store arguments
    0x5862671: '488db2983d0000',                # lea rsi, [rdx+0x3d98]
    0x5862678: '4c89b424b8000000',              # mov [rsp+0xb8], r14      (height)
    0x5862680: '410f104500',                    # movups xmm0, [r13]       (digest 0..16)
    0x586268b: '0f118424c0000000',              # movups [rsp+0xc0], xmm0
    0x586269c: '4c89a424b0000000',              # mov [rsp+0xb0], r12      (message +0x28)
    0x58626a4: 'f3410f6f07',                    # movdqu xmm0, [r15]
    0x58626a9: 'f30f7f8424e0000000',            # movdqu [rsp+0xe0], xmm0  (sender)
    0x58626bd: '4c8d82083f0000',                # lea r8, [rdx+0x3f08]
    0x58626c4: '4c8d8a880d0000',                # lea r9, [rdx+0xd88]
    0x58626cb: '0fb68a9a0b0000',                # movzx ecx, byte [rdx+0xb9a]
    # handler B
    0x5862881: '488db208490000',                # lea rsi, [rdx+0x4908]
    0x58628cd: '4c8d82784a0000',                # lea r8, [rdx+0x4a78]
    0x58628d4: '4c8d8af8180000',                # lea r9, [rdx+0x18f8]
    0x58628db: '0fb68a0a170000',                # movzx ecx, byte [rdx+0x170a]
    # second-store handlers
    0x5869511: '488db2503e0000',                # lea rsi, [rdx+0x3e50]
    0x5869721: '488db2c0490000',                # lea rsi, [rdx+0x49c0]
    # message hash: BLAKE3 update / finalize slots
    0x38d2a23: 'ff15e7cac002',                  # call [slot 0x64df510]
    0x38d2a31: 'ff15e1cac002',                  # call [slot 0x64df518]
    # update 0x5afa7f0
    0x5afa812: '4c8b6208',                      # mov r12, [rdx+0x8]       (height)
    0x5afa843: '4983c530',                      # add r13, 0x30            (sender)
    0x5afa847: '4c89cf',                        # mov rdi, r9
    0x5afa84a: '89ce',                          # mov esi, ecx
    0x5afa84f: 'ff151bbc9e00',                  # call [slot 0x64e6470]
    0x5afa857: '4180be9000000000',              # cmp byte [r14+0x90], 0
    0x5afa869: '4c3b6010',                      # cmp r12, [rax+0x10]      (box initial height)
    0x5afa874: '41c6869100000001',              # mov byte [r14+0x91], 1
    0x5afa88a: 'f3410f7f8692000000',            # movdqu [r14+0x92], xmm0  (digest)
    0x5afa8a5: '4c8d7330',                      # lea r14, [rbx+0x30]      (r9 +0x30 map)
    0x5afa8b9: 'ff1559a69e00',                  # call [slot 0x64e4f18]
    0x5afa945: '4c8d7e14',                      # lea r15, [rsi+0x14]      (20-byte keys)
    0x5afa949: 'ba14000000',                    # mov edx, 0x14            (memcmp length)
    0x5afa9dc: '488b4e58',                      # mov rcx, [rsi+0x58]
    0x5afa9e8: 'ff158aba9e00',                  # call [slot 0x64e6478]
    0x5afa9ee: '66817c2460a201',                # cmp word [rsp+0x60], 0x1a2
    0x5afad05: '0f954502',                      # setne byte [rbp+0x2]
    0x5afad09: '66b8a201',                      # mov ax, 0x1a2
    0x5afad26: '66b89500',                      # mov ax, 0x95
    # vote insert takes store +0x18
    0x537b899: '4989f5',                        # mov r13, rsi             (store)
    0x537b96c: '498d4518',                      # lea rax, [r13+0x18]
})
CALLS = (
    (0x58625b1, MSG_HASH),
    (0x58626e3, UPDATE),
    (0x58628f3, UPDATE),
    (0x5869583, UPDATE2),
    (0x5869793, UPDATE2),
    (0x5afaa5f, 0x57c9430),
    (0x5afab8f, VOTE_INSERT),
)
SLOTS = MappingProxyType({0x64e0ad8: 0x1536a90, 0x64e6470: 0x3c3a3f0, 0x64e4f18: 0x3c3d240, 0x64e6478: 0x36ca5b0,
         0x64df510: 0x160b3a0, 0x64df518: 0x160bcd0})


def relocations(data):
    if type(data) is not bytes:
        raise ValueError('relocations requires exact bytes data')
    from elf_index import sections
    rel = {}
    for sec in sections(data):
        if sec['type'] != 4:
            continue
        for va, info, addend in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if info & 0xffffffff == 8:
                rel[va] = addend
    return rel


def call_sites(data, wanted):
    """One pass over .text: every E8 rel32 call whose target is in `wanted`."""
    if type(data) is not bytes or type(wanted) is not set or any(type(t) is not int for t in wanted):
        raise ValueError('call_sites requires exact bytes data and a set of exact int targets')
    base, code = text(data)
    out = {t: [] for t in wanted}
    lo, hi = min(wanted), max(wanted)
    pos = code.find(b'\xe8')
    while pos != -1 and pos + 5 <= len(code):
        target = base + pos + 5 + struct.unpack_from('<i', code, pos + 1)[0]
        if lo <= target <= hi and target in out:
            out[target].append(base + pos)
        pos = code.find(b'\xe8', pos + 1)
    return out


SLOT_CALLS = ((0x58625c1, 0x64e0ad8), (0x5afa84f, 0x64e6470), (0x5afa8b9, 0x64e4f18),
              (0x5afa9e8, 0x64e6478), (0x38d2a23, 0x64df510), (0x38d2a31, 0x64df518))



def _pinned(name, expected):
    # HANDLER_A/B and HANDLER2_A/B are the two digest-store handler
    # pairs, UPDATE/UPDATE2 their vote updates, VOTE_INSERT the signer
    # insert, MSG_HASH the message hash spelled in the evidence,
    # RELATIVE the target the evidence names, and
    # FIXED/CALLS/SLOTS/SLOT_CALLS the pinned bytes, direct calls, slot
    # relocations and slot calls bind() checks (the tables are read-
    # only, their names were not): rebound or deleted, checks were
    # skipped or another routine was censused or spelled in the
    # evidence.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('RELATIVE', 'artifacts/node/115/hl-node')
    _pinned('HANDLER_A', 0x5862560)
    _pinned('HANDLER_B', 0x5862770)
    _pinned('HANDLER2_A', 0x5869400)
    _pinned('HANDLER2_B', 0x5869610)
    _pinned('UPDATE', 0x5afa7f0)
    _pinned('UPDATE2', 0x5afadd0)
    _pinned('VOTE_INSERT', 0x537b870)
    _pinned('MSG_HASH', 0x38d2920)
    _pinned('FIXED', MappingProxyType({92677553: 'e86a0307fe',
 92677569: 'ff1511e5c700',
 92677575: '807c242001',
 92677587: '66b97e00',
 92677645: 'f3410f6f0f',
 92677660: '66410f6e5710',
 92677678: '3dffff0000',
 92677683: '7424',
 92677685: '66b92e01',
 92677721: '48b8cccccccccccccc0c',
 92677731: '4939c6',
 92677734: '0f8399000000',
 92677745: '488db2983d0000',
 92677752: '4c89b424b8000000',
 92677760: '410f104500',
 92677771: '0f118424c0000000',
 92677788: '4c89a424b0000000',
 92677796: 'f3410f6f07',
 92677801: 'f30f7f8424e0000000',
 92677821: '4c8d82083f0000',
 92677828: '4c8d8a880d0000',
 92677835: '0fb68a9a0b0000',
 92678273: '488db208490000',
 92678349: '4c8d82784a0000',
 92678356: '4c8d8af8180000',
 92678363: '0fb68a0a170000',
 92706065: '488db2503e0000',
 92706593: '488db2c0490000',
 59583011: 'ff15e7cac002',
 59583025: 'ff15e1cac002',
 95397906: '4c8b6208',
 95397955: '4983c530',
 95397959: '4c89cf',
 95397962: '89ce',
 95397967: 'ff151bbc9e00',
 95397975: '4180be9000000000',
 95397993: '4c3b6010',
 95398004: '41c6869100000001',
 95398026: 'f3410f7f8692000000',
 95398053: '4c8d7330',
 95398073: 'ff1559a69e00',
 95398213: '4c8d7e14',
 95398217: 'ba14000000',
 95398364: '488b4e58',
 95398376: 'ff158aba9e00',
 95398382: '66817c2460a201',
 95399173: '0f954502',
 95399177: '66b8a201',
 95399206: '66b89500',
 87537817: '4989f5',
 87538028: '498d4518'}))
    _pinned('CALLS', ((92677553, 59582752),
 (92677859, 95397872),
 (92678387, 95397872),
 (92706179, 95399376),
 (92706707, 95399376),
 (95398495, 92050480),
 (95398799, 87537776)))
    _pinned('SLOTS', MappingProxyType({105777880: 22243984,
 105800816: 63153136,
 105795352: 63164992,
 105800824: 57451952,
 105772304: 23114656,
 105772312: 23117008}))
    _pinned('SLOT_CALLS', ((92677569, 105777880),
 (95397967, 105800816),
 (95398073, 105795352),
 (95398376, 105800824),
 (59583011, 105772304),
 (59583025, 105772312)))


def bind(data, fdes):
    _pinned_constants()
    # The image is the captured binary and the FDEs its frame extents:
    # a mutable image could change under the checks, and a torn FDE
    # record would crash inside the frame lookup instead of being
    # refused as changed evidence.
    if type(data) is not bytes:
        raise ValueError('image is not exact bytes')
    if type(fdes) not in (list, tuple):
        raise ValueError('fdes is not a list or tuple of records')
    for fde in fdes:
        if type(fde) is not dict or type(fde.get('start')) is not int or type(fde.get('end')) is not int:
            raise ValueError('fde record is not an exact start/end record')
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, target in CALLS:
        if rip_target(data, va, b'\xe8', 5) != target:
            raise ValueError(f'call at {va:#x} changed')
    for va, slot in SLOT_CALLS:
        if rip_target(data, va, b'\xff\x15', 6) != slot:
            raise ValueError(f'slot call at {va:#x} changed')
    rel = relocations(data)
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise ValueError(f'slot {slot:#x} relocation changed')

    targets = {'handler_a': HANDLER_A, 'handler_b': HANDLER_B, 'handler2_a': HANDLER2_A,
               'handler2_b': HANDLER2_B, 'update': UPDATE, 'update2': UPDATE2, 'vote_insert': VOTE_INSERT}
    found = call_sites(data, set(targets.values()))
    starts = sorted(f['start'] for f in fdes)
    ends = {f['start']: f['end'] for f in fdes}

    def frame_of(va):
        if type(va) is not int:
            raise ValueError('frame lookup requires an exact int va')
        i = bisect.bisect_right(starts, va) - 1
        if i < 0 or not starts[i] <= va < ends[starts[i]]:
            raise ValueError(f'{va:#x} has no FDE')
        return starts[i]

    census = {name: {'fn': hex(t), 'direct_calls': [hex(v) for v in found[t]],
                     'callers': sorted({hex(frame_of(v)) for v in found[t]})}
              for name, t in targets.items()}
    expected = {'update': ['0x58626e3', '0x58628f3'], 'update2': ['0x5869583', '0x5869793'],
                'vote_insert': ['0x5afab8f'], 'handler_a': ['0x550ed20', '0x55fa523'],
                'handler_b': ['0x54f86b0', '0x55fb5f3'],
                'handler2_a': ['0x5549090', '0x55fa7bc'],
                'handler2_b': ['0x5524ba0', '0x55fb88c']}
    for name, sites in expected.items():
        if census[name]['direct_calls'] != sites:
            raise ValueError(f'call census changed for {name}')
    for va in (HANDLER_A, HANDLER_B, HANDLER2_A, HANDLER2_B, UPDATE, UPDATE2, VOTE_INSERT):
        if frame_of(va) != va:
            raise ValueError(f'{va:#x} is not a function start')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'census': census,
        'handlers': {
            'digest_store': {'A': [hex(HANDLER_A), 'store box +0x3d98', 'r8 box +0x3f08', 'r9 box +0xd88',
                                   'ecx box byte +0xb9a'],
                             'B': [hex(HANDLER_B), 'store box +0x4908', 'r8 box +0x4a78', 'r9 box +0x18f8',
                                   'ecx box byte +0x170a']},
            'second_store': {'A': [hex(HANDLER2_A), 'store box +0x3e50', 'update ' + hex(UPDATE2)],
                             'B': [hex(HANDLER2_B), 'store box +0x49c0', 'update ' + hex(UPDATE2)]},
            'message': 'msg +0x0..+0x20 digest, +0x20 height (r14), +0x28 passed to slot 0x64e0ad8',
            'hash': hex(MSG_HASH) + ' serialise, BLAKE3 update/finalize (slots 0x64df510 / 0x64df518)',
            'signer_check': 'slot 0x64e0ad8 -> 0x1536a90; Err -> tag 0x7e; returned 20 bytes != sender -> '
                            'tag 0x12e',
            'height_bound': 'height >= 0x0ccccccccccccccc rejected',
            'record': '+0x0 msg+0x28, +0x8 height, +0x10..+0x30 digest, +0x30..+0x44 sender (20 bytes)',
        },
        'update': {
            'fn': hex(UPDATE),
            'first_check': 'slot 0x64e6470 -> 0x3c3a3f0 (r9, ecx, sender) -> bool',
            'initial_height': 'store +0x90 == 0 and height == box +0x10 and bool -> store +0x91 = 1, '
                              'digest -> store +0x92..+0xb2',
            'sender_lookup': 'slot 0x64e4f18 -> 0x3c3d240 (r9, sender); B-tree at r9 +0x30, 20-byte memcmp keys',
            'second_lookup': 'slot 0x64e6478 -> 0x36ca5b0 ([r8+0x58], sender) -> tag 0x1a2 + 32 bytes',
            'inserts': hex(0x57c9430) + '(store, height, digest); ' + hex(VOTE_INSERT)
                       + '(store, height, ...) takes store +0x18 at 0x537b96c',
            'result': 'tag 0x1a2, byte +0x2 = changed; error tag 0x95',
        },
        'gates_changed': False,
    }


def generate(binary=TARGET, output=PACKET):
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print('update calls=%d' % len(result['census']['update']['direct_calls']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
