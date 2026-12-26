#!/usr/bin/env python3
"""RE-001 #11362, offline ELF-only owner evidence. MIT."""
import csv
import gzip
import hashlib
import json
import mmap
from pathlib import Path
import re
import struct
import sys

import capstone


EXPECTED_VALIDATION_EXACT = ['$ git rev-parse HEAD', 'ba795cb0008e1b81050d2b19c43dc3b44dfcd76b', '$ sha256sum artifacts/node/115/hl-node', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '$ python3 -V', 'Python 3.14.10', '$ uname -sm', 'Linux x86_64', '$ python3 -B research/work-items/RE-001-node115-i11362-pair-a/verify.py', 'RE-001-node115-i11362-pair-a a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', '14 FDEs, 12 direct calls, 4 GOT calls, 8 RELATIVE records', 'rejected edge 0x1b2635f e80c5e0e00 -> e80d5e0e00', 'rejected operand 0x1c0c770 803864 -> 803865', 'rejected operand 0x366fe96 498d7740 -> 498d7741', 'rejected operand 0x4209a64 4c8d7e20 -> 4c8d7e21', 'rejected operand 0x4209b36 3c02 -> 3c03', 'rejected slot 0x366f966 ff155493e702 -> ff155593e702', 'rejected descriptor 0x4841a22 488d151f84c501 -> 488d151e84c501', 'rejected edge 0x4b8f899 e86221cbff -> e86321cbff', 'rejected key 0x420872f 488d3512035cfc -> 488d3513035cfc', 'PASS exact replay and 9/9 negative controls']

def validation_exact_mismatch(value):
    return None if list(value) == EXPECTED_VALIDATION_EXACT else 'validation.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if validation_exact_mismatch((_packet / 'validation.log').read_text().splitlines()):
        raise SystemExit('validation.log exact mismatch')
_exact_packet_check()

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.with_name('RE-001-node115-function-owners')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# ELF virtual addresses, exclusive stops. None means no registry start.
spans = {
    0x1b258c0: (0x1b27f5d, 'risk'), 0x1c0c170: (0x1c0da53, 'assets'),
    0x1a88450: (0x1a89f1a, 'assets'), 0x366fbf0: (0x366ff4b, 'risk'),
    0x4208480: (0x42087cd, 'dex-registry'), 0x4209a50: (0x4209b72, None),
    0x366f900: (0x366fbe4, 'risk'), 0x366e7a0: (0x366ebd1, 'risk'),
    0x366ebe0: (0x366f163, None), 0x366f430: (0x366f8ff, None),
    0x4c0e870: (0x4c10f0d, 'risk'), 0x4b7e420: (0x4b7fd03, 'assets'),
    0x4b8e8f0: (0x4b903ba, 'assets'), 0x4841a00: (0x4841cfd, None),
}
records = []


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def record(*fields):
    records.append('\t'.join(str(x) for x in fields))


def registry():
    """Read the current root plus at most one matching shard at a time."""
    root = json.loads((ROOT / 'research/byte-windows.json').read_bytes())
    check(root['targets']['node115']['sha256'] == SHA, 'registry target')
    pattern = re.compile(rb'"start"\s*:\s*(' + b'|'.join(str(v).encode() for v in spans) + rb')\b')
    found = {}
    for path in [''] + root['shards']:
        if path:
            data = (ROOT / path).read_bytes()
            if not pattern.search(data):
                continue
        for w in (json.loads(data) if path else root)['windows']:
            a = w['start']
            if a in spans and w['target'] == 'node115':
                check(a not in found and (w['end'], w['component']) == spans[a], hex(a))
                check(w['target_body_sha256'] == hashes[a], 'registry body')
                found[a] = (w['component'], w['id'], w['label'], path or 'research/byte-windows.json')
    for a, (_, owner) in sorted(spans.items()):
        check(bool(owner) == (a in found), 'registry presence ' + hex(a))
        record('registry', hex(a), *found.get(a, ['absent']))
    with gzip.open(OLD / 'owners.tsv.gz', 'rt') as f:
        old = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')
               if int(r['start_va'], 16) in spans}
    check(old[0x4209a50]['class'] == 'unknown', 'old helper')
    for a in sorted(spans):
        row = old[a]
        record('seed', hex(a), row['class'], row['owner'], row['rule'], row['evidence'])


def read(fmt, offset):
    return struct.unpack_from('<' + fmt, image, offset)


def decode():
    # These section coordinates and two CIE layouts are specific to this SHA.
    h = 0xb9ea40
    check(read('4sII', h) == (b'\x01\x1b\x03\x3b', 0x108494, 135313), 'header')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, (end, _) in spans.items():
        lo, hi = 0, 135313
        while lo < hi:
            mid = (lo + hi) // 2
            if h + read('i', h + 12 + mid * 8)[0] < a:
                lo = mid + 1
            else:
                hi = mid
        x, y = read('ii', h + 12 + lo * 8)
        fde = h + y
        length, back, delta, size = read('IIiI', fde)
        cie = fde + 4 - back
        check((cie, image[cie+8:cie+12]) in [(0xca6ed8, b'\x01zR\0'), (0x103d604, b'\x01zPL')]
              and image[cie + (16 if cie == 0xca6ed8 else 24)] == 0x1b, 'CIE')
        check(h+x == a == fde+8+delta and a+size == end and length >= 12, 'FDE')
        body = image[a-4096:end-4096]
        hashes[a] = hashlib.sha256(body).hexdigest()
        cursor = a
        for pc, n, mnemonic, operands in md.disasm_lite(body, a):
            check(pc == cursor, 'decode gap')
            cursor += n
            code[pc] = (image[pc-4096:cursor-4096], mnemonic + ' ' + operands)
        check(cursor == end, 'decode end')
        record('FDE', hex(a), hex(end), hex(fde), hex(cie), image[fde:fde+16].hex(), hashes[a])


def instructions(start, last):
    pc = start
    while pc <= last:
        raw, asm = code[pc]
        record('insn', hex(pc), raw.hex(), asm.rstrip())
        pc += len(raw)
    check(last in code and pc == last + len(code[last][0]), 'slice')


def evidence():
    # Capture whole resolver plus selected dataflow and xref blocks.
    for pair in [
        (0x1b25f72,0x1b25f8a),(0x1b2622c,0x1b26240),(0x1b2633c,0x1b263aa),
        (0x1c0c75d,0x1c0c79c),(0x1c0c994,0x1c0c9a3),(0x1c0c3f5,0x1c0c47a),
        (0x1c0c2e0,0x1c0c324),(0x1c0d04f,0x1c0d105),(0x1c0d148,0x1c0d173),
        (0x1c0d351,0x1c0d35c),(0x366fe71,0x366fea7),(0x366febe,0x366fee7),
        (0x42084fd,0x4208526),(0x420859c,0x42085b7),(0x4208610,0x4208644),
        (0x4208658,0x4208697),(0x42086ba,0x42086e5),(0x42086ff,0x4208754),
        (0x366f911,0x366f9ac),(0x366fbbe,0x366fbca),(0x4209a50,0x4209b71),
        (0x366e7dc,0x366e802),(0x366ecbd,0x366ecc1),(0x366ef0b,0x366ef2e),
        (0x366f4b4,0x366f4bd),(0x366f62b,0x366f644),(0x4b7ea20,0x4b7ea4c),
        (0x4b8f879,0x4b8f89e),(0x4841b84,0x4841b98)]:
        instructions(*pair)
    for pc in extra:
        instructions(pc, pc)
    for slot in sorted(slots):
        loc, target = slots[slot]
        record('RELA', hex(loc), image[loc:loc+24].hex(), hex(slot), hex(target))
        if slot != 0x64e8cc0:
            data = image[slot-8192:slot-8192+(24 if slot == 0x6468b20 else 16)]
            record('descriptor', hex(slot), data.hex(), hex(target), texts[slot].decode())
    for pc, name in keys.items():
        record('key', hex(pc), hex(rip(pc)), image[rip(pc):rip(pc)+len(name)].hex(), name)


def rip(pc):
    raw = code[pc][0]
    return pc + len(raw) + struct.unpack('<i', raw[-4:])[0]


keys = {0x366fe78:'roc', 0x366febe:'pxdg', 0x42084fd:'d', 0x42085a8:'m',
        0x420861b:'n', 0x4208665:'r', 0x42086ba:'k', 0x42086ff:'c', 0x420872f:'kto'}
names = {0x1b2678f:0x641f360, 0x1c0d4f2:0x641f460, 0x1a89708:0x641f450,
         0x4c0f73f:0x6499d58, 0x4b7f7a2:0x6499e58, 0x4b8fba8:0x6499e48,
         0x4841a22:0x6499e48, 0x366fbbe:0x6468b20}
calls = {0x1b2635f:0x1c0c170, 0x1b26cf6:0x1c0c170, 0x1c0c78e:0x1a88450,
         0x1c0ca4a:0x1a88450, 0x366fea2:0x4208480, 0x4c0f30f:0x4b7e420,
         0x4c0fca6:0x4b7e420, 0x4b7ea3e:0x4b8e8f0, 0x4b7ecfa:0x4b8e8f0,
         0x4b8f899:0x4841a00, 0x4209a89:0x35bde50, 0x4209ac2:0x455bfa0}
extra = [*names, 0x1b26cf6, 0x1c0ca4a, 0x4c0f30f, 0x4c0fca6, 0x4b7ecfa,
         0x1c0c184, 0x366fc01, 0x4208491, 0x366f44c, 0x366fa77, 0x366fa7d, 0x366facf]


got_calls = [0x366e7fc, 0x366ef1e, 0x366f63e, 0x366f966]


def xrefs():
    # Scan .text for this one FF 15 disp32 operand. Check boundaries in validate().
    sites = []
    i = 0x1418300
    while (i := image.find(b'\xff\x15', i, 0x63efa00)) != -1:
        if i + 4096 + 6 + read('i', i+2)[0] == 0x64e8cc0:
            sites.append(i + 4096)
        i += 1
    check(sites == got_calls, 'slot xrefs')
    record('FF15', '0x64e8cc0', *map(hex, sites))


def validate():
    oracle = b'struct ReferenceOracle with 4 elements'
    configs = b'struct ReferenceOracleConfigs with 2 elements'
    config = b'struct ReferenceOracleConfig with 5 elements'
    expected = [oracle, configs, config, oracle, configs, config, config,
                b'l1/src/clearinghouse/oracle/reference_oracle.rs']
    for (pc, slot), text in zip(names.items(), expected, strict=True):
        check(rip(pc) == slot and texts[slot] == text, 'descriptor ' + hex(pc))
    check(read('II', 0x6468b20-8192+16) == (211, 25), 'Location')
    for pc, dest in calls.items():
        check(code[pc][1] == f'call {dest:#x}', 'edge ' + hex(pc))
    for pc, key in keys.items():
        check(image[rip(pc):rip(pc)+len(key)] == key.encode(), 'key ' + hex(pc))
    check(slots[0x64e8cc0][1] == 0x4209a50, 'RELATIVE')
    for pc in got_calls:
        check(code[pc][0][:2] == b'\xff\x15' and rip(pc) == 0x64e8cc0, 'slot ' + hex(pc))
    for pc, asm in {
        0x1b25f87:'cmp ecx, 0x72', 0x1b2622c:'cmp byte ptr [rax + 1], 0x6f',
        0x1b26236:'cmp byte ptr [rax + 2], 0x63', 0x1b26240:'jmp 0x1b2633c',
        0x1c0c770:'cmp byte ptr [rax], 0x64', 0x1c0c79c:'je 0x1c0c2e0',
        0x1c0d157:'mov qword ptr [rbx + 0x30], rax',
        0x1c0d351:'movups xmmword ptr [rbx + 0x20], xmm2',
        0x366fe96:'lea rsi, [r15 + 0x40]', 0x366f94e:'lea rsi, [r14 + 0x40]',
        0x366e7dc:'lea rsi, [rdi + 0x40]', 0x366ecbd:'add rdi, 0x40',
        0x366f4b9:'add rcx, 0x40', 0x4209a64:'lea r15, [rsi + 0x20]',
        0x4208610:'mov r12, qword ptr [r15 + 0x20]', 0x4208658:'movsd xmm0, qword ptr [r15 + 0x28]',
        0x420859c:'movzx r12d, byte ptr [r15 + 0x30]', 0x420851d:'cmp byte ptr [r15 + 0x31], 0',
        0x4208526:'movzx eax, byte ptr [r15 + 0x32]', 0x420874e:'mov rsi, r15',
        0x4209afd:'mov ecx, dword ptr [r14 + 0x30]', 0x4209b0c:'lea rdx, [r14 + 0x28]',
        0x4209b23:'movzx edi, byte ptr [r14 + 0x31]', 0x4209b38:'movzx edx, byte ptr [r14 + 0x32]',
        0x4209ae9:'imul rcx, rdx, 0x38', 0x4209ab5:'cmp cl, 3',
        0x4209b1f:'cmp sil, 2', 0x4209b36:'cmp al, 2',
        0x4209b40:'mov byte ptr [rbx + 0x10], cl', 0x4209b43:'mov qword ptr [rbx], rsi',
        0x4209b46:'movsd qword ptr [rbx + 8], xmm0', 0x4209b4b:'mov byte ptr [rbx + 0x11], dil',
        0x4209b4f:'mov byte ptr [rbx + 0x12], dl', 0x366f96c:'movzx eax, byte ptr [rsp + 0x48]',
        0x366f993:'movsd xmm0, qword ptr [rsp + 0x40]', 0x4841b98:'mov byte ptr [rdi], 9',
    }.items():
        check(code[pc][1] == asm, 'operand ' + hex(pc))


def controls():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for pc, reason in [(0x1b2635f,'edge'), (0x1c0c770,'operand'), (0x366fe96,'operand'),
                       (0x4209a64,'operand'), (0x4209b36,'operand'), (0x366f966,'slot'),
                       (0x4841a22,'descriptor'), (0x4b8f899,'edge'), (0x420872f,'key')]:
        original = code[pc]
        raw = bytearray(original[0])
        raw[-1 if reason == 'operand' else -4] ^= 1
        _, n, m, op = next(md.disasm_lite(bytes(raw), pc))
        check(n == len(raw), 'mutation length')
        code[pc] = (raw, m + ' ' + op)
        try:
            validate()
        except ValueError as e:
            check(str(e) == reason + ' ' + hex(pc), 'wrong rejection')
            print('rejected', e, original[0].hex(), '->', raw.hex())
        else:
            raise ValueError('accepted corruption')
        finally:
            code[pc] = original
    validate()


def run():
    check(hashlib.sha256(image).hexdigest() == SHA, 'wrong node')
    record('node115', SHA)
    decode()
    xrefs()
    registry()
    for pos in range(0x6be8, 0x16a8b0, 24):
        slot, kind, target = read('QQq', pos)
        if slot in names.values() or slot == 0x64e8cc0:
            check(kind == 8 and slot not in slots, 'RELATIVE kind/duplicate')
            slots[slot] = (pos, target)
            if slot != 0x64e8cc0:
                size, = read('Q', slot-8192+8)
                texts[slot] = image[target:target+size]
    validate()
    evidence()
    raw = ('\n'.join(records) + '\n').encode()
    if sys.argv[1:] == ['--emit']:
        sys.stdout.buffer.write(raw)
        return
    check(sys.argv[1:] == [] and (HERE/'raw.tsv').read_bytes() == raw, 'raw record mismatch')
    print(HERE.name, SHA, 'capstone', capstone.__version__)
    print(len(spans), 'FDEs,', len(calls), 'direct calls, 4 GOT calls,', len(slots), 'RELATIVE records')
    controls()
    print('PASS exact replay and 9/9 negative controls')


if __name__ == '__main__':
    slots, texts, code, hashes = {}, {}, {}, {}
    with (ROOT/'artifacts/node/115/hl-node').open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
        run()
