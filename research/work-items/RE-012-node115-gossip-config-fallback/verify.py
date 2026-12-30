"""Compare node #115 gossip-config load-or-default fallback (0x5644c40..0x5644fc7, gossip_config.rs:113:93) with the clean-room model.

  python3 -B verify.py --check             re-derive records.json from the committed model.bin
  python3 -B verify.py --model OUT/hl --write   refresh model.bin and records.json from a fresh build.sh output
The captured ELF is read as data only.
"""
import argparse
import difflib
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x5644c40, 0x5644fc7
SYMBOL = re.compile(r'13gossip_config15load_or_default$')
LITERALS = {0x92a85b: b'override_gossip_config.json', 0x929aed: b'%Y-%m-%dT%H:%M:%S%.3fZ',
            0x44f837: b'using default gossip config: ', 0x43460f: b' WARN >>> '}
LOCATIONS = {0x64aaef8: (25, 113, 93)}


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Elf:
    def __init__(self, data):
        self.data = data
        phoff, = struct.unpack_from('<Q', data, 0x20)
        count, = struct.unpack_from('<H', data, 0x38)
        self.loads = []
        for i in range(count):
            kind, _, offset, vaddr, _, filesz, _, _ = struct.unpack_from('<IIQQQQQQ', data, phoff + 56 * i)
            if kind == 1:
                self.loads.append((vaddr, offset, filesz))

    def read(self, va, size):
        for vaddr, offset, filesz in self.loads:
            if vaddr <= va and va + size <= vaddr + filesz:
                return self.data[offset + va - vaddr:offset + va - vaddr + size]
        raise KeyError(hex(va))


def normalize(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    rows = []
    for insn in md.disasm(code, base):
        ops = insn.op_str
        if insn.mnemonic == 'call' or insn.mnemonic.startswith('j'):
            ops = 'T' if re.fullmatch(r'0x[0-9a-f]+', ops) else ops
        ops = re.sub(r'rip \+ 0x[0-9a-f]+', 'rip + X', ops)
        ops = re.sub(r'rip - 0x[0-9a-f]+', 'rip + X', ops)
        rows.append((insn.mnemonic + ' ' + ops).strip())
    require(sum(i.size for i in md.disasm(code, base)) == len(code), 'disassembly does not cover the body')
    return rows


def model_body(binary):
    out = subprocess.run(['nm', '-S', str(binary)], check=True, capture_output=True, text=True).stdout
    rows = [line.split() for line in out.splitlines() if SYMBOL.search(line)]
    require(len(rows) == 1, 'model symbol not unique')
    va, size = int(rows[0][0], 16), int(rows[0][1], 16)
    return Elf(Path(binary).read_bytes()).read(va, size)


def compare(target, model):
    t, m = normalize(target, START), normalize(model, 0)
    sm = difflib.SequenceMatcher(None, m, t, autojunk=False)
    hunks = [{'op': op, 'model': m[i1:i2], 'target': t[j1:j2]}
             for op, i1, i2, j1, j2 in sm.get_opcodes() if op != 'equal']
    same = sum(b.size for b in sm.get_matching_blocks())
    mask = lambda rows: [re.sub(r'rsp \+ 0x[0-9a-f]+', 'rsp + S', r) for r in rows]
    mm, mt = mask(m), mask(t)
    sk = difflib.SequenceMatcher(None, mm, mt, autojunk=False)
    masked = [{'op': op, 'model': mm[i1:i2], 'target': mt[j1:j2]}
              for op, i1, i2, j1, j2 in sk.get_opcodes() if op != 'equal']
    return {'stack_masked_equal_instructions': sum(b.size for b in sk.get_matching_blocks()),
            'stack_masked_hunks': masked,
            'target_instructions': len(t), 'model_instructions': len(m),
            'aligned_equal_instructions': same, 'target_multiset_equal': sorted(t) == sorted(m),
            'residual_hunks': hunks}


def facts(elf):
    out = {}
    for va, text in LITERALS.items():
        require(elf.read(va, len(text)) == text, 'literal ' + hex(va))
        out[hex(va)] = text.decode()
    for va, (length, line, col) in LOCATIONS.items():
        _, got_len, got_line, got_col = struct.unpack('<QQII', elf.read(va, 24))
        require((got_len, got_line, got_col) == (length, line, col), 'location ' + hex(va))
        out[hex(va)] = 'Location len %d line %d col %d' % (length, line, col)
    return out


def build(target_data, model):
    require(hashlib.sha256(target_data).hexdigest() == TARGET_SHA256, 'target SHA-256')
    elf = Elf(target_data)
    target = elf.read(START, END - START)
    return {
        'target': {'start': hex(START), 'end': hex(END), 'bytes': END - START,
                   'body_sha256': hashlib.sha256(target).hexdigest()},
        'model': {'bytes': len(model), 'body_sha256': hashlib.sha256(model).hexdigest(),
                  'raw_equal': model == target},
        'facts': facts(elf),
        'comparison': compare(target, model),
    }


def controls(target_data, model):
    """Each mutation must change the result; returns the number rejected."""
    elf = Elf(target_data)
    target = bytearray(elf.read(START, END - START))
    base = compare(bytes(target), model)
    rejected = 0
    require(target[0x5644c7d - START] == 0x44 and target[0x5644d30 - START] == 0x16, 'immediate offsets')
    require(target[0x5644eab - START] == 0xb0, 'allocation size offset')
    for offset, value in ((0x5644c7d - START, 0x45), (0x5644d30 - START, 0x17), (0x5644eab - START, 0xa8)):
        mutated = bytearray(target)
        mutated[offset] = value
        if compare(bytes(mutated), model) != base:
            rejected += 1
    mutated_model = bytearray(model)
    mutated_model[0] ^= 0x01
    try:
        if compare(bytes(target), bytes(mutated_model)) != base:
            rejected += 1
    except ValueError:
        rejected += 1
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', type=Path, help='fresh build.sh binary (OUT/hl)')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check', action='store_true')
    group.add_argument('--write', action='store_true')
    group.add_argument('--trial', action='store_true', help='print the summary only (variant builds)')
    args = parser.parse_args()
    target_data = TARGET.read_bytes()
    model = model_body(args.model) if args.model else (PACKET / 'model.bin').read_bytes()
    if args.model and args.check:
        require(model == (PACKET / 'model.bin').read_bytes(), 'fresh model body differs from model.bin')
    document = build(target_data, model)
    document['controls_rejected'] = controls(target_data, model)
    require(document['controls_rejected'] == 4, 'a control was not rejected')
    text = json.dumps(document, indent=1) + '\n'
    if args.write:
        (PACKET / 'model.bin').write_bytes(model)
        (PACKET / 'records.json').write_text(text, encoding="utf-8")
    if not args.trial:
        require((PACKET / 'records.json').read_text(encoding="utf-8") == text, 'records.json differs')
    c = document['comparison']
    print(json.dumps({'target_bytes': document['target']['bytes'], 'model_bytes': document['model']['bytes'],
                      'target_instructions': c['target_instructions'], 'model_instructions': c['model_instructions'],
                      'aligned_equal_instructions': c['aligned_equal_instructions'],
                      'multiset_equal': c['target_multiset_equal'], 'residual_hunks': len(c['residual_hunks']),
                      'stack_masked_equal_instructions': c['stack_masked_equal_instructions'],
                      'stack_masked_hunks': len(c['stack_masked_hunks']),
                      'controls_rejected': document['controls_rejected']}))


if __name__ == '__main__':
    sys.exit(main())
