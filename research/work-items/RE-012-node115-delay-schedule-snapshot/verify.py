"""Compare node #115 0x4fbb630 (node/src/connections.rs:169, profiled-mutex delay schedule snapshot) with the clean-room model.

  python3 -B verify.py --check                 re-derive records.json from the committed model bin
  python3 -B verify.py --model OUT/hl --check  also require a fresh build.sh output to equal the committed bin
  python3 -B verify.py --model OUT/hl --write  refresh model bin and records.json from a fresh build.sh output
  python3 -B verify.py --model OUT/hl --trial  print the summary only (variant builds)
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
FUNCS = {
    "delay-schedule": (0x4fbb630, 0x4fbba00, re.compile(r"ProfiledMutex.*7compute"), "model-delay-schedule.bin"),
}
LITERALS = {0x443c67: b"(Last load of FileModTimeTracker failed: \xc0\x00",
            0x43b857: b"\xc0\x00"}
LOCATIONS = {0x649f950: (23, 169, 45), 0x64b0c18: (33, 62, 13), 0x64a3eb8: (90, 306, 46)}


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


def model_bodies(binary):
    out = subprocess.run(['nm', '-S', str(binary)], check=True, capture_output=True, text=True).stdout
    elf = Elf(Path(binary).read_bytes())
    bodies = {}
    for name, (_, _, symbol, _) in FUNCS.items():
        rows = [line.split() for line in out.splitlines() if symbol.search(line)]
        require(len(rows) == 1, 'model symbol not unique: ' + name)
        bodies[name] = elf.read(int(rows[0][0], 16), int(rows[0][1], 16))
    return bodies


def compare(target, model, start):
    t, m = normalize(target, start), normalize(model, 0)
    sm = difflib.SequenceMatcher(None, m, t, autojunk=False)
    hunks = [{'op': op, 'model': m[i1:i2], 'target': t[j1:j2]}
             for op, i1, i2, j1, j2 in sm.get_opcodes() if op != 'equal']
    same = sum(b.size for b in sm.get_matching_blocks())
    return {'target_instructions': len(t), 'model_instructions': len(m),
            'aligned_equal_instructions': same, 'target_multiset_equal': sorted(t) == sorted(m),
            'residual_hunks': hunks}


def facts(elf):
    out = {}
    for va, text in LITERALS.items():
        require(elf.read(va, len(text)) == text, 'literal ' + hex(va))
        out[hex(va)] = text.decode() if text.isascii() and text.decode().isprintable() else 'hex:' + text.hex()
    for va, (length, line, col) in LOCATIONS.items():
        _, got_len, got_line, got_col = struct.unpack('<QQII', elf.read(va, 24))
        require((got_len, got_line, got_col) == (length, line, col), 'location ' + hex(va))
        out[hex(va)] = 'Location len %d line %d col %d' % (length, line, col)
    return out


def build(target_data, models):
    require(hashlib.sha256(target_data).hexdigest() == TARGET_SHA256, 'target SHA-256')
    elf = Elf(target_data)
    doc = {'facts': facts(elf), 'functions': {}}
    for name, (start, end, _, _) in FUNCS.items():
        target = elf.read(start, end - start)
        model = models[name]
        doc['functions'][name] = {
            'target': {'start': hex(start), 'end': hex(end), 'bytes': end - start,
                       'body_sha256': hashlib.sha256(target).hexdigest()},
            'model': {'bytes': len(model), 'body_sha256': hashlib.sha256(model).hexdigest(),
                      'raw_equal': model == target},
            'comparison': compare(target, model, start),
        }
    return doc


def controls(target_data, models):
    """Each mutation must change the comparison; returns the number rejected."""
    elf = Elf(target_data)
    rejected = 0
    start, end = FUNCS['delay-schedule'][:2]
    target = bytearray(elf.read(start, end - start))
    model = models['delay-schedule']
    base = compare(bytes(target), model, start)
    checks = ((0x4fbb63a + 3, 0xb8, 0xb0), (0x4fbb909 + 6, 0x01, 0x00), (0x4fbb912 + 1, 0x32, 0x33))
    for va, old, new in checks:
        require(target[va - start] == old, 'control byte ' + hex(va))
        mutated = bytearray(target)
        mutated[va - start] = new
        if compare(bytes(mutated), model, start) != base:
            rejected += 1
    mutated_model = bytearray(model)
    mutated_model[0] ^= 0x01
    try:
        if compare(bytes(target), bytes(mutated_model), start) != base:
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
    group.add_argument('--trial', action='store_true')
    args = parser.parse_args()
    target_data = TARGET.read_bytes()
    if args.model:
        models = model_bodies(args.model)
    else:
        models = {name: (PACKET / spec[3]).read_bytes() for name, spec in FUNCS.items()}
    if args.model and args.check:
        for name, spec in FUNCS.items():
            require(models[name] == (PACKET / spec[3]).read_bytes(), 'fresh model body differs: ' + name)
    document = build(target_data, models)
    document['controls_rejected'] = controls(target_data, models)
    require(document['controls_rejected'] == 4, 'a control was not rejected')
    text = json.dumps(document, indent=1) + chr(10)
    if args.write:
        for name, spec in FUNCS.items():
            (PACKET / spec[3]).write_bytes(models[name])
        (PACKET / 'records.json').write_text(text, encoding="utf-8")
    if not args.trial:
        require((PACKET / 'records.json').read_text(encoding="utf-8") == text, 'records.json differs')
    summary = {}
    for name, f in document['functions'].items():
        c = f['comparison']
        summary[name] = {'target_bytes': f['target']['bytes'], 'model_bytes': f['model']['bytes'],
                         'target_instructions': c['target_instructions'], 'model_instructions': c['model_instructions'],
                         'aligned_equal_instructions': c['aligned_equal_instructions'],
                         'residual_hunks': len(c['residual_hunks'])}
    summary['controls_rejected'] = document['controls_rejected']
    print(json.dumps(summary))


if __name__ == '__main__':
    sys.exit(main())
