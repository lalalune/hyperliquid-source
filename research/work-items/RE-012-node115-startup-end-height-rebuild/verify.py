#!/usr/bin/env python3
"""Compare the node #115 startup height scan with functions compiled from probe/. Partial: no byte match is claimed.

  verify.py --check                        re-derive records.json from the committed compiled.json
  verify.py --objects OUT --check|--write  first extract compiled.json from a fresh build.sh output
The captured ELF is read as data only. Object parsing is shared with the checkpoint worker packet.
"""
import argparse
import difflib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SPEC = importlib.util.spec_from_file_location(
    'node_checkpoint_worker', ROOT / 'research/work-items/RE-012-node115-node-checkpoint-worker/rebuild.py')
LINK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LINK)
require = LINK.require

FUNCTIONS = {'scan': (0x595b1a0, 0x595b512, 'startup23replica_cmds_end_height17h'),
             'directory': (0x595b520, 0x595bc3a, 'startup10end_height17h')}
# Compiler symbol text: target address, or text of the dynamic symbol or registry label.
EXPECTED = {
    'scan': {'fu7ls_dirs': 0x1501290, 'dirs4DIRS': 0x64f06c0, '__private10format_err': 0x5966e00,
             'SpecFromIter': 0x5accff0, 'Vec$LT$T$C$A$GT$$u20$as$u20$core..fmt..Debug': 0x5b3e6e0,
             'drop_in_place$LT$alloc..vec..Vec$LT$core..result..Result$LT$u64': 0x5958cb0,
             'Once4call': 'Once4call', 'format12format_inner': 'format_inner', '_rjem_sdallocx': '_rjem_sdallocx',
             'panic_in_cleanup': 'panic_in_cleanup'},
    'directory': {'fu7ls_dirs': 0x1501290, 'fu8ls_files': 0x15021d0, 'fu10line_count': 0x1500e50,
                  'DoubleEndedIterator$GT$9next_back': 0x5152d00, 'IntoIter$LT$K$C$V$C$A$GT$10dying_next': 0x51ded00,
                  'Components': 0x5cab560, 'anyhow..Error$GT$3msg': 0x4ece230,
                  'From$LT$E$GT$$u20$for$u20$anyhow..Error': 0x4ece7b0, 'lu..Short': 0x582a220,
                  'format12format_inner': 'format_inner', '_rjem_sdallocx': '_rjem_sdallocx',
                  'panic_in_cleanup': 'panic_in_cleanup'}}
LITERALS = {0x9383d2: b'replica_cmds', 0x448b77: b'\xc0\x06/data/\xc0\x00', 0x439f32: b'\x15no end heights found \xc0\x00',
            0x44ea70: b'\rno date_dirs \xc0\x00', 0x439085: b'\x13no non-zipped flns \xc0\x00', 0x459e84: b'.lz4',
            0x9365e2: b'[...]'}
LOCATIONS = {0x64b6838: (364, 19), 0x64b6850: (376, 21), 0x64b6868: (384, 19)}
# One-byte changes: address of the instruction, old bytes, and what they decide.
SITES = {'take five': (0x595b2b9, '48c784249800000005000000', 8), 'Ok tag': (0x595b2fd, '807ee800', 3),
         'newer maximum': (0x595b3a7, '4d0f46f1', 2), 'saturation': (0x595bbb3, '4d0f43fc', 2),
         'Normal component': (0x595ba5d, '807c245009', 4)}


def decode(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows, size = [], 0
    for insn in md.disasm(code, base):
        ops = re.sub(r'rip( [+-] 0x[0-9a-f]+)?', 'rip + X', insn.op_str)
        if insn.mnemonic[0] == 'j' or insn.mnemonic == 'call':
            ops = re.sub(r'^0x[0-9a-f]+$', 'T', ops)
        rows.append((f'{insn.mnemonic} {ops}'.strip(), insn.address - base, insn.size))
        size += insn.size
    require(size == len(code), 'The body does not decode completely')
    return rows


def align(target, model):
    matcher = difflib.SequenceMatcher(None, [r[0] for r in model], [r[0] for r in target], autojunk=False)
    pairs = [(b.a + i, b.b + i) for b in matcher.get_matching_blocks() for i in range(b.size)]
    hunks = [{'model': [r[0] for r in model[a:b]], 'target': [r[0] for r in target[c:d]]}
             for op, a, b, c, d in matcher.get_opcodes() if op != 'equal']
    return pairs, hunks


def operands(elf, labels, key, native, target, function, model, pairs):
    """Resolve the target operand of each aligned instruction that has a compiler relocation."""
    start, dynamic = FUNCTIONS[key][0], LINK.glob_dat(elf)
    found, seen, count = {}, set(), 0
    for m, t in pairs:
        _, at, size = model[m]
        row = next((r for r in function['relocations'] if at <= r['offset'] < at + size), None)
        if row is None:
            continue
        field = target[t][1] + row['offset'] - at
        destination = start + field - row['addend'] + struct.unpack_from('<i', native, field)[0]
        if row['kind'] in (9, 41, 42):
            require(destination in elf.relative or destination in dynamic, f'{key}: not a GOT slot')
            destination = elf.relative.get(destination, dynamic.get(destination))
        require(found.setdefault(row['id'], destination) == destination, f"{key}: {row['symbol']} has two targets")
        count += 1
        for text, wanted in EXPECTED[key].items():
            if text in row['symbol']:
                seen.add(text)
                actual = destination if isinstance(wanted, int) or isinstance(destination, str) \
                    else labels.get(destination, '')
                require(actual == wanted if isinstance(wanted, int) else wanted in actual,
                        f'{key}: {text} leads to {actual!r}')
    require(seen == set(EXPECTED[key]), f'{key}: unseen {sorted(set(EXPECTED[key]) - seen)}')
    return count


def facts(elf):
    for address, text in LITERALS.items():
        require(elf.read(address, len(text)) == text, f'Literal {address:#x}')
    for address, position in LOCATIONS.items():
        length, *actual = struct.unpack('<QII', elf.read(address + 8, 16))
        require(elf.read(elf.relative[address], length) == b'node/src/startup.rs' and tuple(actual) == position,
                f'Location {address:#x}')


def build(compiled, changes=()):
    data = (ROOT / LINK.BASE.TARGET).read_bytes()
    require(LINK.sha(data) == LINK.BASE.TARGET_SHA, 'Target SHA-256 mismatch')
    elf = LINK.Elf(data)
    labels = {w['start']: w['label'] for w in LINK.BASE.load_registry(ROOT)['windows']}
    facts(elf)
    extents = {f['start']: f['end'] for f in elf.fdes}
    records = []
    for key, (start, end, _) in FUNCTIONS.items():
        require(extents.get(start) == end, f'{key}: not a complete FDE')
        native = bytearray(elf.read(start, end - start))
        for address, value in changes:
            if start <= address < end:
                native[address - start] ^= value
        body = bytes.fromhex(compiled[key]['body'])
        target, model = decode(bytes(native), start), decode(body, 0)
        pairs, hunks = align(target, model)
        records.append({
            'function': key, 'start': start, 'end': end, 'target_bytes': len(native), 'model_bytes': len(body),
            'target_body_sha256': LINK.sha(bytes(native)), 'model_body_sha256': LINK.sha(body),
            'target_instructions': len(target), 'model_instructions': len(model),
            'aligned_equal_instructions': len(pairs),
            'resolved_operands': operands(elf, labels, key, native, target, compiled[key], model, pairs),
            'byte_match': False, 'residual': hunks})
    return {'schema_version': 1, 'issue': 3927, 'status': 'partial',
            'target': {'path': LINK.BASE.TARGET, 'sha256': LINK.BASE.TARGET_SHA}, 'records': records}


def controls(compiled, document):
    """Each changed target byte must lower the aligned count or fail an operand check."""
    elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
    before = sum(r['aligned_equal_instructions'] for r in document['records'])
    for name, (address, old, at) in SITES.items():
        require(elf.read(address, len(old) // 2).hex() == old, f'{name}: unexpected instruction')
        after = sum(r['aligned_equal_instructions'] for r in build(compiled, [(address + at, 1)])['records'])
        require(after < before, f'{name}: the change was not noticed')
    return len(SITES)


def extract(directory):
    functions, data = LINK.load(directory)
    picked = {key: next(f for f in functions if text in f[0]) for key, (_, _, text) in FUNCTIONS.items()}
    return LINK.describe(picked, data)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--objects', type=Path, help='fresh build.sh output')
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--check', action='store_true')
    action.add_argument('--write', action='store_true')
    args = parser.parse_args()
    encode = lambda value: (json.dumps(value, indent=1, sort_keys=True) + '\n').encode()  # noqa: E731
    if args.objects:
        fresh = encode(extract(args.objects))
        if args.write:
            (PACKET / 'compiled.json').write_bytes(fresh)
        require((PACKET / 'compiled.json').read_bytes() == fresh, 'Fresh compiler functions differ')
    compiled = json.loads((PACKET / 'compiled.json').read_bytes())
    document = build(compiled)
    document['controls_rejected'] = controls(compiled, document)
    if args.write:
        (PACKET / 'records.json').write_bytes(encode(document))
    require((PACKET / 'records.json').read_bytes() == encode(document), 'Committed evidence differs')
    for r in document['records']:
        print(json.dumps({k: v for k, v in r.items() if k not in ('residual', 'target_body_sha256', 'model_body_sha256')}, sort_keys=True))


if __name__ == '__main__':
    sys.exit(main())
