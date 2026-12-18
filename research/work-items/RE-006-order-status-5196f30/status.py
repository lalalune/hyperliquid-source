"""RE-006 #3915. Compare 11 order enum FDEs and their dispatch data on #115."""
import argparse
import bisect
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
BASE = ITEMS/'RE-001-node115-first-party-serialize-census'
REL = 'research/work-items/RE-006-order-status-5196f30'
sys.path.insert(0, str(ITEMS/'RE-006-i3915-twap-link'))
from verify import (SHA, SHARD, Target, byte_windows_io, check, equal, flip,
                    reject, sha, unwind, word)

# ELF VAs from the target. Table, first packed string, escaping/writing, growth.
ROWS = {
    0x2401f40: (0, 0x5ed239, 0x25bf330, 0x231e050),
    0x2402170: (0, 0x5ed239, 0x25bf330, 0x231e050),
    0x25da920: (0x5f0038, 0x5f145e, 0x25e8750, None),
    0x2edf080: (0x641f78, 0x642190, 0x2ecabd0, 0x2ef3770),
    0x4497300: (0x7cf5dc, 0x7d0c45, 0x41c6110, None),
    0x44973b0: (0x7cf5f0, 0x7d0c45, 0x46708b0, 0x43bd910),
    0x449bf30: (0, 0x7d0ddf, 0x46708b0, 0x43bd910),
    0x5192780: (0x91d264, 0x91e4f1, 0x57cf860, None),
    0x5192830: (0x91d278, 0x91e4f1, 0x50a3510, 0x5963a10),
    0x5192a10: (0x91d28c, 0x91e4f1, 0x50a3510, 0x5963a10),
    0x5196f30: (0x91d2cc, 0x91f45f, 0x50a3510, 0x5963a10),
}
SPECIAL = {'open': 0x459ec8, 'filled': 0x91f2d1, 'canceled': 0x4596e0,
           'rejected': 0x4595d8, 'delistedCanceled': 0x452860, 'badAloPxRejected': 0x451400}
ESCAPE = '27format_escaped_str_contents17'
GROW = '21do_reserve_and_handle17'
WRITE = '3str9write_str17'


# One direct edge per copy, chosen to distinguish identical unplaced bodies.
SITES = {
    0x2401f40: 0x259488a, 0x2402170: 0x2402664, 0x25da920: 0x25db155,
    0x2edf080: 0x2ec764d, 0x4497300: 0x4497d17, 0x44973b0: 0x4497ee6,
    0x449bf30: 0x449c574, 0x5192780: 0x520c755, 0x5192830: 0x506afed,
    0x5192a10: 0x5083402, 0x5196f30: 0x50730ea,
}


def callers(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    starts = sorted(t.frames)
    equal(SITES.keys(), ROWS.keys())
    for dest, site in SITES.items():
        a = starts[bisect.bisect_right(starts, site)-1]
        code = t.code(a)
        op, = [i for i in md.disasm(code, a) if i.address == site]
        kind = 'jmp' if site in (0x259488a, 0x520c755, 0x50730ea) else 'call'
        check(op.mnemonic == kind and op.size == 5 and int(op.op_str, 0) == dest, 'caller')
        print('caller', hex(a), hex(a+len(code)), hex(site), kind, op.bytes.hex(), '->', hex(dest))


def frame(elf, symbols, index):
    ref, = [r for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
            if symbols.get_symbol(r['r_info_sym'])['st_shndx'] == index]
    check(ref['r_info_type'] == 2 and not ref['r_addend'], 'frame reference')
    data = elf.get_section_by_name('.eh_frame').data()
    pos = ref['r_offset']-8
    cie = pos+4-word(data, pos+4)
    return data[cie:cie+4+word(data, cie)], data[pos:pos+4+word(data, pos)]


def extract(elf, row):
    symbols = elf.get_section_by_name('.symtab')
    name = row['symbol']
    fn, = symbols.get_symbol_by_name(name)
    index = fn['st_shndx']
    text = elf.get_section(index)
    raw = text.data()
    check(text.name == '.text.'+name and not fn['st_value']
          and len(raw) == row['size'] == fn['st_size'], 'function bounds')
    fields, arms = [], []
    for r in elf.get_section_by_name('.rela'+text.name).iter_relocations():
        i, k = r['r_offset'], r['r_info_type']
        s = symbols.get_symbol(r['r_info_sym'])
        check(r['r_addend'] == -4 and raw[i:i+4] == bytes(4), 'RELA')
        if k == 4:
            check(raw[i-1] == 0xe8 and not s['st_value'], 'direct call')
            fields.append((i, k, s.name))
            continue
        check(k == 2, 'PC32')
        sec = elf.get_section(s['st_shndx'])
        if sec.name == '.rodata.'+name:
            check(not arms and not s['st_value'] and sec.data() == bytes(sec.data_size), 'table')
            for link in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
                off = link['r_offset']
                owner = symbols.get_symbol(link['r_info_sym'])
                check(owner['st_shndx'] == index and not owner['st_value']
                      and link['r_info_type'] == 2 and off == 4*len(arms), 'arm')
                arms.append(link['r_addend']-off)
            check(len(arms)*4 == sec.data_size, 'table size')
            value = None
        else:
            start, size = s['st_value'], s['st_size']
            check(size and start+size <= sec.data_size and sec.name.startswith('.rodata'), 'literal')
            value = sec.data()[start:start+size].decode()
        fields.append((i, k, value))
    equal(row['relocations'], [dict(offset=i, kind=k, addend=-4, width=4) for i, k, _ in fields])
    return raw, fields, arms, *frame(elf, symbols, index)


def load(folder, row):
    with (folder/'x86_64-unknown-linux-gnu/release/deps'/row['cgu']).open('rb') as f:
        return extract(ELFFile(f), row)


def check_paths(raw, entries, names, literals, writer_fields):
    """Follow the capacity-available path from each dispatch arm to its writer."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {i.address: i for i in md.disasm(raw, 0)}
    check(sum(i.size for i in ins.values()) == len(raw), 'decode')
    equal(len(entries), len(names))
    for pc, name in zip(entries, names):
        seen = set()
        literal = size = None
        while pc not in seen:
            seen.add(pc)
            op = ins[pc]
            pc += op.size
            if pc-4 in literals:
                check(op.mnemonic == 'lea' and op.op_str.startswith('rsi, [rip'), 'name address')
                literal = literals[pc-4]
            elif op.mnemonic == 'mov' and op.op_str.startswith('edx, '):
                size = int(op.op_str.split(', ')[1], 0)
            elif op.mnemonic == 'jmp':
                pc = int(op.op_str, 0)
            elif op.mnemonic == 'call':
                check(pc-4 in writer_fields, 'writer call')
                equal((literal, size), (name, len(name)))
                break
            elif op.mnemonic.startswith('j'):
                check(op.mnemonic == 'je', 'full capacity branch')
        else:
            raise ValueError('no writer')


def place(t, windows, a, obj, names):
    table, pool, writer, growth = ROWS[a]
    raw, fields, arms, cie, frame_bytes = obj
    check(frame_bytes[8:12] == bytes(4) and word(frame_bytes, 12) == len(raw), 'frame size')
    print('  CIE', cie.hex(), 'unplaced FDE', frame_bytes.hex())
    unwind(t, a, cie, frame_bytes)
    destinations = {}
    for name in names:
        if name in SPECIAL:
            destinations[name] = SPECIAL[name]
        else:
            destinations[name] = pool
            pool += len(name)
    literals = {i: name for i, k, name in fields if k == 2 and name is not None}
    equal(sorted(literals.values()), sorted(names))
    if table:
        equal(len(arms), len(names))
        cells = b''.join(struct.pack('<i', a+offset-table) for offset in arms)
        ref = t.read('.rodata', table, len(cells))
        equal(cells, ref)
        for j in range(len(arms)):
            reject(equal, flip(cells, j*4), ref)
        print('  table', hex(table), cells.hex(), 'arms', arms)
    else:
        equal((arms, literals), ([], {40: 'sl', 76: 'tp'}))
        equal(raw[1:6], bytes.fromhex('803f017528'))  # cmp [rdi],1 / jne +0x28
    check_paths(raw, arms or [46, 6], names, literals,
                {i for i, k, v in fields if k == 4 and GROW not in v})
    calls = {ESCAPE: writer, GROW: growth} if growth else {WRITE: writer}
    used = set()
    result = bytearray(raw)
    for i, k, value in fields:
        if k == 4:
            key, = [key for key in calls if key in value]
            dest = calls[key]
            used.add(dest)
            w = windows[dest]
            body = t.code(dest)
            check(key in w['label'] and w['raw_equal_bytes'] == w['bytes'] == len(body)
                  and sha(body) == w['target_body_sha256'], 'helper')
        elif value is None:
            dest = table
        else:
            dest = destinations[value]
            data = value.encode()
            ref = t.read('.rodata', dest, len(data))
            equal(data, ref)
            reject(equal, flip(data, len(data)-1), ref)
        struct.pack_into('<i', result, i, dest-4-a-i)
        print('  RELA', hex(i), k, -4, hex(dest), value or 'table')
    equal(used, set(calls.values()))
    target = t.code(a)
    equal(result, target)
    reject(equal, result[:-1], target)
    reject(equal, result+b'\0', target)
    for i, _, _ in fields:
        bad = bytearray(result)
        struct.pack_into('<i', bad, i, struct.unpack_from('<i', result, i)[0]+8)
        reject(equal, bad, target)
    for i in range(len(result)):
        reject(equal, flip(bytes(result), i), target)
    return bytes(result)


def prior(row, placed, raw, fields):
    if row['evidence'] == REL+'/README.md':
        row = row['prior_candidate']
    check(row['component'] == 'orderbook' and row['end']-row['start'] == len(raw)
          and sha(placed) == row['target_body_sha256'], 'registry')
    src = row['source']
    prev = (ROOT/src['path']).read_bytes()[src['offset']:src['offset']+len(raw)]
    equal(sha(prev), src['body_sha256'])
    links = row['relocations']
    masks = json.loads((ROOT/links['path']).read_bytes())
    for key in links['pointer']:
        masks = masks[key]
    sites = {m['offset'] for m in masks}
    equal(masks, [dict(offset=i, width=4, kind=k, addend=-4)
                  for i, k, _ in fields if i in sites])
    restored = bytearray(prev)
    for i in sites:
        restored[i:i+4] = placed[i:i+4]
    equal(restored, placed)
    return row, prev, len(masks)


def compare(args):
    t = Target()
    print('RE-006 #3915 Linux x86-64 node #115', SHA, 'pyelftools', elftools.__version__,
          'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'src/main.rs'):
        print(path, sha((BASE/'harness'/path).read_bytes()))
    callers(t)
    source = (BASE/'harness/src/main.rs').read_text()
    windows = {w['start']: w for w in json.loads(Path(
        'research/catalogue/byte-coverage.json').read_bytes())['windows']}
    shard = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    records = {r['start']: r for r in json.loads((BASE/'records.json').read_bytes())['records']}
    frozen = (BASE/'bodies.bin').read_bytes()
    blob, changes, distinct = bytearray(), {}, set()
    counts = [0]*6
    check(args.first.resolve() != args.second.resolve(), 'two build folders')
    for a in ROWS:
        row = records[a]
        obj = load(args.first, row)
        equal(obj, load(args.second, row))
        raw, fields, arms, _, _ = obj
        off = row['source_offset']
        equal(raw, frozen[off:off+len(raw)])
        equal(sha(raw), row['source_body_sha256'])
        distinct.add(sha(raw))
        part = source.split('enum SerEnumFam%d {' % row['family_idx'])[1].split('}')[0]
        names = re.findall(r'rename = "([^"]+)"', part)
        print(hex(a), hex(a+len(raw)), row['symbol'], row['cgu'], 'census offset', off)
        print('  names', names)
        out = place(t, windows, a, obj, names)
        old, prev, masked = prior(shard[a], out, raw, fields)
        raw_diff = [i for i, b in enumerate(raw) if b != out[i]]
        prior_diff = [i for i, b in enumerate(prev) if b != out[i]]
        print('  object', sha(raw), 'unequal', raw_diff)
        print('  previous', sha(prev), 'unequal', prior_diff)
        print('  placed', sha(out), len(out), 'unequal []')
        totals = [len(raw)-len(raw_diff), len(raw)-len(prior_diff), len(fields),
                  masked, len(arms), len(names)]
        counts = [x+y for x, y in zip(counts, totals)]
        src = dict(path=REL+'/placed.bin', encoding='binary', offset=len(blob), body_sha256=sha(out))
        new = dict(old, source=src, evidence=REL+'/README.md', prior_candidate=old,
                   relocations=None, boundary_basis='Complete #115 order enum FDE and CFI, '
                   'rustc 1.95.0 ThinLTO with literal, dispatch and helper operands placed')
        check(shard[a] in (old, new), 'replacement')
        changes[old['id']] = new
        blob.extend(out)
    print(len(changes), 'FDEs', len(distinct), 'object bodies', len(blob), 'placed bytes')
    print('raw equal, previous equal, RELA, previous masks, table cells, names', counts)
    print('rejected every shifted operand (+8), byte flip, short/long extent, changed cell, '
          'changed name and four frame mutations per FDE')
    if args.generate:
        (HERE/'placed.bin').write_bytes(blob)
    equal(blob, (HERE/'placed.bin').read_bytes())
    if args.register:
        check(HERE == ROOT/REL, 'packet path')
        pins = json.loads((ROOT/byte_windows_io.REGISTRY).read_bytes())['evidence_sha256']
        for name in ('README.md', 'status.py', 'placed.bin', 'offline.log'):
            pins[REL+'/'+name] = sha((HERE/name).read_bytes())
        byte_windows_io.replace_windows(ROOT, changes, pins)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    compare(cli.parse_args())
