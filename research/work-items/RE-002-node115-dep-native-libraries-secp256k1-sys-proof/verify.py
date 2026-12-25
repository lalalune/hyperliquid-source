"""Offline #115 native unwind replay. Optional regeneration from pinned archives."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PEER = HERE.parent / 'RE-002-node115-secp-c-link'
sys.path.insert(0, str(PEER))
import rebuild as c

check = c.require
u32 = struct.Struct('<I').unpack_from
pair = struct.Struct('<ii')


CALLS = [(0x10, 4, 'selftest'), (0x17, 4, 'context_preallocated_size'),
         (0x63, 2, 'ecmult_gen_blind')]


def check_calls(eh, text, records, table):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from elftools.dwarf.callframe import CallFrameInfo
    from elftools.dwarf.structs import DWARFStructs
    from io import BytesIO

    info = CallFrameInfo(BytesIO(eh.data()), eh['sh_size'], eh['sh_addr'],
                         DWARFStructs(True, 32, 8), for_eh_frame=True)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    for prefix in c.PREFIX.values():
        caller = records[prefix + 'context_preallocated_create']
        pc = caller['start']
        fde = info._parse_entry_at(table[pc] - eh['sh_addr'])
        rules = fde.get_decoded().table
        body = c.read(text, pc, caller['end'] - pc)
        ins = list(md.disasm(body, pc))
        check(sum(i.size for i in ins) == len(body) and ins[-1].mnemonic == 'ret', 'decode')
        calls = [i for i in ins if i.mnemonic == 'call']
        print(prefix, hex(pc), 'FDE', hex(table[pc]))
        for i, (offset, kind, suffix) in zip(calls, CALLS, strict=True):
            dest = records[prefix + suffix]['start']
            check(i.bytes[0] == 0xe8 and i.address + 1 == pc + offset
                  and i.operands[0].imm == dest, 'direct edge')
            state = max((s for s in rules if s['pc'] <= i.address), key=lambda s: s['pc'])
            check((state['cfa'].reg, state['cfa'].offset) == (7, 32)
                  and all(state[r].type == 'OFFSET' and state[r].arg == off
                          for r, off in [(16, -8), (6, -16), (3, -24)]), 'saved registers')
            print(f'  {i.address:#x} {suffix} {dest:#x} CFA=rsp+32 RIP/RBP/RBX=-8/-16/-24')


def compile_inputs(cache, work):
    _, objects, inputs = c.compile_objects(cache.resolve(), 'gcc', work)
    prior = json.loads((PEER / 'linked-comparison.json').read_text())
    check(inputs == prior['sources'], 'pins and flags')
    sysroot = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True)
    lld = Path(sysroot.strip()) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
    out = work / 'layout'
    roots = ['-u' + p + r for p in c.PREFIX.values() for r in c.ROOTS]
    subprocess.run([lld, '-flavor', 'gnu', '--gc-sections', '--unresolved-symbols=ignore-all',
                    '-e', '0', *roots, *objects, '-o', out], check=True)
    trial = c.elf(out)
    symbols = c.symbols(trial)
    base = trial.get_section_by_name('.text')['sh_addr']
    lines = []
    for obj in objects:
        unit = c.elf(obj)
        rel = unit.get_section_by_name('.rela.eh_frame')
        if rel is None:
            continue
        tab = unit.get_section(rel['sh_link'])
        frames = unit.get_section_by_name('.eh_frame').data()
        cie = frames[:4 + u32(frames)[0]]
        check(cie == trial.get_section_by_name('.eh_frame').data()[:len(cie)], 'common CIE')
        for row in rel.iter_relocations():
            symbol = tab.get_symbol(row['r_info_sym'])
            sec = unit.get_section(symbol['st_shndx'])
            name = sec.name.removeprefix('.text.')
            if name not in symbols:
                continue
            check(row['r_info_type'] == 2 and row['r_addend'] == symbol['st_value'] == 0,
                  'expected R_X86_64_PC32 against section + 0')
            if name.endswith('_context_preallocated_create'):
                prefix = name.removesuffix('context_preallocated_create')
                calls, got = [], []
                for edge in unit.get_section_by_name('.rela' + sec.name).iter_relocations():
                    if edge['r_info_type'] in (2, 4):
                        ref = tab.get_symbol(edge['r_info_sym'])
                        dest = ref.name or unit.get_section(ref['st_shndx']).name.removeprefix('.text.')
                        check(dest.startswith(prefix) and edge['r_addend'] == -4, 'call symbol')
                        calls.append((edge['r_offset'], edge['r_info_type'], dest[len(prefix):]))
                    else:
                        ref = tab.get_symbol(edge['r_info_sym'])
                        check(edge['r_info_type'] == 42 and edge['r_addend'] == -4, 'GOT reference')
                        got.append((edge['r_offset'], ref.name))
                check(got == [(0x28, prefix + 'default_illegal_callback_fn'),
                              (0x4c, prefix + 'default_error_callback_fn')], 'callback relocations')
                check(calls == CALLS, 'constructor relocations')
                lines.append('# ' + name + ' ' + sec.data().hex())
            pos = row['r_offset'] - 8
            raw = frames[pos:pos + 4 + u32(frames, pos)[0]]
            sym = symbols[name]
            check(sym['st_size'] == sec['sh_size'] == u32(raw, 12)[0], 'function extent')
            lines.append(f"{name} {sym['st_value'] - base:x} {c.digest(sec.data())} "
                         f"{row['r_offset']:x} {raw.hex()}")
    check(len(lines) - 2 == len(symbols) == 103, 'GC set')
    return '\n'.join([cie.hex(), *lines]) + '\n'


def compare(label, predicted, actual):
    check(predicted == actual, label)


def reject(label, expected, damaged):
    try:
        compare(label, expected, damaged)
    except ValueError:
        print('rejected', label)
        return
    raise ValueError('control accepted')


def replay(source):
    node = c.elf(c.ROOT / 'artifacts/node/115/hl-node')
    check(c.digest(node.stream.getbuffer()) == c.TARGET, 'capture')
    print('RE-002 #3929 Linux x86-64 #115', c.TARGET)
    text = node.get_section_by_name('.text')
    hdr = node.get_section_by_name('.eh_frame_hdr')
    eh = node.get_section_by_name('.eh_frame')
    head = hdr.data()
    h = hdr['sh_addr']
    check(head[:4] == bytes.fromhex('011b033b') and h + 4 + u32(head, 4)[0] == eh['sh_addr']
          and len(head) == 12 + 8 * u32(head, 8)[0], 'header format')
    lines = source.splitlines()
    cie = bytes.fromhex(lines[0])
    prior = json.loads((PEER / 'linked-comparison.json').read_text())
    records = {r['symbol']: r for r in prior['records']}
    linked = (PEER / 'linked-code.bin').read_bytes()
    check(c.digest(linked) == prior['text_sha256'], 'peer linked image')
    rows = [line.split() for line in lines[1:] if not line.startswith("#")]
    check(len(rows) == len(records) == 103 and set(records) == {x[0] for x in rows}, 'names')
    callers = {}
    for line in lines[1:]:
        if line.startswith('#'):
            _, name, code = line.split()
            callers[name] = bytes.fromhex(code)
            check(c.digest(bytes.fromhex(code)) == records[name]['unlinked_sha256'], 'caller hex')
    for prefix in c.PREFIX.values():
        name = prefix + 'context_preallocated_create'
        r = records[name]
        target = c.read(text, r['start'], r['end'] - r['start'])
        diff = [i for i, (x, y) in enumerate(zip(callers[name], target, strict=True)) if x != y]
        check(len(target) - len(diff) == r['before_raw_equal_bytes'], 'peer raw comparison')
        print(name, 'raw differences', len(diff), 'offsets', *map(hex, diff))
    anchors = []
    for name, offset, digest, _, _ in rows:
        if name.endswith('_sha256_transform'):
            r = records[name]
            body = linked[r['offset']:r['offset'] + r['end'] - r['start']]
            check(r['relocations'] == 0 and c.digest(body) == digest, 'anchor')
            anchors.append({va - int(offset, 16) for va in c.occurrences(text, body, 16)})
    check(len(anchors) == 2, 'two anchors')
    base, = set.intersection(*anchors)
    compare('prior text', linked, c.read(text, base, len(linked)))
    # Use the predecessor alone to locate the next header slot and FDE.
    candidates = [(pc + h, f + h, i) for i, (pc, f) in enumerate(pair.iter_unpack(head[12:]))
                  if pc + h < base]
    pc, prev, idx = max(candidates)
    length, back, delta, size = struct.unpack('<IIiI', c.read(eh, prev, 16))
    check(prev + 8 + delta == pc and (pc + size + 15) & ~15 == base, 'preceding FDE')
    common = prev + 4 - back
    compare('shared CIE', cie, c.read(eh, common, len(cie)))
    start = prev + 4 + length
    slot = 12 + (idx + 1) * 8
    print(f'text={base:#x}+{len(linked)} peer={pc:#x}/{prev:#x} CIE={common:#x}')
    frames = bytearray()
    table = []
    counts = Counter()
    for name, offset, digest, reloc, data in rows:
        raw = bytes.fromhex(data)
        n, pointer, zero, span = struct.unpack_from('<IIII', raw)
        va = base + int(offset, 16)
        r = records[name]
        check((va, va + span, digest) == (r['start'], r['end'], r['unlinked_sha256']), name)
        check(n + 4 == len(raw) and pointer == int(reloc, 16) - 4 and zero == raw[16] == 0,
              'object CIE offset / initial location / augmentation')
        f = start + len(frames)
        entry = struct.pack('<IIi', n, f + 4 - common, va - (f + 8)) + raw[12:]
        for label, a, b in [('CIE', 4, 8), ('PC32', 8, 12)]:
            counts[label] += sum(x != y for x, y in zip(raw[a:b], entry[a:b]))
        frames.extend(entry)
        table.append((va, f))
    index = b''.join(pair.pack(pc - h, f - h) for pc, f in sorted(table))
    actual = c.read(eh, start, len(frames))
    compare('FDEs', frames, actual)
    compare('search index', index, head[slot:slot + len(index)])
    following = pair.unpack_from(head, slot + len(index))
    check(following[1] + h == start + len(frames), 'right neighbor')
    print('103 FDEs raw differing bytes', dict(counts), 'total', sum(counts.values()))
    for section, va, data in [('.eh_frame', start, frames), ('.eh_frame_hdr', h + slot, index)]:
        print(f'{section} [{va:#x},{va+len(data):#x}) {len(data)} exact {c.digest(data)}')
    check_calls(eh, text, records, dict(table))
    bad = bytearray(actual)
    bad[18] ^= 1
    reject('first CFA opcode bit flip +18', frames, bad)
    damaged = bytearray(head[slot:slot + len(index)])
    damaged[4:8], damaged[12:16] = damaged[12:16], damaged[4:8]
    reject('exchanged first two FDE pointers', index, damaged)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--archives', type=Path)
    args = parser.parse_args()
    path = HERE / 'objects.txt'
    if args.archives:
        with tempfile.TemporaryDirectory() as d:
            generated = compile_inputs(args.archives, Path(d))
        compare('fresh GCC records', generated, path.read_text())
    replay(path.read_text())
