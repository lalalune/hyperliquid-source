#!/usr/bin/env python3
"""RE-012 #3927: the string literals that only node-runtime functions of node #115 use, compared with what rustc emits for the
same `&'static str`. The captured binary is read as data and never run.

  literals.py --scan         find the literals of #115, their lengths and their users (target.json)
  literals.py --build DIR    write probe.rs, compile it, and write probe.bin and records.json
  literals.py --verify       recheck records.json, probe.bin and probe.rs against #115
  literals.py --register     register one data window per literal that elsewhere.json does not name

A literal has no end mark. It ends where the next object starts: at the next address that a lea or a relocation of #115 reaches,
or at a zero byte before that, or after 16 bytes where the linker put the constants of that size. A literal counts only if an instruction near its
lea has as an immediate the length, or twice the length plus one, which is how fmt::Arguments of Rust 1.95 holds a plain text.
"""
import argparse
import bisect
import csv
import hashlib
import importlib.util
import json
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = str(HERE.relative_to(ROOT))
SHARD = 'research/data-windows/fp-node-runtime-text-literals.json'
MERGED = range(0x450400, 0x45a400)  # constants of 16, 32, 8 and 4 bytes, in this order; every registered window here has such a size
MERGED_16 = range(0x450400, 0x456c00)
NEAR = 14  # instructions on each side of the operand
spec = importlib.util.spec_from_file_location('format_templates', ROOT / 'research/work-items/RE-012-i3927-format-templates/templates.py')
templates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(templates)
base = templates.base


def section(image, name):
    return next(s for s in image.secs if s['name'] == name)


def sites(image, start):
    """address -> the immediates near the operands of one function that reach it with a lea."""
    import capstone
    from capstone import x86
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(image.read(start, sum(image.fde[start])), start))
    found = defaultdict(set)
    for at, insn in enumerate(code):
        if insn.mnemonic != 'lea' or insn.operands[1].mem.base != x86.X86_REG_RIP:
            continue
        va = insn.address + insn.size + insn.operands[1].mem.disp
        if image.section_of(va) == '.rodata':
            for other in code[max(0, at - NEAR):at + NEAR + 1]:
                found[va] |= {o.imm for o in other.operands if o.type == x86.X86_OP_IMM and other.mnemonic in ('mov', 'push')}
    return found


def text(data):
    try:
        out = data.decode()
    except UnicodeDecodeError:
        return None
    return out if all(c.isprintable() or c == '\n' for c in out) else None


def length(image, va, immediates, reached):
    """The size of the text at va if it ends with the next object and the code has this number, else None."""
    size = reached[bisect.bisect_right(reached, va)] - va
    data = image.read(va, min(size, 4000)).split(b'\0')[0]
    if va in MERGED_16 and va % 16 == 0 and len(data) > 16 and 16 in immediates and text(data[:16]):
        return 16
    if not {len(data), 2 * len(data) + 1} & immediates or not text(data) or len(data) < 4 and len(data) < size:
        return None
    return len(data)


def references(image, low, high):
    """The places in .text that may hold an operand that reaches [low, high), as address -> places, and the sorted addresses
    there that a lea or a relocation has. An operand with an immediate after it is not found."""
    import numpy
    code_section = section(image, '.text')
    code = image.data[code_section['offset']:code_section['offset'] + code_section['size']]
    raw = numpy.frombuffer(code, dtype=numpy.uint8)
    found, leas = defaultdict(list), set()
    for shift in range(4):
        disp = numpy.frombuffer(code[shift:shift + (len(code) - shift) // 4 * 4], dtype='<i4').astype(numpy.int64)
        at = shift + 4 * numpy.arange(len(disp), dtype=numpy.int64)
        to = code_section['address'] + at + 4 + disp
        hit = (to >= low) & (to < high) & (at >= 3)
        at, to = at[hit], to[hit]
        lea = (raw[at - 3] & 0xfb == 0x48) & (raw[at - 2] == 0x8d) & (raw[at - 1] & 0xc7 == 5)
        leas |= set(to[lea].tolist())
        for place, va in zip(at.tolist(), to.tolist()):
            found[va].append(code_section['address'] + place)
    pointed = {r[2] for r in image.rela.values() if r[0] == 8 and low <= r[2] < high}
    return found, sorted(leas | pointed | {high}), pointed


def windows_of(shard):
    index = json.loads((ROOT / 'research/data-windows.json').read_text())
    taken = [w for p in index['shards'] if p != shard for w in json.loads((ROOT / p).read_text())['data_windows']]
    return sorted((w['address'], w['address'] + w['size']) for w in taken + index['data_windows'])


def scan(image):
    with open(ROOT / templates.INVENTORY) as rows:
        counted = {int(r['start_va'], 16) for r in csv.DictReader(rows, delimiter='\t') if r['set'] in 'ABC'}
    near = defaultdict(set)
    for start in sorted(counted):
        for va, immediates in sites(image, start).items():
            near[va] |= immediates
    rodata = section(image, '.rodata')
    places, reached, pointed = references(image, rodata['address'], rodata['address'] + rodata['size'])
    starts = sorted(image.fde)
    taken, rows, left, seen = windows_of(SHARD), [], [], Counter()
    for va in sorted(near):
        at = bisect.bisect_right(taken, (va, 1 << 62)) - 1
        if at >= 0 and taken[at][1] > va:
            seen['covered'] += 1
            continue
        users = {starts[bisect.bisect_right(starts, p) - 1] for p in places[va]}
        size = length(image, va, near[va], reached)
        if size is None:
            left.append(hex(va))
        elif at + 1 < len(taken) and taken[at + 1][0] < va + size or not users <= counted or va in pointed:
            seen['shared'] += 1
        else:
            rows.append(dict(address=hex(va), size=size, text=text(image.read(va, size)), users=[hex(u) for u in sorted(users)],
                             target_body_sha256=base.sha(image.read(va, size))))
    doc = dict(target_sha256=base.SHA256, functions=len(counted), reached=len(near), covered=seen['covered'],
               shared=seen['shared'], left=sorted(left), records=rows)
    (HERE / 'target.json').write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + '\n')
    print('%d functions reach %d addresses with a lea: %d have a data window, %d have other users too, %d without a text or a length, '
          '%d literals are left' % (len(counted), len(near), seen['covered'], seen['shared'], len(left), len(rows)))


def first_of(rows):
    """text -> the first address with it."""
    return {r['text']: r['address'][2:] for r in reversed(rows)}


def probe(rows):
    out, first = ['// Written by literals.py from target.json. One function per text.', ''], first_of(rows)
    for r in rows:
        if first[r['text']] != r['address'][2:]:
            continue
        out += ['#[unsafe(no_mangle)]', "pub fn l_%s() -> &'static str {" % r['address'][2:],
                '    %s' % json.dumps(r['text'], ensure_ascii=False, sort_keys=True), '}', '']
    return '\n'.join(out)


def compiled(path):
    """What each function of the object refers to: a section of its own, or an element of a mergeable one."""
    import io
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    symbols, found = elf.get_section_by_name('.symtab'), {}
    for rela in elf.iter_sections():
        if rela['sh_type'] != 'SHT_RELA' or '.text.' not in rela.name:
            continue
        for r in rela.iter_relocations():
            symbol = symbols.get_symbol(r['r_info_sym'])
            target = elf.get_section(symbol['st_shndx'])
            # The operand ends with its field, so the addend is four less than the offset.
            at, step = symbol['st_value'] + r['r_addend'] + 4, target['sh_entsize']
            data = target.data()[at:at + step] if step else target.data()
            if not target.name.startswith('.rodata') or not step and at:
                raise ValueError('%s: %s+%d' % (rela.name, target.name, at))
            found.setdefault(rela.name.rsplit('.l_', 1)[-1], []).append((data, step))
    return found


def build(directory):
    target = json.loads((HERE / 'target.json').read_text())
    directory.mkdir(parents=True)
    (HERE / 'probe.rs').write_text(probe(target['records']))
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--crate-type=lib', '--crate-name=probe', '--emit=obj',
                    '-Copt-level=3', '-Ccodegen-units=1', '-o', str(directory / 'probe.o'), str(HERE / 'probe.rs')], check=True)
    found, blob, rows, kinds = compiled(directory / 'probe.o'), b'', [], Counter()
    first = first_of(target['records'])
    for r in target['records']:
        (data, step), = found[first[r['text']]]
        if len(data) != r['size']:
            raise ValueError('%s: %d bytes for %d' % (r['address'], len(data), r['size']))
        rows.append(dict(r, element=step, source_offset=len(blob), source_body_sha256=base.sha(data)))
        blob += data
        kinds[step] += 1
    (HERE / 'probe.bin').write_bytes(blob)
    doc = dict(target_sha256=base.SHA256, probe_sha256=base.sha(blob), records=rows)
    (HERE / 'records.json').write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + '\n')
    print(len(rows), 'literals compiled,', len(blob), 'B; size of the mergeable element:', dict(sorted(kinds.items())))


def differences(image, doc, blob, near):
    """The records that do not hold."""
    bad = []
    for r in doc['records']:
        va, n = int(r['address'], 16), r['size']
        body, target = blob[r['source_offset']:r['source_offset'] + n], image.read(va, n)
        uses = any({n, 2 * n + 1} & near[u].get(va, set()) for u in r['users'])
        if (body != target or base.sha(target) != r['target_body_sha256'] or text(body) != r['text'] or not uses
                or bool(r['element']) != (va in MERGED) or r['element'] and (va % r['element'] or n != r['element'])):
            bad.append(r['address'])
    return bad


def verify(image):
    doc, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'probe.bin').read_bytes()
    if base.sha(blob) != doc['probe_sha256'] or (HERE / 'probe.rs').read_text() != probe(doc['records']):
        raise SystemExit('FAIL: probe')
    near = {u: sites(image, int(u, 16)) for u in {u for r in doc['records'] for u in r['users']}}
    bad = differences(image, doc, blob, near)
    if bad:
        raise SystemExit('FAIL: %s' % bad)
    missed = 0
    for r in doc['records']:
        for at in (0, r['size'] - 1):
            other = bytearray(blob)
            other[r['source_offset'] + at] ^= 1
            missed += not differences(image, dict(records=[r]), bytes(other), near)
    if missed:
        raise SystemExit('FAIL: %d changed bytes not noticed' % missed)
    size = sum(r['size'] for r in doc['records'])
    print('%d of %d literals equal, %d B; %d functions use them; %d changed bytes noticed'
          % (len(doc['records']), len(doc['records']), size, len(near), 2 * len(doc['records'])))
    return len(doc['records']), size


def register():
    doc, windows = json.loads((HERE / 'records.json').read_text()), []
    elsewhere = set(json.loads((HERE / 'elsewhere.json').read_text()))
    for r in doc['records']:
        if r['address'] in elsewhere:
            continue
        va = int(r['address'], 16)
        windows.append(dict(
            id='node115-node-runtime-literal-%x' % va, target='node115', component='node-runtime',
            label='text %s (%#x)' % (json.dumps(r['text'], ensure_ascii=False, sort_keys=True), va), section='.rodata', address=va, size=r['size'],
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/probe.bin', encoding='binary', offset=r['source_offset'], length=r['size'],
                        body_sha256=r['source_body_sha256']),
            source_kind="Rust 1.95.0 probe: a &'static str with the same text",
            boundary_basis='Starts where a lea of a node-runtime function points; the size is an immediate beside it, and the next object or a zero byte follows',
            evidence=REL + '/records.json', relocations=None))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows),
                                         separators=(',', ':'), ensure_ascii=False, sort_keys=True) + '\n')
    path = ROOT / 'research/data-windows.json'
    index = json.loads(path.read_text())
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in ('probe.bin', 'records.json'):
        index['evidence_sha256'][REL + '/' + name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    path.write_text(json.dumps(index, indent=2, sort_keys=True) + '\n')
    print('registered', len(windows), 'data windows', sum(w['size'] for w in windows), 'B')


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--scan', action='store_true')
    mode.add_argument('--build', type=Path)
    mode.add_argument('--verify', action='store_true')
    mode.add_argument('--register', action='store_true')
    args = parser.parse_args()
    if args.register:
        register()
    elif args.build:
        build(args.build.resolve())
    elif args.scan:
        scan(templates.load())
    else:
        verify(templates.load())


if __name__ == '__main__':
    main()
