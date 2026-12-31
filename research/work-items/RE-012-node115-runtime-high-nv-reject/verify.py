"""Reproduce the #115 rejected NV frame cleanup and check each Arc dispatch."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPER = ROOT / 'research/work-items/RE-012-node115-runtime-high-writer-cleanup/verify.py'
spec = importlib.util.spec_from_file_location('writer', HELPER)
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
require, sha = w.require, w.sha
VA = {'closed': 0x5a81590, 'msg': 0x4ece1f0, 'literal': 0x93b8fe,
      'reject': 0x5a52890, 'body': 0x5a8d7c0, 'rows': 0x5a8b3e0, 'bytes': 0x5a8e7c0,
      'parent': 0x5a4fc50, 'certified': 0x5a59df0, w.FREE: 0x635de30, w.PANIC: 0x1680cab}
SIZE = {'reject': 142, 'closed': 187, 'body': 160, 'rows': 155, 'bytes': 57}
SITES = {
    'closed': {10: 'literal', 20: 'msg', 46: 'body', 80: 'rows', 108: 'bytes',
               150: 'rows', 158: w.RESUME, 169: 'reject', 177: w.RESUME, 183: w.PANIC},
    'reject': {26: 'body', 61: 'rows', 91: 'bytes', 130: 'rows', 138: w.RESUME},
    'body': {28: w.FREE, 37: 'parent', 49: 'certified', 85: w.FREE, 113: 'certified',
             142: w.FREE, 150: w.RESUME, 156: w.PANIC},
    'rows': {31: 'bytes', 99: w.FREE, 139: w.FREE},
    'bytes': {21: w.FREE, 51: w.FREE},
}


def build(directory, wrong_literal=False):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--offline', '--bin', 'nv-reject']
    if wrong_literal:
        cmd.extend(['--features', 'wrong-literal'])
    cmd.extend(['--', '-Clink-arg=-Wl,--emit-relocs'])
    print(' '.join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=HERE/'model',
                   env=dict(os.environ, CARGO_HOME=str(directory/'empty'), CARGO_TARGET_DIR=str(directory)))
    return w.Image((directory/'release/nv-reject').read_bytes())


def symbols(image):
    all_symbols = list(image.elf.get_section_by_name('.symtab').iter_symbols())
    result = {}
    for key, name in [('closed', 'nv_reject6closed'), ('msg', 'anyhow..Error$GT$3msg17h'),
                      ('reject', 'nv_reject..Rejected$GT$'), ('parent', 'nv_reject..Parent$GT$'),
                      ('certified', 'nv_reject..Certified$GT$'), (w.FREE, w.FREE),
                      (w.PANIC, '4core9panicking16panic_in_cleanup')]:
        result[key], = (s for s in all_symbols if name in s.name)
    for role in ('bytes', 'rows', 'body'):
        size = SIZE[role]
        result[role], = (s for s in all_symbols if 'Arc$LT$T$C$A$GT$9drop_slow' in s.name
                         and s['st_size'] == size)
    # Use the transport packet's original symbol binding only as a dependency witness.
    previous = ROOT / 'research/work-items/RE-012-node115-tcp-client/records.json'
    binding = json.loads(previous.read_bytes())['records'][7]
    require(binding['start'] == VA['msg'] and result['msg'].name.startswith(binding['symbol'])
            and result['msg']['st_size'] == binding['source_size'] == 51, 'anyhow binding')
    return result


def frame(image, role, start):
    f, = image.frames[start]
    require(f['end'] == start + SIZE[role], 'FDE extent')
    if role == 'reject':
        data = image.read('.gcc_except_table', f['lsda'], 12)
        require(data == bytes.fromhex('ffff0108150967001e700000'), 'cleanup LSDA')
        return dict(f, lsda_bytes=data.hex())
    return image.frame(start, SIZE[role])


def edge(image, code, start, off, role, addresses):
    if role == 'literal':
        addr = w.dest(code, start, off)
        require(code[off-3:off] == b'\x48\x8d\x3d' and
                addr == addresses[role] and image.read('.rodata', addr, 28) ==
                b'client block receiver closed', 'error literal')
        return addr
    if role in ('parent', 'certified', 'reject', 'msg', w.RESUME):
        return image.operand(code, start, off, role, addresses)
    require(code[off-2:off] in (b'\xff\x15', b'\xff\x25', b'\x8b\x25'), 'GOT instruction')
    slot = w.dest(code, start, off)
    image.read('.got', slot, 8)
    require(image.got.get(slot) == addresses[role], 'wrong GOT destination')
    return slot


def record(image, target, role, syms, relocs):
    addrs = {key: sym['st_value'] for key, sym in syms.items()}
    va, start, size = addrs[role], VA[role], SIZE[role]
    require(syms[role]['st_size'] == size, 'symbol size')
    source = image.read('.text', va, size)
    captured = target.read('.text', start, size)
    fields = [(r['r_offset']-va, r) for r in relocs if va <= r['r_offset'] < va+size]
    table = image.elf.get_section_by_name('.symtab')
    if role == 'closed':
        literal = fields[0][1]
        sym = table.get_symbol(literal['r_info_sym'])
        addrs['literal'] = sym['st_value'] + literal['r_addend'] + 4

    def validate(left, right, sites):
        require([i for i, _ in sites] == list(SITES[role]), 'relocation coverage')
        rows = []
        for off, rel in sites:
            name = SITES[role][off]
            kind, addend = rel['r_info_type'], rel['r_addend']
            symbol = table.get_symbol(rel['r_info_sym'])
            if name == 'literal':
                require(kind == 2 and symbol['st_info']['type'] == 'STT_SECTION' and
                        image.elf.get_section(symbol['st_shndx']).name == '.rodata', 'PC32 data')
            elif name == 'msg':
                require(kind == 4 and symbol.name == syms[name].name and addend == -4, 'msg call')
            elif name in ('parent', 'certified', 'reject'):
                require(kind == 4 and symbol['st_info']['type'] == 'STT_SECTION' and
                        symbol['st_value'] + addend + 4 == addrs[name], 'section branch')
            else:
                require(addend == -4, 'addend')
                if name == w.RESUME:
                    require(kind == 4 and symbol.name == name, 'resume import')
                else:
                    require(kind == 9 and symbol.name == syms[name].name, 'GOT symbol')
            a = edge(image, left, va, off, name, addrs)
            b = edge(target, right, start, off, name, VA)
            rows.append(dict(offset=off, kind=kind, width=4, addend=addend, role=name,
                             symbol=symbol.name or image.elf.get_section(symbol['st_shndx']).name, source_operand=a, target_operand=b,
                             source_destination=addrs.get(name, a), target_destination=VA.get(name, b)))
        result = w.compare(left, right, rows)
        require(result['relocation_qualified'], 'non-relocation diff')
        return rows, result

    rows, comparison = validate(source, captured, fields)
    if role in ('reject', 'closed'):
        for i in range(size):
            for left in (True, False):
                changed = bytearray(source if left else captured)
                changed[i] ^= 1
                try:
                    validate(changed if left else source, captured if left else changed, fields)
                except ValueError:
                    continue
                raise AssertionError((i, left))
        for index, (off, field) in enumerate(fields):
            bad = fields.copy()
            bad[index] = (off, dict(field.entry, r_info_type=4 if field['r_info_type'] == 2 else 2))
            try:
                validate(source, captured, bad)
            except ValueError:
                continue
            raise AssertionError(off)
    return source, dict(role=role, start=start, end=start+size, source_offset=0,
                        source_body_sha256=sha(source), target_body_sha256=sha(captured),
                        source_frame=frame(image, role, va), target_frame=frame(target, role, start),
                        relocations=rows, **comparison)


def collect(image, node):
    syms = symbols(image)
    relocs = list(image.elf.get_section_by_name('.rela.text').iter_relocations())
    items = {role: record(image, node, role, syms, relocs) for role in SIZE}
    source, row = items.pop('reject')
    second, error = items.pop('closed')
    error['source_offset'] = len(source)
    return source + second, dict(records=[row, error], summary=w.summarize([row, error]),
                        uncredited_callees=[dict(r, source_hex=b.hex()) for b, r in items.values()])


def caller(node):
    pc = 0x5a81590
    code = node.read('.text', pc, 187)
    require(code[7:10] == b'\x48\x8d\x3d' and w.dest(code, pc, 10) == 0x93b8fe and
            node.read('.rodata', 0x93b8fe, 28) == b'client block receiver closed', 'error literal')
    require(code[0xa8] == 0xe8 and w.dest(code, pc, 0xa9) == VA['reject'], 'reject edge')
    for off, role in [(0x2e, 'body'), (0x50, 'rows'), (0x6c, 'bytes'), (0x96, 'rows')]:
        edge(node, code, pc, off, role, VA)
    return node.frame(pc, 187)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = w.TARGET.read_bytes()
    require(sha(data) == w.SHA, 'wrong #115 digest')
    print(HERE.name, w.SHA, flush=True)
    node = w.Image(data)
    proof = caller(node)
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        body, doc = collect(build(Path(tmp)/'one'), node)
        require((body, doc) == collect(build(Path(tmp)/'two'), node), 'two-build mismatch')
        control = build(Path(tmp)/'two', wrong_literal=True)
        changed = symbols(control)['closed']
        va = changed['st_value']
        raw = control.read('.text', va, changed['st_size'])
        literal = control.read('.rodata', w.dest(raw, va, 10), 28)
        test = w.compare(raw, node.read('.text', VA['closed'], 187),
                         doc['records'][1]['relocations'])
        require(test['relocation_qualified'] and literal == b'client block receiver CLOSED',
                'control must reach literal check')
        try:
            collect(control, node)
        except ValueError as exc:
            require(str(exc) == 'error literal', 'unexpected rejection')
        else:
            raise AssertionError('accepted wrong literal')
        doc.update(work_item=HERE.name, component='node-runtime', issue=3927, target_sha256=w.SHA,
                   helper_sha256=sha(HELPER.read_bytes()), caller=proof,
                   control=dict(body=raw.hex(), literal=literal.decode(), comparison=test))
    for name, blob in [('bodies.bin', body), ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
    print('Two builds agree. Rejected 658 byte flips, 15 wrong kinds and wrong literal.')
    print(doc['summary'])


if __name__ == '__main__':
    main()
