"""Static #115 gossip RPC reply cleanup comparison. Only built Rust symbols supply code."""
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPER = ROOT / 'research/work-items/RE-012-node115-runtime-high-writer-cleanup/verify.py'
ERROR = ROOT / 'research/work-items/RE-012-node115-gossip-error-ownership/error.rs'
spec = importlib.util.spec_from_file_location('writer', HELPER)
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
require, sha = w.require, w.sha
VA = {'result': 0x5a3b760, 'reply': 0x5a4fa00, 'error': 0x5a4b050,
      'vector': 0x5b4c550, 'iterator': 0x51e8720, 'body': 0x5a8d7c0, 'rows': 0x5a8b3e0,
      'split': 0x5b0b620, w.FREE: 0x635de30, w.PANIC: 0x1680cab, 'unwrap': 0x1680c10,
      'jump': 0x939338, 'first': 0x64a36e8, 'second': 0x64a37a8}
SIZE = {'result': 18, 'reply': 288, 'error': 213, 'vector': 180, 'iterator': 938}
SITES = {
    'result': {5: 'error', 14: 'reply'},
    'reply': {131: 'vector', 180: w.FREE, 231: 'iterator', 276: w.FREE, 284: w.RESUME},
    'error': {39: 'jump', 80: w.FREE, 129: w.FREE, 179: w.FREE},
    'vector': {28: 'body', 35: 'rows', 120: 'rows', 128: w.PANIC, 157: 'split',
               170: w.RESUME, 176: w.PANIC},
    'iterator': {233: w.FREE, 302: w.FREE, 499: w.FREE, 904: w.FREE,
                 911: 'first', 917: 'unwrap', 926: 'second', 932: 'unwrap'},
}
LOCATION = {'first': (600, 48), 'second': (198, 39)}
NAV = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
JUMPS = [52, 52, 205, 84] + [205]*12 + [52, 52, 52, 106]


def build(directory):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--offline',
           '--bin', 'rpc-reply', '--', '-Clink-arg=-Wl,--emit-relocs']
    print(' '.join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=HERE/'model',
                   env=dict(os.environ, CARGO_HOME=str(directory/'empty'), CARGO_TARGET_DIR=str(directory)))
    return w.Image((directory/'release/rpc-reply').read_bytes())


def symbols(image):
    all_symbols = list(image.elf.get_section_by_name('.symtab').iter_symbols())
    result = {}
    for key, name in [('result', 'drop_in_place$LT$core..result..Result$LT$rpc_reply..Reply'),
                      ('reply', 'drop_in_place$LT$rpc_reply..Reply$GT$'),
                      ('error', 'drop_in_place$LT$rpc_reply..error..NodeError$GT$'),
                      ('split', 'drop_in_place$LT$rpc_reply..Split$GT$'),
                      ('vector', 'alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop'),
                      ('iterator', 'btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next'),
                      (w.FREE, w.FREE), (w.PANIC, '4core9panicking16panic_in_cleanup'),
                      ('unwrap', '4core6option13unwrap_failed')]:
        result[key], = (s for s in all_symbols if name in s.name)
    for role, size in [('body', 160), ('rows', 150)]:
        result[role], = (s for s in all_symbols if 'Arc$LT$T$C$A$GT$9drop_slow' in s.name
                         and s['st_size'] == size)
    return result


def frame(image, role, start):
    f, = image.frames[start]
    require(f['end'] == start + SIZE[role], 'FDE extent')
    if role in ('reply', 'iterator'):
        prefix = image.read('.gcc_except_table', f['lsda'], 4)
        require(prefix[:3] == b'\xff\xff\x01' and prefix[3] < 128, 'LSDA header')
        data = image.read('.gcc_except_table', f['lsda'], 4+prefix[3])
        return dict(f, lsda_bytes=data.hex())
    return image.frame(start, SIZE[role])


def edge(image, code, start, off, role, addresses):
    addr = w.dest(code, start, off)
    if role == 'jump':
        require(code[off-3:off] == b'\x48\x8d\x15' and addr == addresses[role], 'error table')
        entries = struct.unpack('<20i', image.read('.rodata', addr, 80))
        require([addr + x - start for x in entries] == JUMPS, 'jump destinations')
    elif role in LOCATION:
        require(code[off-3:off] == b'\x48\x8d\x3d' and addr == addresses[role], 'location')
        size, line, col = struct.unpack('<QII', image.read('.data.rel.ro', addr+8, 16))
        require((line, col) == LOCATION[role] and size == len(NAV) and
                image.read('.rodata', image.got[addr], size) == NAV, 'navigate.rs')
    elif role == 'error':
        require(code[off-2:off] == b'\x0f\x85' and addr == addresses[role], 'error branch')
    elif role in ('reply', 'vector', 'iterator', 'split', w.RESUME):
        return image.operand(code, start, off, role, addresses)
    else:
        require(code[off-2:off] in (b'\xff\x15', b'\xff\x25', b'\x8b\x35', b'\x8b\x25', b'\x8b\x1d'),
                'GOT instruction')
        image.read('.got', addr, 8)
        require(image.got.get(addr) == addresses[role], 'GOT destination')
    return addr


def record(image, target, role, syms, relocs):
    addrs = {key: sym['st_value'] for key, sym in syms.items()}
    va, start, size = addrs[role], VA[role], SIZE[role]
    require(syms[role]['st_size'] == size, 'symbol size')
    source = image.read('.text', va, size)
    captured = target.read('.text', start, size)
    fields = [(r['r_offset']-va, r) for r in relocs if va <= r['r_offset'] < va+size]
    table = image.elf.get_section_by_name('.symtab')

    def validate(left, right, sites):
        require([i for i, _ in sites] == list(SITES[role]), 'relocation coverage')
        rows = []
        for off, rel in sites:
            name = SITES[role][off]
            kind, addend = rel['r_info_type'], rel['r_addend']
            symbol = table.get_symbol(rel['r_info_sym'])
            if name in ('jump', 'first', 'second', 'error', 'reply'):
                section = {'jump': '.rodata', 'first': '.data.rel.ro',
                           'second': '.data.rel.ro'}.get(name, '.text')
                require(kind == (4 if section == '.text' else 2) and
                        symbol['st_info']['type'] == 'STT_SECTION' and
                        image.elf.get_section(symbol['st_shndx']).name == section, 'section relocation')
                if section == '.text':
                    require(symbol['st_value'] + addend + 4 == addrs[name], 'section branch')
                else:
                    addrs[name] = symbol['st_value'] + addend + 4
            else:
                expected = 4 if name in ('vector', 'iterator', 'split', w.RESUME) else 9
                expected_name = name if name == w.RESUME else syms[name].name
                require(kind == expected and addend == -4 and symbol.name == expected_name,
                        'named relocation')
            a = edge(image, left, va, off, name, addrs)
            b = edge(target, right, start, off, name, VA)
            rows.append(dict(offset=off, kind=kind, width=4, addend=addend, role=name,
                             symbol=symbol.name or image.elf.get_section(symbol['st_shndx']).name,
                             source_operand=a, target_operand=b,
                             source_destination=addrs.get(name, a), target_destination=VA.get(name, b)))
        result = w.compare(left, right, rows)
        require(result['relocation_qualified'], 'non-relocation diff')
        return rows, result

    rows, comparison = validate(source, captured, fields)
    if role in ('result', 'reply'):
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
            bad[index] = (off, dict(field.entry, r_info_type=2))
            try:
                validate(source, captured, bad)
            except ValueError:
                continue
            raise AssertionError(off)
    src, tgt = frame(image, role, va), frame(target, role, start)
    require(src['lsda_bytes'] == tgt['lsda_bytes'], 'LSDA mismatch')
    return source, dict(role=role, start=start, end=start+size, source_offset=0,
                        source_body_sha256=sha(source), target_body_sha256=sha(captured),
                        source_frame=src, target_frame=tgt, symbol=syms[role].name,
                        relocations=rows, **comparison)


def collect(image, node):
    syms = symbols(image)
    relocs = list(image.elf.get_section_by_name('.rela.text').iter_relocations())
    items = {role: record(image, node, role, syms, relocs) for role in SIZE}
    source, row = items.pop('result')
    second, reply = items.pop('reply')
    reply['source_offset'] = len(source)
    return source + second, dict(records=[row, reply], summary=w.summarize([row, reply]),
                        uncredited_callees=[dict(r, source_hex=b.hex()) for b, r in items.values()])


def main(write=False):
    data = w.TARGET.read_bytes()
    require(sha(data) == w.SHA, 'wrong #115 digest')
    print(HERE.name, w.SHA, flush=True)
    node = w.Image(data)
    call = node.read('.text', 0x5a6bed6, 5)
    caller, = node.frames[0x5a6a640]
    require(caller['end'] == 0x5a6bfaa and call[0] == 0xe8 and
            w.dest(call, 0x5a6bed6, 1) == VA['result'], 'gossip request')
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        body, doc = collect(build(Path(tmp)/'one'), node)
        require((body, doc) == collect(build(Path(tmp)/'two'), node), 'two-build mismatch')
    doc.update(work_item=HERE.name, component='node-runtime', issue=3927, target_sha256=w.SHA,
               helper_sha256=sha(HELPER.read_bytes()), error_sha256=sha(ERROR.read_bytes()),
               caller=caller, error_table=JUMPS, locations=LOCATION, source_path=NAV.decode())
    for name, blob in [('bodies.bin', body), ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
    print('Two builds agree. Rejected 612 byte flips and 7 wrong kinds.')
    print(doc['summary'])


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    main(parser.parse_args().write)
