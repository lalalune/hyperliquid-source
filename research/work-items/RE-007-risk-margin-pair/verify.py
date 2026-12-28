"""RE-007 #3916. Static comparison of the #115 MarginTable pair writer."""
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
tier = runpy.run_path('research/work-items/RE-007-i3916-risk-tier-bindings/verify.py')
from byte_progress import compare

require, sha, decode = (tier[k] for k in ('require', 'sha', 'decode'))
START, SIZE = 0x2290d80, 320
NODE = Path('artifacts/node/115/hl-node')
# Object operand offset -> node start, length and mandatory v0 symbol fragments
SITES = {
    84: (0x25e7c10, 291, '3rmp6encode15write_array_len', '5alloc3vec3Vech'),
    184: (0x25e9f10, 901, '3rmp6encode4uint10write_uint', '5alloc3vec3Vech'),
    210: (0x274e900, 1263, '11MarginTable', '9Serialize9serialize', '5alloc3vec3Vech'),
    233: (0x22999e0, 324, '5Tuple', '5alloc3vec3Vech', '14SerializeTuple3end'),
    307: (0x231e050, 142, '5alloc7raw_vec', '7reserve21do_reserve_and_handle'),
}


def prepare(out, stage):
    crate = tier['CRATE']
    shutil.copytree(crate / 'src', out / 'src')
    shutil.copyfile(crate / 'Cargo.lock', out / 'Cargo.lock')
    manifest = (crate / 'Cargo.toml').read_text(encoding="utf-8")
    for path, name in [('node-runtime/vendor/rmp-serde-1.3.0', 'rmp-serde'),
                       ('node115-db/vendor/rmp-0.8.14', 'rmp')]:
        shutil.copytree(crate.parent / path, out / name)
        manifest = manifest.replace('../' + path, name)
    (out / 'Cargo.toml').write_text(manifest.replace('"../', '"' + str(crate.parent) + '/'), encoding="utf-8")
    p = out / 'src/main.rs'
    entry = '    black_box(collect as fn(&BTreeMap<u32, MarginTable>, &mut rmp_serde::Serializer<Vec<u8>>) -> _);'
    p.write_text(p.read_text(encoding="utf-8").replace('fn main() {', 'fn main() {\n' + entry)
                 + (HERE / 'collect.rs').read_text(encoding="utf-8"), encoding="utf-8")
    if stage == 0:
        return
    # Keep Tuple::end out of line in this temporary dependency copy.
    enc = out / 'rmp-serde/src/encode.rs'
    s = enc.read_text(encoding="utf-8")
    pos = s.index('    fn end(self)', s.index('SerializeTuple for Tuple<'))
    enc.write_text(s[:pos] + '    #[inline(never)]\n' + s[pos:], encoding="utf-8")
    if stage == 1:
        return
    # Share one original Rust implementation between the inlined constant-size
    # header and the out-of-line dynamic header used on byte-mode fallback.
    p = out / 'rmp/src/encode/mod.rs'
    s = p.read_text(encoding="utf-8")
    sig = 'pub fn write_array_len<W: RmpWrite>(wr: &mut W, len: u32) -> Result<Marker, ValueWriteError<W::Error>> {'
    require(s.count(sig) == 1, 'array header signature')
    p.write_text(s.replace(sig, '#[inline(never)]\n' + sig +
                           '\n    direct_array_len(wr,len)\n}\n#[inline(always)]\n' +
                           sig.replace('write_array_len', 'direct_array_len')), encoding="utf-8")
    s = enc.read_text(encoding="utf-8")
    key = 'encode::write_array_len(&mut self.wr, len as u32)?;'
    pos = s.index(key, s.index('fn serialize_tuple(self, len: usize)'))
    enc.write_text(s[:pos] + s[pos:].replace(key, key.replace('write_array_len', 'direct_array_len'), 1), encoding="utf-8")


def cfi(path, start):
    text = subprocess.check_output(['readelf', '-wF', path], text=True)
    key = f' pc={start:016x}..{start+SIZE:016x}'
    require(text.count(key) == 1, 'ambiguous CFI')
    lines = text.split(key)[1].strip().split('\n\n')[0].splitlines()
    rows = [[int(loc, 16)-start, *rest] for loc, *rest in map(str.split, lines[1:])]
    require(rows and rows[0][0] == 0, 'CFI rows')
    return [lines[0].split(), *rows]


def build(stage):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp).resolve()
        prepare(out, stage)
        env = dict(os.environ, CARGO_HOME=str(out/'home'), CARGO_TARGET_DIR=str(out/'target'),
                   CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='2', RUSTFLAGS=tier['FLAGS'])
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        proc = subprocess.run(tier['CMD'], cwd=out, env=env, text=True, capture_output=True)
        require(proc.returncode == 0, proc.stderr)
        matches = []
        defs = {}
        for path in (out/'target/release/deps').glob('risk_margin_table_serde-*.rcgu.o'):
            data = path.read_bytes()
            if not data.startswith(b'\x7fELF'):
                continue
            elf = ELFFile(io.BytesIO(data))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                defs[sym.name] = sym['st_size']
                if all(h in sym.name for h in ('10serde_core3ser5implsTRmR', '11MarginTable',
                                               '9Serialize9serialize', '6encode10Serializer', '5alloc3vec3Vech')):
                    matches.append((path, elf, sym))
        (path, elf, sym), = matches
        body = elf.get_section(sym['st_shndx']).data()
        require(sym['st_value'] == 0 and len(body) == sym['st_size'], 'symbol range')
        print('stage', stage, len(body), sha(body), flush=True)
        if stage < 2:
            return len(body)
        table, = (s for s in elf.iter_sections() if s['sh_type'] == 'SHT_RELA'
                  and s['sh_info'] == sym['st_shndx'])
        rels, sizes = [], []
        for r in table.iter_relocations():
            dst = elf.get_section(table['sh_link']).get_symbol(r['r_info_sym'])
            require(dst['st_value'] == 0, 'nonzero symbol offset')
            name = dst.name
            if dst['st_info']['type'] == 'STT_SECTION':
                section = elf.get_section(dst['st_shndx'])
                name = section.name
                require(name.startswith('.text.'), 'section type')
            sizes.append(defs.get(name.removeprefix('.text.')))
            rels.append(dict(offset=r['r_offset'], width=4, symbol=name,
                             kind=r['r_info_type'], addend=r['r_addend']))
        return sym.name, body, rels, sizes, cfi(path, 0)


def target():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'target digest')
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}

    def read(start, length):
        delta = start - text['sh_addr']
        require(0 <= delta <= text['sh_size'] - length, 'text range')
        require(fdes[start]['end'] == start + length, 'FDE extent')
        off = text['sh_offset'] + delta
        return data[off:off+length]

    for a, n, *_ in SITES.values():
        read(a, n)
    require(fdes[START]['lsda'] is None, 'unexpected LSDA')
    print('FDE', fdes[START], 'file', hex(START - text['sh_addr'] + text['sh_offset']))
    for a, n, expected in [(0x2231320, 0x447, [0x22315ae]),
                           (0x2238170, 0x33f, [0x22382eb, 0x2238385])]:
        calls = [i for i in decode(read(a, n), a) if i.mnemonic == 'call'
                 and i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm == START]
        require([i.address for i in calls] == expected, 'incoming calls')
        for i in calls:
            print('caller', hex(a), hex(a+n), hex(i.address), i.bytes.hex())
    return read(START, SIZE)


def inspect(node, body, rels):
    require(len(node) == len(body) == SIZE, 'extent')
    require([r['offset'] for r in rels] == list(SITES), 'field list')
    bound = []
    for r in rels:
        pos = r['offset']
        dest, size, *parts = SITES[pos]
        require((r['kind'], r['width'], r['addend']) == (4, 4, -4)
                and all(p in r['symbol'] for p in parts), 'RELA')
        require(body[pos-1:pos+4] == bytes.fromhex('e800000000'), 'object call')
        require(node[pos-1] == 0xe8 and START + pos + 4 +
                int.from_bytes(node[pos:pos+4], 'little', signed=True) == dest, 'destination')
        bound.append(dict(site=hex(START + pos - 1), bytes=node[pos-1:pos+4].hex(),
                          destination=hex(dest), target_size=size))
    result = compare(body, node, rels)
    require(result['relocation_qualified'], 'unmasked')
    calls = [i.address + 1 for i in decode(node, 0) if i.mnemonic == 'call']
    require(calls == list(SITES), 'call boundaries')
    return bound, result


def main():
    print('RE-007 risk node #115', tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    print(tier['FLAGS'], *tier['CMD'])
    node = target()
    if '--variants' in sys.argv:
        for stage in (0, 1):
            build(stage)
    first = build(2)
    require(first == build(2), 'repeat build')
    name, body, rels, sizes, rules = first
    require(cfi(NODE, START) == rules, 'CFI')
    bound, result = inspect(node, body, rels)
    print('target', sha(node), node.hex())
    print('source', name, sha(body))
    print(result)
    print('CFI rows equal', len(rules)-1)
    reject, flip = tier['reject'], tier['flip']
    for r, dest, size in zip(rels, bound, sizes):
        dest['source_size'] = size
        print(r['offset'], dest)
        reject('destination', inspect, flip(node, r['offset']), body, rels)
    reject('extent', inspect, node[:-1], body, rels)
    reject('field list', inspect, node, body, rels[1:])
    reject('RELA', inspect, node, body, [dict(rels[0], addend=0), *rels[1:]])
    for pos in (38, 129, 173, 222, 287):
        reject('unmasked', inspect, flip(node, pos), body, rels)
    print('Rejected five retargeted calls, truncation, missing field, bad addend and five unmasked flips')
    record = dict(target_sha256=tier['SHA'], start=START, end=START+SIZE,
                  target_body_sha256=sha(node), source_body_sha256=sha(body), symbol=name,
                  relocations=rels, bindings=bound, comparison=result, cfi=rules)
    for file, data in [('pair.bin', body), ('records.json', (json.dumps(record, indent=2)+'\n').encode())]:
        path = HERE / file
        if '--write' in sys.argv:
            path.write_bytes(data)
        require(path.read_bytes() == data, file)
        print(file, sha(data))


if __name__ == '__main__':
    main()
