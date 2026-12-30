"""RE-010 #3917. Follow quorum calls to the two Vec<Digest> specializations."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-010-i3917-bridge-vote-steps'))
from steps import (ROOT, Image, checked, compare_step, compile_pair, destination, digest,
                   follow, pc_rela, reject, relocs, require, size, v, validate)
from linked import resume
from byte_progress import compare
from vaults_registry_i3925 import load, upsert_windows

VECTORS = {0x3daacf0: 0x37c5530, 0x3dd9f10: 0x37c9490}
ERROR, ALLOC, FREE = 0x64df498, 0x64df480, 0x64df4a0
GROW, RESUME = 0x43bd910, 0x63f0a50
GOT = {ERROR: (0x141e264, 'handle_error'), ALLOC: (0x6355830, '_rjem_malloc'),
       FREE: (0x635de30, '_rjem_sdallocx')}


def build(path):
    _, control = compile_pair(path)
    main = path/'src/main.rs'
    source = main.read_text(encoding="utf-8")
    start = source.index('    fn quorum<R>')
    end = source.index('\n}', start)
    main.write_text(source[:start] + (HERE/'quorum.rs').read_text(encoding="utf-8").rstrip() + source[end:], encoding="utf-8")
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '--offline', '--locked', '--release',
                    '--bin', 'node115_error_drop', '--', '--extern', 'base=libbase.rlib',
                    '--extern', 'hard_quorum_policy=libhard_quorum_policy.rlib',
                    '-Clink-arg=-Wl,--emit-relocs', '-Ccodegen-units=2'], cwd=path, check=True)
    return control, (path/'target/release/node115_error_drop').read_bytes()


def field(node, probe, text, syms, mapping, pc, t, a):
    kind, add, idx = text[pc]
    name = syms.get_symbol(idx).name
    require(mapping.setdefault(t, a) == a, 'inconsistent edge')
    row = dict(type=kind, addend=add, symbol=name, target_va=t, probe_va=a, width=4)
    if t in GOT:
        fn, suffix = GOT[t]
        require((kind, add) == (9, -4) and name.endswith(suffix)
                and node.dynamic[t] == hex(fn) and fn in node.frames
                and v.meaning(probe.data, probe.sections, probe.dynamic, probe.symbols, 41, a) == name,
                'allocator GOT')
        row.update(function=fn)
    elif t == RESUME:
        require((kind, add, name) == (4, -4, '_Unwind_Resume'), 'PLT32')
        row.update(target_slot=resume(ELFFile(io.BytesIO(node.data)), node.read, t),
                   probe_slot=resume(ELFFile(io.BytesIO(probe.data)), probe.read, a))
    else:
        pc_rela(text, syms, pc, a-pc-4, 4)
        symbol, length = probe.symbols[a]
        require(symbol.endswith('do_reserve_and_handle' if t == GROW else 'tree_next')
                and size(probe, a) == length, 'helper')
        row.update(target_size=size(node, t), probe_size=length)
    return row


def run(node, control, data):
    probe, old = Image(data, False), Image(control, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    mapping, paths = follow(node, probe, text, syms)
    prior, _ = follow(node, old, *relocs(ELFFile(io.BytesIO(control)), 'text'))
    blob, rows = bytearray(), []
    for t, step in VECTORS.items():
        a = mapping[t]
        length = size(node, t)
        require(size(probe, a) == length and 'SpecFromIter' in probe.symbols[a][0], 'Vec extent')
        x, y = node.read(t, length), probe.read(a, length)
        refs = [step, ERROR, ALLOC, step, GROW, ERROR, FREE, RESUME]
        fields = []
        for o, dst in zip(sorted(k-a for k in text if a <= k < a+length), refs, strict=True):
            require(destination(x, t, o) == dst, 'target')
            info = field(node, probe, text, syms, mapping, a+o, dst, destination(y, a, o))
            fields.append(dict(offset=o, **info))
        metrics = validate(y, x, a, t, fields)
        left, right = node.extract(t, length, fields), probe.extract(a, length, fields)
        for key in ('common', 'frame', 'table'):
            u, w = [checked(r, key, bytes.fromhex(r[key])) for r in (left, right)]
            require(u == w, 'CFI or LSDA')
        for i in range(length):
            bad = bytearray(y)
            bad[i] ^= 1
            reject(validate, bad, x, a, t, fields)
        for i, row in enumerate(fields):
            reject(validate, y, x, a, t, fields[:i]+fields[i+1:])
            for side in ('probe_va', 'target_va'):
                bad = fields.copy()
                bad[i] = dict(row, **{side: row[side]+1})
                reject(validate, y, x, a, t, bad)
        reject(validate, y[:-1], x, a, t, fields)
        b = prior[t]
        z = old.read(b, size(old, b))
        require(z[10:17] == bytes.fromhex('4881ecb8000000') and
                y[10:17] == bytes.fromhex('4881ec98000000'), 'stack sizes')
        negative = dict(probe=b, length=len(z), body=z.hex())
        if t == 0x3daacf0:
            diff = compare(z, x, fields)['non_relocation_difference_offsets']
            require(len(diff) == 454, 'first control')
            negative.update(differences=diff)
        else:
            require(len(z) == 800, 'second control')
        helper = compare_step(node, probe, step, mapping[step], text, syms, mapping)
        rows.append(dict(node=left, probe=right, symbol=probe.symbols[a][0], start=t, end=t+length,
                         source_offset=len(blob),
                         target_sha256=digest(x), source_body_sha256=digest(y), relocations=fields,
                         comparison=metrics, control=negative, iterator=helper))
        blob.extend(y)
    t = 0x3db3ff0
    require(size(node, t) == 856 and size(probe, mapping[t]) == 840, 'address control')
    return bytes(blob), dict(target_sha256=v.SHA, records=rows,
                             paths=[r for r in paths if r['parent'] in (0x3686d90, 0x36872c0, 0x3687710)
                                    or r['parent'] in VECTORS],
                             address_control=probe.read(mapping[t], 840).hex())


def register(record, body):
    rel = HERE.relative_to(ROOT)
    doc, binary = str(rel/'records.json'), str(rel/'bodies.bin')
    registry = load()
    windows = []
    for i, row in enumerate(record['records']):
        a, end = row['node']['start'], row['node']['end']
        window = dict(id=f'node115-i3917-voter-vector-{a:x}', component='bridge',
                      target='node115', dependency='rust-alloc', start=a, end=end,
                      target_body_sha256=row['target_sha256'],
                      label=f'alloc Vec::from_iter over cloned bridge voter keys ({a:#x})',
                      evidence=doc, source_kind='rustc 1.95.0 linked ThinLTO bridge tracker probe',
                      source=dict(path=binary, encoding='binary', length=end-a, offset=row['source_offset'],
                                  body_sha256=row['source_body_sha256']),
                      boundary_basis='Complete #115 FDE and LSDA, direct set collector call and linked Vec symbol',
                      relocations=dict(path=doc, pointer=['records', i, 'relocations']))
        hits = [w for w in registry['windows'] if w['target'] == 'node115'
                and w['start'] < end and a < w['end']]
        require(not hits or hits == [window], 'conflicting registration')
        windows.append(window)
    upsert_windows(windows, shard='research/byte-windows/dep-rust-alloc-02.json',
                   evidence={doc: digest((ROOT/doc).read_bytes()), binary: digest(body)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'target')
    node = Image(data, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        body, record = run(node, *build(Path(d)/'first'))
        require((body, record) == run(node, *build(Path(d)/'second')), 'second build')
    raw = json.dumps(record, indent=1)+'\n'
    doc, source = HERE/'records.json', HERE/'bodies.bin'
    if args.write:
        doc.write_text(raw, encoding="utf-8")
        source.write_bytes(body)
    require(raw == doc.read_text(encoding="utf-8") and body == source.read_bytes(), 'record drift')
    if args.register:
        register(record, body)
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    for row in record['records']:
        r = row['comparison']
        print(hex(row['node']['start']), r['raw_equal_bytes'], '/', r['bytes'],
              'raw equal,', r['equal_non_relocation_bytes'], 'equal outside eight RELA fields')
    print('Two identical comparisons. Rejected flips, truncations, omissions and shifted destinations.')


if __name__ == '__main__':
    main()
