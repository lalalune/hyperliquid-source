"""RE-011 #3922. Compare the HTTP request future destructor. MIT."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-011-i3922-lookup-drop').resolve()
sys.path.insert(0, str(BASE))
import rebuild as prior
from rebuild import (CACHE, DEPS, SUPPORT, FREE, PANIC, RESUME, HEADERS, PARENT,
                     digest, direct, measure, place, qualified, readers, registry, require, unwind)

OUTER, POLL, VTABLE, SWITCH = 0x2dfcbc0, 0x2e3cb60, 0x6452f78, 0x615d78
PARTS, BODY, SERVICE = 0x2df6b30, 0x2df7370, 0x2df56f0
FUNCTIONS = {**prior.PARTS, OUTER: 'drop_in_place$LT$lookup..outer..',
             PARTS: 'drop_in_place$LT$http..request..Parts$GT$',
             BODY: 'drop_in_place$LT$lookup..Body$GT$',
             SERVICE: 'drop_in_place$LT$lookup..Service$GT$'}
REFS = [SWITCH, PARTS, BODY, FREE, FREE, FREE, PARENT, HEADERS, BODY, PARTS, SERVICE,
        FREE, FREE, FREE, HEADERS, BODY, BODY, SERVICE, PANIC, PARTS, SERVICE, RESUME, PANIC]
BIN, DOC = HERE/'outer.bin', HERE/'records.json'


def compile_probe(control=None):
    deps = CACHE/'release/deps'
    args = ['rustc', '+1.95.0', '--edition=2024', '-O', '-Coverflow-checks=yes',
            '-Ccodegen-units=16', '-L', f'dependency={deps}', '--extern', 'support=libsupport.rlib']
    for crate in ('jsonrpsee_core', 'http', 'serde_json', 'jsonrpsee_types', 'tikv_jemallocator', 'hyper'):
        lib, = sorted(deps.glob(f'lib{crate}-*.rlib'))
        args.extend(['--extern', f'{crate}={lib}'])
    args.extend(['-Clto=thin', '-Clinker=true', '-Csave-temps',
                 '-Cllvm-args=-inline-cold-callsite-threshold=60'])
    inner = (BASE/'lookup.rs').read_text().replace(
        'fn main() {', 'fn main() {\n    black_box(retained as fn(_, _));')
    outer = (HERE/'outer.rs').read_text().replace('//!', '//')
    if control == 'wide':
        outer = outer.replace('Body(Incoming, u64)', 'Body(Incoming, [u64; 2])')
    if control == 'peer':
        outer = outer[:outer.index('impl Drop for Peer')] + outer[outer.index('impl Peer {'):]
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        folder = Path(tmp)
        (folder/'support.rs').write_bytes(SUPPORT.read_bytes())
        subprocess.run([*args[:5], '--crate-type=rlib', 'support.rs'], cwd=folder, check=True)
        (folder/'lookup.rs').write_text(inner + outer)
        subprocess.run([*args, 'lookup.rs'], cwd=folder, check=True)
        funcs = {}
        for path in sorted(folder.glob('lookup.lookup.*rcgu.o')):
            obj = unwind.Object(path.read_bytes())
            for names, sec, pos, size in obj.functions():
                for addr, key in FUNCTIONS.items():
                    if any(key in name for name in names):
                        require(addr not in funcs and pos == 0, 'duplicate or interior body')
                        funcs[addr] = obj, names, sec, pos, size
        return funcs


def dispatch(t, obj, idx, sec, size):
    table = obj.syms[idx][2]
    entries = obj.relocations(table)
    require(sorted(entries) == list(range(0, 28, 4)) and obj.section(table) == bytes(28), 'switch')
    off = t._offset('.rodata', SWITCH)
    words = struct.unpack_from('<7i', t.data, off)
    result = []
    for i, displacement in enumerate(words):
        kind, sym, add = entries[4*i]
        dest = OUTER + add - 4*i
        require(kind == 2 and obj.syms[sym][2:4] == (sec, 0), 'switch base')
        require(OUTER <= dest < OUTER+size and SWITCH+displacement == dest, 'state landing')
        result.append(dict(state=i, addend=add, displacement=displacement, destination=dest))
    require(result[1]['destination'] == result[2]['destination'] and
            len({e['destination'] for e in result}) == 6, 'six distinct paths')
    return result


def compare(t, image, funcs):
    obj, names, sec, pos, size = funcs[OUTER]
    row, body, code = measure(funcs[OUTER], OUTER, image, t)
    fields = row['relocations']
    for field, ref in zip(fields, REFS, strict=True):
        i = field['offset']
        kind, idx, add = obj.relocations(sec)[i]
        sym = obj.symbol(idx)
        require(kind == (2 if ref == SWITCH else 9 if ref in prior.GOT else 4)
                and add == -4 and body[i:i+4] == bytes(4), 'relocation form')
        if ref == SWITCH:
            row['dispatch'] = dispatch(t, obj, idx, sec, size)
        elif ref in funcs:
            require(sym in funcs[ref][1], sym)
        else:
            require(prior.HELPERS[ref] in sym, sym)
        dest = prior.GOT.get(ref, ref)
        if kind == 9:
            require(int(t.slots[ref], 16) == dest, 'GOT destination')
        field.update(symbol=sym, reference=ref, destination=dest)
    require(place(OUTER, body, fields) == code, 'placement')
    require(not qualified(body[:-1], code, fields), 'extent')
    for i, field in enumerate(fields):
        require(not qualified(body, code, fields[:i]+fields[i+1:]), 'omitted field')
        bad = fields.copy()
        bad[i] = dict(field, reference=field['reference']+8)
        changed = place(OUTER, body, bad)
        require(changed != code and qualified(body, changed, fields), 'redirect')
    peers = [a for a, f in t.fdes.items() if f['end']-a == size]
    twins = sorted(a for a in peers if qualified(body, t.body(a, size), fields))
    require(twins == [OUTER], 'nonunique match')
    frame = t.frame(OUTER)
    row.update(same_length=len(peers), masked_matches=twins, placed_sha256=digest(code),
               cfa=frame['cfa'].hex(), lsda_hex=frame['lsda'].hex())
    # Recheck the three nested windows in this compilation, including their calls.
    nested, _, blob = prior.compare(t, image, {a: funcs[a] for a in prior.PARTS})
    require(blob == (BASE/'lookup.bin').read_bytes(), 'nested objects changed')
    helpers = []
    for addr in (PARTS, BODY, SERVICE, HEADERS):
        o, names, section, start, n = funcs[addr]
        b, mask = o.body(section, start, n)
        length = t.fdes[addr]['end']-addr
        helper = dict(start=addr, symbol=names[0], compiled=n, target=length,
                      source_sha256=digest(b), target_sha256=digest(t.body(addr, length)))
        if addr in (SERVICE, HEADERS):
            helper, _, _ = measure(funcs[addr], addr, image, t)
        helpers.append(helper)
    return row, body, helpers, nested


def register(row):
    source, proof = (str(p.relative_to(Path.cwd())) for p in (BIN, DOC))
    key = 'node115-i3922-outer-cancel-2dfcbc0'
    for w in registry.load()['windows']:
        if w['target'] == 'node115' and w['start'] < row['end'] and OUTER < w['end']:
            require(w['id'] == key and w['source']['body_sha256'] == row['source_body_sha256'],
                    f"overlap {w['id']}")
    window = dict(id=key, component='evm-rpc', dependency='rust-core', target='node115',
                  label='HTTP request extractor and lookup cancellation (0x2dfcbc0)',
                  start=OUTER, end=row['end'], target_body_sha256=row['target_body_sha256'],
                  source=dict(path=source, encoding='binary', offset=0,
                              body_sha256=row['source_body_sha256']),
                  source_kind='rustc 1.95.0 ThinLTO, modeled extractor lifetimes and nested lookup future',
                  boundary_basis='Complete ELF FDE, service table, seven switch entries, object function and LSDA',
                  evidence=proof, relocations=dict(path=proof, pointer=['records', 0, 'relocations']))
    registry.upsert_windows([window], shard='research/byte-windows/fp-evm-rpc.json',
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


def extractor_tables(t):
    rows = []
    # LEA, indirect poll, Pending tag, table, size, destructor and poll.
    for state, (lea, call, tag, table, size, drop, poll) in enumerate([
        (0x2e3cc52, 0x2e3ccc5, 0x2e3cce2, 0x64411d8, 40, 0x29e8cc0, 0x29624c0),
        (0x2e3ce28, 0x2e3ce48, 0x2e3ce5d, 0x644ae98, 16, 0x2aa96a0, 0x2b77ef0),
        (0x2e3d024, 0x2e3d040, 0x2e3d059, 0x64534b0, 304, 0x2dee600, 0x2e4dac0),
    ], 3):
        insn = bytes.fromhex('488d05') + struct.pack('<i', table-lea-7)
        insn += bytes.fromhex('48898378020000')
        require(t.body(lea, len(insn)) == insn, 'extractor vtable store')
        require(t.body(call, 3) == bytes.fromhex('ff5018') and
                t.body(tag, 2) == bytes([0xb0, state]), 'poll and state')
        off = t._offset('.data.rel.ro', table)
        require(struct.unpack_from('<4Q', t.data, off) == (0, size, 8, 0), 'extractor layout')
        require(int(t.slots[table], 16) == drop and int(t.slots[table+24], 16) == poll,
                'extractor slot')
        rows.append(dict(state=state, lea=lea, call=call, tag=tag, table=table, size=size,
                         drop=drop, drop_end=t.fdes[drop]['end'], poll=poll, poll_end=t.fdes[poll]['end']))
    return rows


def peer_mismatch(t, addr):
    # The first poll has a prior unmatched candidate. Keep its full mask unchanged.
    base = BASE.parent/'RE-002-i3929-harness-same-extent-wave2'
    doc = json.loads((base/'census.json').read_bytes())
    require(doc['target_sha256'] == readers.SHA, 'peer packet target')
    candidate, = [r for r in doc['records'] if r['start'] == addr]
    size = t.fdes[addr]['end']-addr
    require(size == candidate['source_body_len'] == 953, 'peer extent')
    offset = candidate['source_offset']
    source = (base/'bodies.bin').read_bytes()[offset:offset+size]
    code = t.body(addr, size)
    require(digest(source) == candidate['source_body_sha256'] and
            digest(code) == candidate['target_body_sha256'], 'peer hashes')
    stats = prior.byte_progress.compare(source, code, candidate['relocations'])
    sites = [0x29625ec, 0x2962604, 0x2962662, 0x29626bf]
    words = []
    for site, opcode in zip(sites, ('49ba', '49bb', '49ba', '48b8'), strict=True):
        off = site-addr
        require(source[off:off+2] == code[off:off+2] == bytes.fromhex(opcode), 'movabs')
        words.append(dict(site=site, target=struct.unpack_from('<Q', code, off+2)[0],
                          source=struct.unpack_from('<Q', source, off+2)[0]))
    expected = [site-addr+i for site in sites for i in range(2, 10)]
    require(stats['non_relocation_difference_offsets'] == expected, 'peer differences')
    for side in ('source', 'target'):
        require(words[0][side] == words[2][side] == words[3][side], 'reused key')
    ref = 0x2962600 + struct.unpack('<i', t.body(0x29625fc, 4))[0]
    index = t._offset('.rodata', ref)
    require(ref == 0x456470 and t.data[index:index+16] == bytes([words[0]['target'] >> 57])*16,
            'control bytes')
    return dict(id=candidate['id'], start=addr, mask=candidate['relocations'], words=words,
                source_sha256=digest(source), target_sha256=digest(code), control_vector=ref, **stats)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    os.environ['RAYON_NUM_THREADS'] = '4'
    t, image = unwind.load_target(), readers.Image()
    require(digest(t.data) == readers.SHA, 'node #115')
    off = t._offset('.data.rel.ro', VTABLE)
    require(struct.unpack_from('<4Q', t.data, off) == (0, 1368, 8, 0), 'service layout')
    require(int(t.slots[VTABLE], 16) == OUTER and int(t.slots[VTABLE+24], 16) == POLL, 'table')
    extractors = extractor_tables(t)
    mismatch = peer_mismatch(t, extractors[0]['poll'])
    calls = direct(image, OUTER, PARENT, 1)
    require(t.body(0x2e3cb7a, 7) == bytes.fromhex('0fb68668020000') and
            t.body(calls[0]-7, 7) == bytes.fromhex('488dbb70020000'), 'offsets')
    compiler = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    print(HERE.name, 'Linux x86-64 node #115', readers.SHA, compiler)
    subprocess.run(['cargo', '+1.95.0', 'build', '--lib', '--offline', '--locked', '--release', '-j4',
                    '--manifest-path', DEPS/'Cargo.toml', '--target-dir', CACHE], check=True)
    result = compare(t, image, compile_probe())
    row, body, helpers, nested = result
    require(result == compare(t, image, compile_probe()), 'second build')
    fields = row['relocations']
    print(hex(OUTER), hex(row['end']), len(body), 'raw', row['raw_equal_bytes'], 'outside',
          row['non_relocation_bytes'], 'fields', len(fields), 'LSDA sites', len(row['sites']),
          'unique among', row['same_length'], 'same-size FDEs')
    print('excluded unmatched', mismatch['id'], '32 unmasked differences in four movabs immediates')
    print('states', [hex(x['destination']) for x in row['dispatch']])
    print('nested', [hex(x['start']) for x in nested], 'identical objects, excluded')
    for h in helpers:
        print('excluded', hex(h['start']), h.get('compiled', h.get('bytes')),
              'versus', h.get('target', h.get('bytes')))
    controls = {}
    for control in ('wide', 'peer'):
        obj, names, sec, start, n = compile_probe(control)[OUTER]
        b, mask = obj.body(sec, start, n)
        record = dict(size=n, body_sha256=digest(b))
        if control == 'wide':
            require(n == len(body) and [(i, obj.relocations(sec)[i][0]) for i, width in mask] ==
                    [(x['offset'], x['kind']) for x in fields], 'wide control shape')
            stats = prior.byte_progress.compare(b, t.body(OUTER, n), fields)
            require(not stats['relocation_qualified'], 'wide control accepted')
            record['differences'] = stats['non_relocation_difference_offsets']
        else:
            require(n != len(body), 'missing peer lifetime')
        controls[control] = record
        print(control, n, record.get('differences', 'extent mismatch'))
    print('two builds agree', digest(body))
    print('opcode, short extent, omitted field rejected. Redirects pass masking but fail placement.')
    inputs = [*prior.INPUTS, BASE/'rebuild.py', BASE/'lookup.bin', HERE/'outer.rs']
    doc = dict(packet=HERE.name, issue=3922, component='evm-rpc', target_sha256=readers.SHA,
               compiler=compiler, inputs={p.name: digest(p.read_bytes()) for p in inputs},
               records=[row], excluded=helpers, nested=nested, controls=controls,
               peer_mismatch=mismatch, vtable=VTABLE, extractors=extractors, poll=POLL, route_calls=calls)
    raw = (json.dumps(doc, sort_keys=True, indent=1)+'\n').encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == body, 'packet drift')
    if args.register:
        register(row)


if __name__ == '__main__':
    main()
