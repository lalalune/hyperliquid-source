"""RE-011 #3922. Verify the two RPC service tables and captured state. MIT."""
import argparse
import io
from elftools.elf.elffile import ELFFile
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / 'research/work-items'
sys.path.insert(0, str(ITEMS / 'RE-011-i3922-estimate-worker'))
from worker import byte_progress, digest, direct, readers, registry, require, unwind

DEPS = ITEMS / 'RE-011-i3922-evm-rpc-server-macro'
CACHE = ROOT / 'work/j66/deps'
INPUTS = [DEPS/'Cargo.toml', DEPS/'Cargo.lock', DEPS/'src/lib.rs', HERE/'wrapper.rs', HERE/'support.rs']
DOC, BIN = HERE/'records.json', HERE/'captures.bin'
DROP, CLONE, COPY, BOX, DUP = 0x2df56f0, 0x2e067c0, 0x2cfe810, 0x2dd6ae0, 0x2e332e0
FACTORY, SERVICE = 0x6450488, 0x6451368
FDROP, SDROP, READY = 0x2df6920, 0x2deb7d0, 0x2e4c680
BUILD, SHARED, CALL, METHODS = 0x2cfe4c0, 0x2cfe6a0, 0x2e4c690, 0x2dfdf20
INNER, OUTER = 0x6452f78, 0x6452548
IDROP, ODROP, IPOLL, OPOLL = 0x2dfcbc0, 0x2dfd210, 0x2e3cb60, 0x2cf1200
TRANSFORM, REQUEST, MEMCPY = 0x2e06920, 0x2dffa20, 0x64df508
TABLES = {INNER: (1368, IDROP, IPOLL), OUTER: (32, ODROP, OPOLL),
          FACTORY: (40, FDROP, COPY, BUILD, SHARED), SERVICE: (32, SDROP, READY, CALL, DUP)}
SERVICE_DROP = 0x2ddbe20
LABEL = {SHARED: 'RPC factory consume and prepare shared request', CALL: 'RPC service call and boxed future construction',
         DROP: 'RPC capture drop', CLONE: 'RPC capture clone', COPY: 'RPC factory clone',
         BOX: 'RPC service constructor', DUP: 'RPC service clone into box'}
FUNCTIONS = {SERVICE_DROP: 'drop_in_place$LT$alloc..boxed..Box$LT$dyn$u20$wrapper..Service',
             IDROP: 'drop_in_place$LT$$LT$wrapper..Adapted', ODROP: 'drop_in_place$LT$wrapper..Mapped',
             IPOLL: '4call28_', OPOLL: 'Future$GT$4poll17', TRANSFORM: 'wrapper9transform17',
             REQUEST: 'wrapper..Request$LT$T$GT$$u20$as$u20$core..ops..drop..Drop',
             DROP: 'drop_in_place$LT$wrapper..create', CLONE: '4core5clone5Clone5clone',
             COPY: '4copy17', BOX: 'wrapper5boxed17', DUP: '9clone_box17',
             FDROP: 'drop_in_place$LT$wrapper..Factory', SDROP: 'drop_in_place$LT$wrapper..Adapted',
             READY: '5ready17', CALL: '4call17', BUILD: '5build17', SHARED: '6shared17',
             METHODS: 'rpc_module..Methods$GT$'}
DATA, LIMIT, MAP = 0x64e86c0, 0x64e86c8, 0x64e2290
ALLOC, FAIL, FREE, PANIC, RESUME = 0x64df480, 0x64df490, 0x64df4a0, 0x64df4c0, 0x63f0a50
GOT = {MEMCPY: 'memcpy', DATA: 0x5a8b480, LIMIT: 0x5a8c0f0, MAP: 0x2f1da00,
       ALLOC: 0x6355830, FAIL: 0x141e251, FREE: 0x635de30, PANIC: 0x1680cab}
SYMBOL = {MEMCPY: 'memcpy', DATA: '9drop_slow', LIMIT: '9drop_slow', MAP: '9drop_slow',
          ALLOC: '_rjem_malloc', FAIL: 'handle_alloc_error', FREE: '_rjem_sdallocx',
          PANIC: 'panic_in_cleanup', RESUME: '_Unwind_Resume', 0x2a0fa60: 'RawTable',
          0x2a030a0: 'RawTable', 0x2df9330: 'Extensions'}
EDGES = {
    DROP: [DATA, LIMIT, METHODS, LIMIT, METHODS, RESUME, PANIC],
    CLONE: [ALLOC, 0x2a0fa60, FAIL, FREE, MAP, LIMIT, DATA, RESUME, PANIC, PANIC],
    COPY: [CLONE, ALLOC, FACTORY, FAIL, DROP, RESUME, PANIC],
    BOX: [ALLOC, SERVICE, FAIL, DROP, RESUME, PANIC],
    DUP: [CLONE, ALLOC, SERVICE, FAIL, DROP, RESUME, PANIC],
    CALL: [CLONE, MEMCPY, ALLOC, MEMCPY, INNER, TRANSFORM, ALLOC, OUTER, FAIL, FAIL,
           REQUEST, PANIC, ODROP, PANIC, IDROP, RESUME, PANIC],
    SHARED: [FREE, MEMCPY, MEMCPY, FREE, FREE, RESUME, REQUEST, SERVICE_DROP, PANIC,
             FREE, REQUEST, RESUME, PANIC],
    SERVICE_DROP: [FREE, FREE, RESUME], FDROP: [DROP], SDROP: [DROP], READY: [], BUILD: [FREE, FREE, RESUME],
    METHODS: [MAP, 0x2a030a0, FREE, 0x2df9330, RESUME, PANIC, FREE, RESUME],
}


def build(control=False):
    deps = CACHE/'release/deps'
    base = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes']
    args = [*base, '-Ccodegen-units=16', '-L', f'dependency={deps}', '--extern', 'support=libsupport.rlib']
    for crate in ('jsonrpsee_core', 'tikv_jemallocator'):
        lib, = deps.glob(f'lib{crate}-*.rlib')
        args.extend(['--extern', f'{crate}={lib}'])
    args += ['-Clto=thin', '-Clinker=true', '-Csave-temps', '-Cllvm-args=-inline-cold-callsite-threshold=60']
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        folder = Path(tmp)
        source = (HERE/'wrapper.rs').read_text(encoding="utf-8")
        if control:
            source = source.replace('retain(move ||', 'let extra = Arc::clone(&limit); retain(move ||')
            source = source.replace('&data, &limit, &methods', '&data, &limit, &methods, &extra')
        (folder/'wrapper.rs').write_text(source, encoding="utf-8")
        (folder/'support.rs').write_bytes((HERE/'support.rs').read_bytes())
        subprocess.run([*base, '--crate-type=rlib', 'support.rs'], cwd=folder, check=True)
        subprocess.run([*args, 'wrapper.rs'], cwd=folder, check=True)
        funcs = {}
        for path in folder.glob('wrapper.wrapper.*rcgu.o'):
            obj = unwind.Object(path.read_bytes())
            for names, sec, pos, size in obj.functions():
                for a, part in FUNCTIONS.items():
                    if part in names[0] and not (a == IPOLL and 'drop_in_place' in names[0]):
                        require(a not in funcs and pos == 0, f'duplicate or interior {a:#x}')
                        funcs[a] = obj, names[0], sec, pos, size
        require(set(funcs) == set(FUNCTIONS), f'missing {set(FUNCTIONS)-set(funcs)}')
        return funcs


def check_image(t):
    require(digest(t.data) == readers.SHA, 'target')
    elf = ELFFile(io.BytesIO(t.data))
    syms = elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']: syms.get_symbol(r['r_info_sym']).name
               for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 6}
    for addr, dest in GOT.items():
        require((imports[addr] if addr == MEMCPY else int(t.slots[addr], 16)) == dest, 'GOT')
    image = readers.Image()
    return [dict(caller=a, dest=CLONE, sites=direct(image, a, CLONE, 1)) for a in (COPY, DUP, CALL)]


def table(t, o, idx, ref, funcs):
    size, *roles = TABLES[ref]
    section = o.syms[idx][2]
    b = o.section(section)
    off = t._offset('.data.rel.ro', ref)
    expected = struct.pack('<QQQ', 0, size, 8) + bytes(8*(len(roles)-1))
    require(b == expected == t.data[off:off+len(b)], 'table layout')
    fields = o.relocations(section)
    require(sorted(fields) == [0, *range(24, len(b), 8)], 'table fields')
    slots = []
    for i, dest in zip(sorted(fields), roles, strict=True):
        kind, sym, add = fields[i]
        require((kind, add) == (1, 0) and o.symbol(sym) == funcs[dest][1], 'table method')
        require(int(t.slots[ref+i], 16) == dest, 'target table')
        slots.append(dict(offset=i, role=FUNCTIONS[dest], target=dest, symbol=o.symbol(sym)))
    return dict(address=ref, raw=b.hex(), entries=slots)


def place(a, code, fields):
    out = bytearray(code)
    for f in fields:
        i = f['offset']
        struct.pack_into('<i', out, i, f['reference'] + f['addend'] - a - i)
    return bytes(out)


def qualified(b, target, fields):
    try:
        return byte_progress.compare(b, target, fields)['relocation_qualified']
    except ValueError:
        return False


def compare(t, funcs):
    rows, blob, support, tables, symbols = [], bytearray(), [], {}, {}
    for a, refs in EDGES.items():
        obj, sym, sec, pos, size = funcs[a]
        b, mask = obj.body(sec, pos, size)
        end = t.fdes[a]['end']
        target = t.body(a, end-a)
        fields = []
        for (i, width), ref in zip(mask, refs, strict=True):
            kind, idx, add = obj.relocations(sec)[pos+i]
            symbol = obj.symbol(idx)
            expected = 9 if ref in GOT else 2 if ref in TABLES or ref == TRANSFORM else 4
            require((kind, add, width) == (expected, -4, 4) and b[i:i+4] == bytes(4), 'RELA')
            if ref in TABLES:
                entry = table(t, obj, idx, ref, funcs)
                require(tables.setdefault(ref, entry) == entry, 'inconsistent table')
            elif ref in funcs:
                require(symbol == funcs[ref][1], 'internal call')
            else:
                require(SYMBOL[ref] in symbol and symbols.setdefault(ref, symbol) == symbol,
                        f'helper {ref:#x} {symbol}')
            fields.append(dict(offset=i, kind=kind, addend=add, symbol=symbol, reference=ref,
                               destination=GOT.get(ref, ref)))
        stats = byte_progress.compare(b, target, fields)
        require(stats['relocation_qualified'] and place(a, b, fields) == target, f'placement {a:#x}')
        want, got = t.frame(a), obj.frame(sec, pos)
        mode = unwind.cause(got, want)
        require(mode == 'equal' and got['sites'] == want['sites']
                and got['filters'] == want['filters'] and got['range'] == size, 'unwind')
        peers = [x for x, r in t.fdes.items() if r['end']-x == size]
        twins = sorted(x for x in peers if qualified(b, t.body(x, size), fields))
        require(a in twins, 'missing target')
        require(not qualified(b[:-1], target, fields) and
                not qualified(bytes([b[0]^1])+b[1:], target, fields), 'corruption')
        for j, f in enumerate(fields):
            require(not qualified(b, target, fields[:j]+fields[j+1:]), 'missing field')
            bad = list(fields)
            bad[j] = dict(f, reference=f['reference']+8)
            changed = place(a, b, bad)
            require(changed != target and qualified(b, changed, fields), 'redirect control')
        row = dict(start=a, end=end, fde=t.fdes[a], symbol=sym, source_body_sha256=digest(b),
                   target_body_sha256=digest(target), placed_sha256=digest(place(a, b, fields)),
                   relocations=fields, same_length=len(peers), matches=len(twins),
                   matched_starts=twins if len(twins) < 30 else digest(json.dumps(twins).encode()),
                   unwind=mode, cfa=want['cfa'].hex(), object_cfa=got['cfa'].hex(),
                   sites=want['sites'], filters=want['filters'], lsda=(want['lsda'] or b'').hex(), **stats)
        if a in LABEL:
            row['source_offset'] = len(blob)
            rows.append(row)
            blob.extend(b)
        else:
            row['source_hex'] = b.hex()
            support.append(row)
    require(len(set(symbols[k] for k in (DATA, LIMIT, MAP))) == 3, 'aliased Arc specializations')
    require(set(tables) == set(TABLES), 'missing table')
    gaps = []
    for a in (IPOLL, OPOLL, IDROP, ODROP, TRANSFORM, REQUEST):
        o, sym, sec, pos, size = funcs[a]
        end = t.fdes[a]['end']
        gaps.append(dict(start=a, end=end, compiled=size, symbol=sym,
                         source_sha256=digest(o.body(sec, pos, size)[0]),
                         target_sha256=digest(t.body(a, end-a))))
    return rows, bytes(blob), support, list(tables.values()), gaps


def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    current = registry.load()['windows']
    additions = []
    for index, row in enumerate(rows):
        a, end = row['start'], row['end']
        key = f'node115-i3922-router-captures-{a:x}'
        for w in current:
            if w['target'] == 'node115' and w['start'] < end and a < w['end']:
                require(w['id'] == key and w['source']['body_sha256'] == row['source_body_sha256'],
                        f"overlap {w['id']}")
        additions.append(dict(id=key, component='evm-rpc', target='node115', start=a, end=end,
            dependency='vendored-crates' if a in (COPY, BOX, DUP, CALL, SHARED) else 'rust-core',
            label=f'{LABEL[a]} ({a:#x})', target_body_sha256=row['target_body_sha256'],
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 ThinLTO with jsonrpsee-core Methods and modeled RPC service wrappers',
            boundary_basis='Complete ELF FDE and object function, paired service tables and unwind in rebuild.py',
            evidence=proof, relocations=dict(path=proof, pointer=['records', index, 'relocations'])))
    registry.upsert_windows(additions, shard='research/byte-windows/fp-evm-rpc.json',
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    os.environ['RAYON_NUM_THREADS'] = '4'
    t = unwind.load_target()
    calls = check_image(t)
    compiler = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    print(HERE.name, 'Linux x86-64 node #115', readers.SHA, compiler)
    subprocess.run(['cargo', '+1.95.0', 'build', '--lib', '--offline', '--locked', '--release', '-j4',
                    '--manifest-path', DEPS/'Cargo.toml', '--target-dir', CACHE], check=True)
    result = compare(t, build())
    require(result == compare(t, build()), 'second build')
    rows, body, support, tables, gaps = result
    negative = build(True)
    for r in rows + support:
        a = r['start']
        if a in LABEL:
            o, _, sec, pos, n = negative[a]
            bad, mask = o.body(sec, pos, n)
            code = t.body(a, r['bytes'])
            require(n != len(code) or not qualified(bad, code, [dict(offset=i, kind=o.relocations(sec)[i][0],
                    addend=-4) for i, width in mask]), 'extra Arc accepted')
            r['extra_arc'] = dict(sha256=digest(bad), size=n)
        print(hex(a), hex(r['end']), LABEL.get(a, 'support only'), r['bytes'], 'raw', r['raw_equal_bytes'],
              'outside', r['non_relocation_bytes'], 'fields', len(r['relocations']), 'unwind', r['unwind'],
              'sites', len(r['sites'] or []), 'matches', r['matches'], 'of', r['same_length'],
              'extra Arc size', r.get('extra_arc', {}).get('size'))
    for entry in tables:
        print(hex(entry['address']), [hex(s['target']) for s in entry['entries']])
    for r in gaps:
        print('excluded', hex(r['start']), r['compiled'], 'versus', r['end']-r['start'])
    print('two builds agree', digest(body))
    print('short body, opcode, omitted field and extra Arc rejected')
    print('all single-reference redirects pass masks and fail placement')
    doc = dict(packet=HERE.name, issue=3922, component='evm-rpc', target_sha256=readers.SHA,
               compiler=compiler, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
               records=rows, support=support, gaps=gaps, tables=tables, calls=calls)
    raw = (json.dumps(doc, sort_keys=True, indent=1)+'\n').encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == body, 'packet drift')
    if args.register:
        register(rows)


if __name__ == '__main__':
    main()
