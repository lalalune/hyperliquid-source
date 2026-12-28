"""RE-011 #3922. Rebuild two simulation JoinHandle paths. MIT."""
import argparse
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(HERE.parent / "RE-011-i3922-estimate-worker"))
from worker import byte_progress, digest, direct, name, readers, registry, require, unwind

DEPS = HERE.parent / "RE-002-node115-tokio-driver-link/probe"
CACHE = ROOT / "work/simulation-joins"
STAGE = HERE.parent / "RE-011-i3922-task-stages/stage.rs"
OUTPUT = HERE.parent / "RE-011-i3922-call-result/output.rs"
INPUTS = [DEPS/"Cargo.toml", DEPS/"Cargo.lock", DEPS/"src/main.rs", STAGE, OUTPUT, HERE/"probe.rs"]
DOC, BIN = HERE/"records.json", HERE/"joins.bin"
CALL, EST, DROP, RESULT = 0x2e4ac30, 0x2e4af00, 0x2deed90, 0x2df4990
TLS = -0x1130
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64df508: 'memcpy',
       0x64e0510: 0x5ca0d20, 0x64e0520: 0x5cf3b90, 0x64e0528: 0x5cf2ff0}
EDGES = {
    CALL: [(22, 'CONTEXT', TLS), (2, 'destroy', 0x26a05f0), (9, 'register', 0x64e0510),
           (9, 'memcpy', 0x64df508), (2, 'destroy', 0x5cdf410), (9, 'register', 0x64e0510),
           (2, 'anon.', 0x64c6648), (9, 'defer', 0x64e0520), (4, '4Poll', RESULT),
           (9, 'RestoreOnPending', 0x64e0528), (4, '4Poll', RESULT),
           (4, '_Unwind_Resume', 0x63f0a50), (9, 'panic_in_cleanup', 0x64df4c0)],
    DROP: [(9, '_rjem_sdallocx', 0x64df4a0), (4, '3Api', 0x2dfd080),
           (9, '_rjem_sdallocx', 0x64df4a0), (4, '_Unwind_Resume', 0x63f0a50)]}
LABEL = {CALL: 'eth_call worker JoinHandle poll', DROP: 'eth_estimateGas join poll result drop'}


def build(control=False):
    deps = CACHE/'release/deps'
    args = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes',
            '-Csymbol-mangling-version=v0', '-L', f'dependency={deps}']
    for crate in ('tokio', 'tikv_jemallocator'):
        lib, = deps.glob(f'lib{crate}-*.rlib')
        args.extend(['--extern', f'{crate}={lib}'])
    args += ['-Ccodegen-units=16', '-Clto=thin', '-Csave-temps', '-Clinker=true']
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        folder = Path(tmp)
        result = OUTPUT.read_text(encoding="utf-8")
        if control:
            args.extend(['--cfg', 'extra'])
        else:
            result = result.replace('struct Outcome(', '#[repr(align(16))]\nstruct Outcome(')
        stage = STAGE.read_text(encoding="utf-8")
        (folder/'result.rs').write_text(result, encoding="utf-8")
        (folder/'api.rs').write_text(stage[stage.index('enum Api {'):].split('\n}', 1)[0]+'\n}\n', encoding="utf-8")
        (folder/'probe.rs').write_bytes((HERE/'probe.rs').read_bytes())
        subprocess.run([*args, 'probe.rs'], cwd=folder, check=True)
        funcs = {}
        for path in folder.glob('probe.probe.*rcgu.o'):
            obj = unwind.Object(path.read_bytes())
            for names, sec, pos, size in obj.functions():
                n = names[0]
                if '10JoinHandle' in n and '4poll' in n:
                    a = CALL if '7Outcome' in n else EST
                elif '4Poll' in n and 'drop_in_place' in n:
                    a = RESULT if '7Outcome' in n else DROP
                else:
                    continue
                require(a not in funcs and pos == 0, 'duplicate or interior function')
                funcs[a] = obj, n, sec, pos, size
        require(set(funcs) == {CALL, EST, RESULT, DROP}, 'missing join function')
        return funcs


def check_image(t):
    require(digest(t.data) == readers.SHA, 'target')
    elf = ELFFile(io.BytesIO(t.data))
    syms = elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']: syms.get_symbol(r['r_info_sym']).name
               for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 6}
    for addr, dest in GOT.items():
        require((imports[addr] if isinstance(dest, str) else int(t.slots[addr], 16)) == dest, 'GOT')
    require(t.body(0x2e4ab00, 7) == b'\x48\xc7\xc5'+struct.pack('<i', TLS), 'neighbor TLS')
    loc = 0x64c6648
    size, line, col = struct.unpack_from('<QII', t.data, t._offset('.data.rel.ro', loc)+8)
    at = t._offset('.rodata', int(t.slots[loc], 16))
    require(t.data[at:at+size].endswith(b'tokio/src/task/coop/mod.rs') and
            (line, col) == (397, 13), 'cooperative budget location')
    image = readers.Image()
    links = [(0x2a2a0e0, CALL, 1), (0x2a225c0, EST, 1), (EST, DROP, 1), (CALL, RESULT, 2)]
    return [dict(caller=a, dest=b, sites=direct(image, a, b, count)) for a, b, count in links]


def place(a, code, fields):
    out = bytearray(code)
    for f in fields:
        i, kind, ref = f['offset'], f['kind'], f['reference']
        value = ref + f['addend'] - a - i
        if kind == 22:
            rex, op, modrm = code[i-3:i]
            require(rex in (72, 76) and op == 139 and modrm & 199 == 5, 'IE load')
            out[i-3:i] = bytes([72 + (rex == 76), 199, 192 | ((modrm >> 3) & 7)])
            value = ref
        struct.pack_into('<i', out, i, value)
    return bytes(out)


def qualified(b, target, fields):
    try:
        return byte_progress.compare(b, target, fields)['relocation_qualified']
    except ValueError:
        return False


def compare(t, funcs):
    rows, blob, boundaries = [], bytearray(), []
    for a in (CALL, DROP, EST, RESULT):
        obj, sym, sec, pos, size = funcs[a]
        b, mask = obj.body(sec, pos, size)
        end = t.fdes[a]['end']
        target = t.body(a, end-a)
        if a not in EDGES:
            boundaries.append(dict(start=a, end=end, compiled=size, symbol=name(sym),
                                   source_sha256=digest(b), target_sha256=digest(target)))
            continue
        fields = []
        for (off, width), (expected, fragment, ref) in zip(mask, EDGES[a], strict=True):
            i = off + width - 4
            kind, idx, add = obj.relocations(sec)[pos+i]
            symbol = obj.symbol(idx)
            require((kind, add, width) == (expected, -4, 7 if kind == 22 else 4)
                    and fragment in symbol and b[i:i+4] == bytes(4), f'operand {i} {symbol}')
            if ref == RESULT:
                require(symbol == funcs[RESULT][1], 'wrong call result')
            f = dict(offset=i, kind=kind, addend=add, symbol=symbol, reference=ref,
                     destination=GOT.get(ref, ref))
            if kind == 22:
                f['relaxation'] = 'gottpoff-ie-le'
            fields.append(f)
        stats = byte_progress.compare(b, target, fields)
        require(stats['relocation_qualified'] and place(a, b, fields) == target, 'placement')
        want, got = t.frame(a), obj.frame(sec, pos)
        mode = unwind.cause(got, want)
        require(mode in ('equal', 'padding') and got['sites'] == want['sites']
                and got['filters'] == want['filters'] and got['range'] == size, 'unwind')
        peers = [x for x, r in t.fdes.items() if r['end']-x == size]
        twins = [x for x in peers if qualified(b, t.body(x, size), fields)]
        require(a in twins, 'missing target')
        require(not qualified(b[:-1], target, fields) and not qualified(b, target, fields[1:])
                and not qualified(bytes([b[0]^1])+b[1:], target, fields), 'corruption')
        for i, f in enumerate(fields):
            bad = list(fields)
            bad[i] = dict(f, reference=f['reference']+8)
            changed = place(a, b, bad)
            require(changed != target and qualified(b, changed, fields), 'redirect control')
            if f['kind'] == 22:
                invalid = bytearray(target)
                invalid[f['offset']-1] ^= 1
                require(not qualified(b, invalid, fields), 'changed TLS register')
        rows.append(dict(start=a, end=end, fde=t.fdes[a], symbol=name(sym), source_offset=len(blob),
                         source_body_sha256=digest(b), target_body_sha256=digest(target),
                         placed_sha256=digest(place(a, b, fields)), relocations=fields,
                         same_length=len(peers), masked_matches=twins, unwind=mode,
                         cfa=want['cfa'].hex(), object_cfa=got['cfa'].hex(), sites=want['sites'],
                         filters=want['filters'], lsda=want['lsda'].hex(), **stats))
        blob.extend(b)
    return rows, bytes(blob), boundaries


def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    current = registry.load()['windows']
    additions = []
    for index, row in enumerate(rows):
        a, end = row['start'], row['end']
        key = f'node115-i3922-simulation-join-{a:x}'
        for w in current:
            if w['target'] == 'node115' and w['start'] < end and a < w['end']:
                require(w['id'] == key and w['source']['body_sha256'] == row['source_body_sha256'],
                        f"overlap {w['id']}")
        additions.append(dict(id=key, component='evm-rpc', target='node115', start=a, end=end,
            dependency='vendored-crates' if a == CALL else 'rust-core',
            label=f'{LABEL[a]} ({a:#x})', target_body_sha256=row['target_body_sha256'],
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 ThinLTO with Tokio 1.53.1 and modeled simulation outputs',
            boundary_basis='Complete ELF FDE and object function, direct caller and LSDA in rebuild.py',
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
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-j4',
                    '--manifest-path', DEPS/'Cargo.toml', '--target-dir', CACHE], check=True)
    rows, body, boundaries = compare(t, build())
    require((rows, body, boundaries) == compare(t, build()), 'second build')
    negative = build(True)
    for r in rows:
        a = r['start']
        o, _, sec, pos, n = negative[a]
        bad, mask = o.body(sec, pos, n)
        code = t.body(a, r['bytes'])
        require(n == len(code) and [(i+k-4, o.relocations(sec)[i+k-4][0]) for i,k in mask] ==
                [(f['offset'], f['kind']) for f in r['relocations']], 'negative layout')
        stats = byte_progress.compare(bad, code, r['relocations'])
        require(not stats['relocation_qualified'], 'control accepted')
        r['control'] = dict(sha256=digest(bad), differences=stats['non_relocation_difference_offsets'])
        print(hex(a), hex(r['end']), LABEL[a], n, 'raw', r['raw_equal_bytes'], 'outside',
              r['non_relocation_bytes'], 'fields', len(mask), 'unwind', r['unwind'],
              'sites', len(r['sites']), 'matches', list(map(hex, r['masked_matches'])),
              'of', r['same_length'], 'control differences', r['control']['differences'])
    for r in boundaries:
        print('excluded', hex(r['start']), r['compiled'], 'versus', r['end']-r['start'])
    print('two builds agree', digest(body))
    print('short body, opcode, omitted field and wrong TLS register rejected')
    print('all single-reference redirects pass masks and fail placement')
    doc = dict(packet=HERE.name, issue=3922, component='evm-rpc', target_sha256=readers.SHA,
               compiler=compiler, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
               records=rows, boundaries=boundaries, calls=calls)
    raw = (json.dumps(doc, sort_keys=True, indent=1)+'\n').encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == body, 'packet drift')
    if args.register:
        register(rows)


if __name__ == '__main__':
    main()
