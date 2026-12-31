"""RE-007 #3916. Compare the two MessagePack outcome records in both writers."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path("research/work-items/RE-007-node115-risk-question-entry").resolve()))
import verify as elf

# Complete FDEs. Expected destinations follow object relocation order.
R, W, B = 0x43bd910, 0x41c6110, 0x41c6610
S, D, F = 0x7db945, 0x7c86b3, 0x7b9d7f
HEAD = [0x3d4f6d0, 0x3d50270]
WINDOWS = {
    0x3c02f50: (767, 'OutcomeEntry', 'buffered', [0x3c04aa0, B] + [R]*9),
    0x3c03250: (404, 'OutcomeEntry', 'direct', HEAD + [
        0x7b9b9a, W, 0x3c04e50, F, W, 0x4199450, 0x7b9af9, W, W]),
    0x3c04aa0: (942, 'OutcomeSpec', 'buffered', [
        S, 0x419c310, B, B, 0x7bad69, B, D, 0x41a2540, 0x41997b0, F, B, 0x4199380] + [R]*7),
    0x3c04e50: (595, 'OutcomeSpec', 'direct', HEAD + [
        0x7b9b41, W, S, 0x41a2f00, 0x7b9b11, W, W, 0x7b9af9, W, W,
        0x7bad69, W, D, 0x41a3e10, 0x4199820, F, W, 0x4199450]),
    0x41a2f00: (368, 'SideMap', 'direct', [
        0x3d50270, 0x3d50270, 0x3c057a0, 0x3c057a0, 0x41d3f60, 0x7b97a3]),
    0x419c310: (382, 'SideMap', 'buffered', [
        0x3d50540, 0x3c055a0, 0x3c055a0, 0x41d4150, 0x7b97a3, R]),
}
LITERALS = {0x7b97a3: b'expected i8 and bytes', S: b'SideMap', D: b'OutcomeDeployer', F: b'f', 0x7b9b9a: b'o',
            0x7b9af9: b'd', 0x7b9b41: b's', 0x7b9b11: b'n', 0x7bad69: b'D'}
DEPLOYER = {0x41a2540: B, 0x41a3e10: W}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def objects(build):
    funcs, paths, data = {}, {}, {}
    for path in sorted((build/'release/deps').glob('risk_settled_rmp-*.risk_settled_rmp.*.rcgu.o')):
        for name, item in elf.functions(path.read_bytes()).items():
            if ('serialize_newtype_struct' in name or
                    any(k+'$GT$9serialize' in name for k in ('OutcomeSpec', 'OutcomeEntry'))):
                require(name not in paths, 'duplicate build')
                paths[name] = path
            funcs[name] = item
        with path.open('rb') as f:
            obj = ELFFile(f)
            for sec in obj.iter_sections():
                if sec.name.startswith('.rodata.'):
                    data[sec.name] = sec.data()
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if 'anon.' in sym.name and isinstance(sym['st_shndx'], int):
                    sec = obj.get_section(sym['st_shndx']).data()
                    data[sym.name] = sec[sym['st_value']:sym['st_value']+sym['st_size']]
    return funcs, paths, data


def cfi(path, pairs):
    result = {}
    active = False
    with subprocess.Popen(['readelf', '-wF', path], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if ' FDE ' in line or ' CIE ' in line:
                m = re.search(r'pc=([0-9a-f]+)\.\.([0-9a-f]+)', line)
                active = False
                if m:
                    base, end = (int(i, 16) for i in m.groups())
                    size = end-base
                    active = (base, size) in pairs
                    if active:
                        require(size not in result, 'ambiguous CFI')
                        result[size] = []
            elif active and line.strip():
                fields = line.split()
                if fields[0] == 'LOC':
                    result[size].append(fields)
                elif re.fullmatch('[0-9a-f]{16}', fields[0]):
                    result[size].append([int(fields[0], 16)-base, *fields[1:]])
        require(proc.wait() == 0, 'readelf')
    return result


def callers(t):
    for base, size, sites in [
        (0x413f570, 1976, [(0x413f80e, 0x3c04e50), (0x413f997, 0x3c04aa0)]),
        (0x415b170, 1976, [(0x415b40e, 0x3c03250), (0x415b597, 0x3c02f50)]),
    ]:
        require(t.fde_extent(base) == size, 'caller FDE')
        for site, dest in sites:
            op = t.read(site, 5)
            require(base <= site <= base+size-5 and op == b'\xe8'+struct.pack('<i', dest-site-5), 'xref')
            print(hex(site), op.hex(), '->', hex(dest))


def deployer(t, va, dst, body, rel):
    require(len(dst) == 177 and len(body) == 219, 'deployer extents')
    require([(r['offset'], r['kind']) for r in rel[:2]] == [(98, 9), (109, 4)], 'deployer calls')
    require('to_hex_raw' in rel[0]['symbol'] and 'write_str' in rel[1]['symbol'], 'hex helpers')
    want = [0x64e4d08, DEPLOYER[va]]
    require([int(r['resolved'], 16) for r in elf.resolve(rel[:2], dst, va)] == want, 'hex binding')
    require(elf.bp.compare(body[:149], dst[:149], elf.strip(rel[:2]))['relocation_qualified'], 'ordinary path')
    dyn = t.secs['.rela.dyn']
    links = {a: (k, b) for a, k, b in struct.iter_unpack('<QQq', elf.rodata(t, dyn['addr'], dyn['size']))}
    require(links[want[0]] == (8, 0x2eabb50) and t.fde_extent(0x2eabb50) == 398, 'hex GOT')
    require(t.read(0x2eabb62, 5) == bytes.fromhex('66c7073078') and
            elf.rodata(t, 0x455d40, 16) == b'0123456789abcdef', 'hex alphabet')
    require(elf.rodata(t, 0x7c807b, 14) == b'expected tuple', 'ext error')
    print(hex(va), 'ordinary branch matches through ret, hex GOT -> 0x2eabb50, target', dst.hex(),
          'compiled', body.hex(), 'RELA', rel)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = elf.Target()
    print('RE-007-risk-settled-rmp', elf.TARGET_SHA256)
    callers(t)
    funcs, paths, data = objects(args.build)
    target_rows = cfi(elf.TARGET, {(a, spec[0]) for a, spec in WINDOWS.items()})
    bindings, names = {}, {}
    records, bodies = [], bytearray()
    for va, (size, model, writer, want) in WINDOWS.items():
        require(t.fde_extent(va) == size, 'FDE')
        pattern = 'serialize_newtype_struct' if model == 'SideMap' else model+'$GT$9serialize'
        [(symbol, path)] = [(n, p) for n, p in paths.items()
                            if pattern in n and len(funcs[n][0]) == size]
        body, rel = funcs[symbol]
        dst = t.read(va, size)
        rows = cfi(path, {(0, size)})[size]
        require(len(rows) > 5 and rows == target_rows[size], 'relative CFI')
        print(hex(va), 'CFI', rows)
        require(len(rel) == len(want), 'RELA count')
        for r, dest in zip(rel, want):
            kind = 2 if dest in LITERALS else 4
            require((r['kind'], r['width'], r['addend']) == (kind, 4, -4), 'RELA type')
            name = r['symbol'].removeprefix('.text.')
            if kind == 2:
                value = LITERALS[dest]
                require(data[name] == value == elf.rodata(t, dest, len(value)), 'literal')
                print(hex(dest), value)
            else:
                require(body[r['offset']-1] == 0xe8, 'call opcode')
                require(bindings.setdefault(dest, name) == name, 'different helpers')
                require(names.setdefault(name, dest) == dest, 'reused helper')
        def compare(sample):
            result = elf.bp.compare(body, sample, elf.strip(rel))
            require(result['relocation_qualified'], 'unmasked difference')
            resolved = elf.resolve([dict(r) for r in rel], sample, va)
            require([int(r['resolved'], 16) for r in resolved] == want, 'binding')
            return result, resolved

        result, resolved = compare(dst)
        for i in range(size+1):
            damaged = bytearray(dst)
            if i == size:
                damaged = t.read(va+1, size)
            else:
                damaged[i] ^= 1
            try:
                compare(bytes(damaged))
            except ValueError:
                continue
            raise ValueError(f'missed edit {i}')
        print(hex(va), symbol, result['raw_equal_bytes'], 'raw equal,', size-4*len(rel), 'equal outside RELA')
        print(size, 'one-bit edits and one-byte shift rejected')
        print('target', dst.hex())
        records.append(dict(id=f'node115-risk-settled-rmp-{va:x}', label=f'{model} MessagePack {writer}',
                            symbol=symbol, start=va, end=va+size, body_length=size, source_offset=len(bodies),
                            target_body_sha256=elf.sha(dst), source_body_sha256=elf.sha(body),
                            raw_equal_bytes=result['raw_equal_bytes'], relocations=resolved,
                            non_relocation_difference_offsets=result['non_relocation_difference_offsets']))
        bodies.extend(body)
    for va, name in sorted(bindings.items()):
        if va in WINDOWS:
            require(any(r['start'] == va and r['symbol'] == name for r in records), 'child')
            continue
        body, rel = funcs[name]
        size = t.fde_extent(va)
        dst = t.read(va, size)
        print('helper', hex(va), name, 'target', size, 'built', len(body))
        if va in DEPLOYER:
            deployer(t, va, dst, body, rel)
        elif va == 0x41d4150:
            require('SerializeTuple' in name and (len(body), size) == (346, 324), 'tuple end')
        else:
            require(len(body) == size and elf.bp.compare(body, dst, elf.strip(rel))['relocation_qualified'],
                    'helper differences')
            print('equal outside helper RELA, destinations not checked')
    doc = dict(component='risk', target_sha256=elf.TARGET_SHA256, records=records)
    for name, content in [('bodies.bin', bodies), ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
        print(name, elf.sha(content))


if __name__ == '__main__':
    main()
