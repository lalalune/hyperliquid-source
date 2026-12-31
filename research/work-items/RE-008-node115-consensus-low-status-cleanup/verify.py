"""RE-008. Static, whole-FDE comparison of two cleanup paths with independent GOT resolution."""
import argparse
import hashlib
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
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'
ALLOC = HERE.parent / 'RE-002-node115-jemalloc-source-link/linked-comparison.json'
SPECS = {'ServerValue': (0x24ae640, 67, [21, 46]), 'StatusTail': (0x2ddea00, 41, [20])}
CALLEE = '_rjem_sdallocx'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def relative(data, addr, next_ip):
    return next_ip + struct.unpack_from('<i', data, addr)[0]


class Image:
    def __init__(self, data):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.fdes = {f['start']: f for f in eh_frame_records(data)[1]}
        self.dynamic = {}
        for addr, info, addend in struct.iter_unpack('<QQq', self.elf.get_section_by_name('.rela.dyn').data()):
            self.dynamic.setdefault(addr, []).append((info, addend))

    def read(self, section, addr, n):
        s = self.elf.get_section_by_name(section)
        delta = addr - s['sh_addr']
        require(0 <= delta and delta+n <= s['sh_size'], f'outside {section}')
        off = s['sh_offset'] + delta
        return self.data[off:off+n]

    def unwind(self, addr, n):
        f = self.fdes[addr]
        require(f['end'] == addr+n and f['lsda'] is None, 'incomplete or unexpected FDE')
        records = {}
        for key in ('cie', 'fde'):
            length, = struct.unpack('<I', self.read('.eh_frame', f[key], 4))
            records[key] = self.read('.eh_frame', f[key], 4+length).hex()
        raw = bytes.fromhex(records['fde'])
        require(f['fde']+4-struct.unpack_from('<I', raw, 4)[0] == f['cie'], 'CIE pointer')
        require(relative(raw, 8, f['fde']+8) == addr, 'initial PC')
        return dict(bounds=f, **records)

    def check_slot(self, slot, dest):
        require(self.read('.got', slot, 8) == bytes(8), 'GOT disk bytes')
        require(self.dynamic.get(slot) == [(8, dest)], 'expected unique R_X86_64_RELATIVE')


def fields(body, addr, offsets, slot):
    require([i+2 for i in range(len(body)) if body[i:i+2] == b'\xff\x15'] == offsets,
            'unexpected indirect calls')
    for off in offsets:
        require(relative(body, off, addr+off+4) == slot, 'wrong GOT destination')


def validate_relocations(rows, offsets):
    require(rows == [dict(offset=i, width=4, type=9, addend=-4, symbol=CALLEE)
                     for i in offsets], 'unexpected relocation kind, addend or symbol')


def extract(data):
    image = Image(data)
    symbols = image.elf.get_section_by_name('.symtab')
    rel = image.elf.get_section_by_name('.rela.text')
    require(image.elf.get_section(rel['sh_link']).name == '.symtab', 'symbol table')
    alloc, = symbols.get_symbol_by_name(CALLEE)
    dest = alloc['st_value']
    require(alloc['st_info']['type'] == 'STT_FUNC' and dest in image.fdes, 'allocator symbol')
    table = list(symbols.iter_symbols())
    result = {}
    for typ, (_, n, offsets) in SPECS.items():
        sym, = [s for s in table if f'drop_in_place$LT$status_cleanup..{typ}$GT$' in s.name]
        addr = sym['st_value']
        require(sym['st_size'] == n and sym['st_info']['type'] == 'STT_FUNC', 'symbol extent')
        body = image.read('.text', addr, n)
        rows = []
        for r in rel.iter_relocations():
            if addr <= r['r_offset'] < addr+n:
                target = table[r['r_info_sym']]
                require(target['st_value'] == dest, 'allocator symbol value')
                rows.append(dict(offset=r['r_offset']-addr, width=4, type=r['r_info_type'],
                                 addend=r['r_addend'], symbol=target.name))
        validate_relocations(rows, offsets)
        slot = relative(body, offsets[0], addr+offsets[0]+4)
        fields(body, addr, offsets, slot)
        image.check_slot(slot, dest)
        result[typ] = dict(symbol=sym.name, body=body.hex(), slot=slot, destination=dest,
                           unwind=image.unwind(addr, n), relocations=rows)
    return result


def trace(image):
    edges = {}
    for start, end, site, dest in [
        (0x2af0660, 0x2af45e1, 0x2af0d1a, 0x2505040),
        (0x2cbbbe0, 0x2cbfc3f, 0x2cbc31f, 0x2505040),
        (0x2505040, 0x25055c1, 0x2505590, 0x24ae640),
        (0x2e1b6b0, 0x2e1da0e, 0x2e1d63c, 0x2dff5c0),
        (0x2dff5c0, 0x2dff7a3, 0x2dff790, 0x2ddea00),
    ]:
        require(image.fdes[start]['end'] == end and start <= site <= end-5, 'caller')
        op = image.read('.text', site, 5)
        require(op[0] == 0xe8 and relative(op, 1, site+5) == dest, 'call')
        edges[hex(site)] = dict(caller=start, end=end, callee=dest, raw=op.hex())
    for site, path, line, col in [
        (0x2af1d6e, b'node/src/consensus/server.rs', 83, 40),
        (0x2cbd441, b'node/src/consensus/server.rs', 83, 40),
        (0x2af0cfe, b'node/src/startup.rs', 98, 41),
        (0x2cbc303, b'node/src/startup.rs', 98, 41),
    ]:
        op = image.read('.text', site, 7)
        require(op[:3] == b'\x4c\x8d\x05', 'location lea')
        loc = relative(op, 3, site+7)
        (kind, ptr), = image.dynamic[loc]
        require(kind == 8 and image.read('.rodata', ptr, len(path)) == path, 'location path')
        require(image.read('.data.rel.ro', loc+8, 16) == struct.pack('<QII', len(path), line, col),
                'location coordinates')
        edges[hex(site)] = dict(location=loc, path=path.decode(), line=line, column=col)
    for site in [0x2af0cf7, 0x2cbc2fc]:
        op = image.read('.text', site, 7)
        name = b'node_startup_validator_config'
        ptr = relative(op, 3, site+7)
        require(op[:3] == b'\x48\x8d\x15' and image.read('.rodata', ptr, len(name)) == name,
                'validator label')
        require(image.read('.text', site+30, 5) == b'\xb9'+struct.pack('<I', len(name)), 'label length')
        edges[hex(site)] = dict(label=name.decode(), address=ptr)
    return edges


def check_pair(build, raw, target, addr, offsets):
    rows = build['relocations']
    validate_relocations(rows, offsets)
    fields(raw, build['unwind']['bounds']['start'], offsets, build['slot'])
    fields(target, addr, offsets, 0x64df4a0)
    metrics = compare(raw, target, rows)
    require(metrics['relocation_qualified'], 'non-relocation difference')
    return metrics


def check_unwind(a, b):
    x, y = (bytes.fromhex(r['fde']) for r in (a, b))
    require(a['cie'] == b['cie'] and x[:4]+x[12:] == y[:4]+y[12:], 'unwind difference')


def rebuild():
    builds = []
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--', '-C', 'link-arg=-Wl,--emit-relocs']
    for i in range(2):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as out:
            print(' '.join(cmd), 'empty CARGO_HOME', i+1, flush=True)
            env = dict(os.environ, CARGO_HOME=home, CARGO_TARGET_DIR=out)
            subprocess.run(cmd, cwd=HERE, env=env, check=True)
            data = (Path(out) / 'release/status-cleanup').read_bytes()
            print('ELF SHA-256', sha(data))
            builds.append((sha(data), extract(data)))
    require(builds[0] == builds[1], 'non-deterministic rebuild')
    return builds[0][1]


def verify(build=False, write=False):
    print(HERE.name, 'node #115', SHA, flush=True)
    records, archive = HERE / 'records.json', HERE / 'rebuilt.hex'
    require(not write or build, 'need fresh builds')
    require('registry+' not in (HERE / 'Cargo.lock').read_text(), 'registry source')
    if build:
        version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
        require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'wrong toolchain')
        print(version)
        compiled = rebuild()
    else:
        compiled = json.loads(records.read_text())['compiled']
    data = TARGET.read_bytes()
    require(sha(data) == SHA, 'node digest')
    image = Image(data)
    allocator = json.loads(ALLOC.read_text())
    row, = [r for r in allocator['records'] if r['start'] == 0x635de30]
    require(allocator['target_sha256'] == SHA and row['builds'][0]['symbol'] == CALLEE
            and row['id'] == 'node115-native-w3-tls-0320', 'allocator evidence')
    image.check_slot(0x64df4a0, row['start'])
    results = []
    bodies = b''
    for typ, (addr, n, offsets) in SPECS.items():
        src = compiled[typ]
        raw = bytes.fromhex(src['body'])
        target = image.read('.text', addr, n)
        require(not any(addr <= va < addr+n for va in image.dynamic), 'unexpected text relocation')
        metrics = check_pair(src, raw, target, addr, offsets)
        unwind = image.unwind(addr, n)
        check_unwind(src['unwind'], unwind)
        for side in range(2):
            for i in range(n):
                pair = [bytearray(raw), bytearray(target)]
                pair[side][i] ^= 1
                try:
                    check_pair(src, *pair, addr, offsets)
                except ValueError:
                    continue
                raise ValueError(f'accepted mutation {side} +{i}')
        print(typ, hex(addr), metrics, 'rejected mutations', 2*n)
        results.append(dict(start=addr, end=addr+n, source_offset=len(bodies), source_body_sha256=sha(raw),
                            target_body_sha256=sha(target), target_unwind=unwind, metrics=metrics,
                            relocations=src['relocations'], mutations_rejected=2*n, control=typ=='StatusTail'))
        bodies += raw
    report = dict(target_sha256=SHA, inputs={f: sha((HERE/f).read_bytes())
                                            for f in ('main.rs', 'Cargo.toml', 'Cargo.lock')},
                  callers=trace(image), target_slot=0x64df4a0, target_destination=row['start'],
                  allocator_record=row['id'], compiled=compiled, records=results)
    if write:
        archive.write_text(bodies.hex()+'\n')
        records.write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')
    require(bodies == bytes.fromhex(archive.read_text()), 'compiled bytes changed')
    require(report == json.loads(records.read_text()), 'record drift')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    verify(args.rebuild, args.write)
