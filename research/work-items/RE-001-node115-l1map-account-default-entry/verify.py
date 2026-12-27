#!/usr/bin/env python3
"""Rebuild the harness and compare its functions with node #115 (static, the node is never run). MIT.

verify.py            check the saved bodies.bin and census.json against the node (no compiler needed)
verify.py --rebuild  also build the harness twice in new target folders and require the saved files to be reproduced
verify.py --write    as --rebuild, but write bodies.bin and census.json first (maintainer step)
"""
import bisect, hashlib, io, json, os, re, struct, subprocess, sys, tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PLAN = json.loads((HERE / 'plan.json').read_text())
RUSTFLAGS = '-Clinker=/usr/bin/true -Csave-temps -Csymbol-mangling-version=v0 -Awarnings'
sha = lambda b: hashlib.sha256(b).hexdigest()
plain = lambda s: re.sub(r'\.llvm\.\d+$', '', re.sub(r'Cs[0-9A-Za-z]+_', 'C', s))  # drop crate hashes


def need(ok, why):
    if not ok:
        raise SystemExit('FAILED: ' + str(why))


class Node:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        need(sha(self.data) == SHA, 'node digest')
        elf = ELFFile(io.BytesIO(self.data))
        self.secs = [s for s in elf.iter_sections() if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS']
        hdr = elf.get_section_by_name('.eh_frame_hdr')
        raw = hdr.data()
        rows = [struct.unpack_from('<ii', raw, 12 + 8 * i) for i in range(struct.unpack_from('<I', raw, 8)[0])]
        self.starts = [hdr['sh_addr'] + a for a, _ in rows]
        self.fdes = [hdr['sh_addr'] + b for _, b in rows]
        self.slots = {off: add for off, info, add in
                      struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()) if info == 8}

    def read(self, va, n):
        for s in self.secs:
            if s['sh_addr'] <= va and va + n <= s['sh_addr'] + s['sh_size']:
                return self.data[s['sh_offset'] + va - s['sh_addr']:][:n]
        need(False, f'unmapped {va:#x}')

    def fde(self, start):
        i = bisect.bisect_left(self.starts, start)
        need(i < len(self.starts) and self.starts[i] == start, f'no FDE at {start:#x}')
        f = self.fdes[i]
        size, = struct.unpack('<i', self.read(f + 12, 4))
        cie = f + 4 - struct.unpack('<i', self.read(f + 4, 4))[0]
        aug = self.read(cie + 9, 8).split(b'\0')[0]
        rel = struct.unpack('<i', self.read(f + 17, 4))[0] if b'L' in aug else 0
        return dict(start=start, end=start + size, fde=f, cie=cie, lsda=f + 17 + rel if rel else None)


def build(build_id):
    """Post-ThinLTO objects of the driver crate and the crates it links, {name: bytes}."""
    spec = PLAN['builds'][build_id]
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as d:
        env = dict(os.environ, CARGO_TARGET_DIR=d, CARGO_INCREMENTAL='0', RUSTFLAGS=RUSTFLAGS + spec.get('rustflags', ''),
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(spec['codegen_units']))
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', 'x86_64-unknown-linux-gnu'],
                       cwd=HERE / spec.get('dir', 'harness'), env=env, check=True, stderr=None if '-v' in sys.argv else subprocess.DEVNULL)
        deps = Path(d) / 'x86_64-unknown-linux-gnu/release/deps'
        return {re.sub(r'-[0-9a-f]{16}', '', p.name): p.read_bytes() for p in sorted(deps.glob(f"{spec['driver']}-*.rcgu.o"))}


class Objects:
    def __init__(self, blobs):
        self.fn = {}
        for blob in blobs.values():
            e = ELFFile(io.BytesIO(blob))
            table = e.get_section_by_name('.symtab')
            for s in table.iter_symbols() if table else ():
                if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                    self.fn.setdefault(s.name, (e, s))

    def get(self, name):
        """Code, relocations [(offset, kind, addend, name)] and exception table of one function."""
        e, s = self.fn[name]
        sec = e.get_section(s['st_shndx'])
        need(s['st_value'] == 0 and s['st_size'] == sec.data_size, 'one function per section: ' + name)
        syms = e.get_section_by_name('.symtab')
        r = e.get_section_by_name('.rela' + sec.name)
        rel = []
        for x in r.iter_relocations() if r else ():
            y = syms.get_symbol(x['r_info_sym'])
            rel.append((x['r_offset'], x['r_info_type'], x['r_addend'], y.name or e.get_section(y['st_shndx']).name))
        lsda = e.get_section_by_name('.gcc_except_table.' + name)
        return sec.data(), rel, lsda.data() if lsda else b''


def fields(rel):
    return [dict(offset=o, kind=k, addend=a) for o, k, a, *_ in rel]


def census(node, objs):
    records, bodies = [], bytearray()
    for w in PLAN['windows']:
        va, obj = int(w['start'], 16), objs[w['build']]
        frame = node.fde(va)
        target = node.read(va, frame['end'] - va)
        fits = []
        for name in sorted(n for n in obj.fn if re.search(w['symbol'], plain(n))):
            code, rel, lsda = obj.get(name)
            got = compare(code, target, fields(rel)) if len(code) == len(target) else None
            if got and got['relocation_qualified']:
                fits.append((name, code, rel, lsda))
        need(fits, w['role'] + ' has no equal function')
        need(len({(c, json.dumps(fields(r))) for _, c, r, _ in fits}) == 1, w['role'] + ' is ambiguous')
        name, code, rel, lsda = fits[0]
        need(bool(lsda) == bool(frame['lsda']), w['role'] + ' exception table presence')
        need(not lsda or lsda == node.read(frame['lsda'], len(lsda)), w['role'] + ' exception table')
        rows, seen = [], {}
        for o, k, a, sym in rel:
            need(k in (2, 4, 9, 41, 42) and code[o:o + 4] == bytes(4), f'operand kind {k}')
            dest = va + o - a + struct.unpack('<i', target[o:o + 4])[0]
            if k == 2 and sym.startswith(('.rodata', '.data', 'anon', '.L', 'switch')):
                sym, dest_key = 'data', None
            else:
                dest_key = plain(sym)
                need(seen.setdefault(dest_key, dest) == dest, 'one target per symbol: ' + dest_key)
            row = dict(offset=o, kind=k, addend=a, width=4, symbol=plain(sym), target_destination=dest)
            if k in (9, 41, 42):
                row['check'] = f'GOT slot, RELATIVE {node.slots[dest]:#x}' if dest in node.slots else 'GOT slot, imported'
                dest = node.slots.get(dest)
            if sym in obj.fn and dest in node.starts:
                body, r2, _ = obj.get(sym)
                h = node.fde(dest)
                tb = node.read(dest, h['end'] - dest)
                same = len(body) == len(tb) and (compare(body, tb, fields(r2))['relocation_qualified'] if r2 else body == tb)
                row['callee'] = dict(compiled_bytes=len(body), target_bytes=len(tb), equal_outside_fields=bool(same))
            elif k == 4:
                row['check'] = 'external callee, not compared'
            elif k == 2:
                row['check'] = 'data operand, not compared'
            rows.append(row)
        records.append(dict(role=w['role'], start=va, end=frame['end'], frame=frame, build=w['build'], symbol=plain(name),
                            source_offset=len(bodies), source_body_sha256=sha(code), target_body_sha256=sha(target),
                            lsda_bytes=len(lsda), lsda_sha256=sha(lsda), relocations=rows))
        bodies += code
    return records, bytes(bodies)


def check(node, doc, bodies):
    """Compare the saved bodies with the node again, without the compiler. Returns the report lines."""
    out = []
    need(doc['node_sha256'] == SHA, 'census digest')
    for r in doc['records']:
        frame = node.fde(r['start'])
        need(frame['end'] == r['end'] and frame['lsda'] == r['frame']['lsda'], r['role'] + ' extent')
        target = node.read(r['start'], r['end'] - r['start'])
        code = bodies[r['source_offset']:][:len(target)]
        need(sha(code) == r['source_body_sha256'] and sha(target) == r['target_body_sha256'], r['role'] + ' digest')
        got = compare(code, target, r['relocations'])
        need(got['relocation_qualified'], r['role'] + ' differs outside relocation fields')
        if r['lsda_bytes']:
            need(sha(node.read(frame['lsda'], r['lsda_bytes'])) == r['lsda_sha256'], r['role'] + ' exception table')
        for x in r['relocations']:
            o = x['offset']
            need(r['start'] + o - x['addend'] + struct.unpack('<i', target[o:o + 4])[0] == x['target_destination'], r['role'] + ' operand')
        mask = {x['offset'] + i for x in r['relocations'] for i in range(4)}
        rejected = 0
        for i in range(len(code)):
            if i not in mask:
                bad = bytearray(code)
                bad[i] ^= 1
                rejected += not compare(bytes(bad), target, r['relocations'])['relocation_qualified']
        need(rejected == len(code) - len(mask), r['role'] + ' bit-flip controls')
        out.append(f"{r['start']:#x} {r['role']}: {got['bytes']} bytes, raw-equal {got['raw_equal_bytes']}, outside fields "
                   f"{got['equal_non_relocation_bytes']}/{got['non_relocation_bytes']}, {len(r['relocations'])} operands, "
                   f"exception table {str(r['lsda_bytes']) + ' bytes equal' if r['lsda_bytes'] else 'none'}, {rejected} bit flips rejected")
        for x in r['relocations']:
            c = x.get('callee')
            note = x.get('check', '') + (f" callee {c['compiled_bytes']}/{c['target_bytes']} bytes, " +
                                         ('equal outside fields' if c['equal_outside_fields'] else 'different') if c else '')
            out.append(f"  +{x['offset']:#05x} -> {x['target_destination']:#x} {note.strip()}")
    return out


EXPECTED_OFFLINE_LOG_EXACT = ['   Compiling account_entry v0.1.0 ($ROOT/research/work-items/RE-001-node115-l1map-account-default-entry/harness)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.41s', '     Running unittests src/main.rs ($ROOT/work/target_t/debug/deps/account_entry-a79dc1a4c0964633)', '', 'running 3 tests', 'test tests::layout ... ok', 'test tests::a_hit_keeps_the_stored_account ... ok', 'test tests::a_miss_copies_the_users_account_or_the_empty_one ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Compiling account_entry v0.1.0 ($ROOT/research/work-items/RE-001-node115-l1map-account-default-entry/harness)', '    Finished `release` profile [optimized] target(s) in 0.67s', '   Compiling account_entry v0.1.0 ($ROOT/research/work-items/RE-001-node115-l1map-account-default-entry/harness)', '    Finished `release` profile [optimized] target(s) in 0.47s', 'two builds in new target folders give the saved bodies.bin and census.json', '0x3f198e0 by-address: 580 bytes, raw-equal 528, outside fields 524/524, 14 operands, exception table none, 524 bit flips rejected', '  +0x05c -> 0x4716be0 callee 150/214 bytes, different', '  +0x062 -> 0x64fda80 data operand, not compared', '  +0x078 -> 0x64fda80 data operand, not compared', '  +0x089 -> 0x3f47190 callee 154/456 bytes, different', '  +0x0d7 -> 0x370b570 callee 538/532 bytes, different', '  +0x193 -> 0x4548610 callee 282/283 bytes, different', '  +0x1e2 -> 0x7c624d data operand, not compared', '  +0x1e9 -> 0x647dc88 data operand, not compared', '  +0x1f4 -> 0x64df770 GOT slot, RELATIVE 0x1680bd0', '  +0x1fb -> 0x64fda80 data operand, not compared', '  +0x214 -> 0x64fda80 data operand, not compared', '  +0x21b -> 0x648c498 data operand, not compared', '  +0x222 -> 0x648c4c0 data operand, not compared', '  +0x238 -> 0x64df9f0 GOT slot, RELATIVE 0x5c87d50', '0x3f19270 by-request: 581 bytes, raw-equal 528, outside fields 525/525, 14 operands, exception table none, 525 bit flips rejected', '  +0x05d -> 0x4716be0 callee 150/214 bytes, different', '  +0x063 -> 0x64fda80 data operand, not compared', '  +0x079 -> 0x64fda80 data operand, not compared', '  +0x08a -> 0x3f47190 callee 154/456 bytes, different', '  +0x0d8 -> 0x370b570 callee 538/532 bytes, different', '  +0x194 -> 0x4548610 callee 282/283 bytes, different', '  +0x1e3 -> 0x7c624d data operand, not compared', '  +0x1ea -> 0x647dc88 data operand, not compared', '  +0x1f5 -> 0x64df770 GOT slot, RELATIVE 0x1680bd0', '  +0x1fc -> 0x64fda80 data operand, not compared', '  +0x215 -> 0x64fda80 data operand, not compared', '  +0x21c -> 0x648c498 data operand, not compared', '  +0x223 -> 0x648c4c0 data operand, not compared', '  +0x239 -> 0x64df9f0 GOT slot, RELATIVE 0x5c87d50']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    node = Node()
    if '--rebuild' in sys.argv or '--write' in sys.argv:
        one, two = ({b: build(b) for b in PLAN['builds']} for _ in range(2))
        a, b = (census(node, {k: Objects(v) for k, v in r.items()}) for r in (one, two))
        need(a == b, 'two builds differ')
        doc = dict(node_sha256=SHA, builds=PLAN['builds'], rustflags=RUSTFLAGS, records=a[0],
                   inputs={str(f.relative_to(HERE)): sha(f.read_bytes()) for f in sorted((HERE / 'harness').rglob('*')) if f.is_file()})
        for name, data in (('bodies.bin', a[1]), ('census.json', json.dumps(doc, indent=1).encode() + b'\n')):
            if '--write' in sys.argv:
                (HERE / name).write_bytes(data)
            need((HERE / name).read_bytes() == data, name + ' not reproduced')
        print('two builds in new target folders give the saved bodies.bin and census.json')
    doc = json.loads((HERE / 'census.json').read_text())
    print('\n'.join(check(node, doc, (HERE / 'bodies.bin').read_bytes())))


if __name__ == '__main__':
    main()
