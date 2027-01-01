#!/usr/bin/env python3
"""RE-007 #3920. Rebuild the sub-deployer change loop and L1Map::retain and compare them with node #115. MIT.

verify.py           rebuild twice, run the tests, compare, and require the saved packet files to be reproduced
verify.py --write   write bodies.bin and census.json (maintainer step)
"""
import bisect, hashlib, io, json, os, struct, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RUSTC = ['rustc', '+1.95.0', '--edition=2024', '-Coverflow-checks=yes']
BUILD = RUSTC + ['-Copt-level=3', '--crate-type=cdylib', '-Clto=thin', '-Ccodegen-units=5', '-Clinker=true', '-Csave-temps',
                 'update.rs', '-o', 'probe.so']
TEST = RUSTC + ['-O', '-Ccodegen-units=1', '--test', 'update.rs', '-o', 'tests']
WINDOWS = [('changed', 0x469e2e0, 'changed'), ('retain', 0x3ce9710, '6retain17')]
# String literals the change loop copies into its three errors, by field offset.
TEXT = {0x569: 'duplicate sub-deployer', 0x5b0: 'cannot set deployer as sub-deployer', 0x726: 'too many sub-deployers'}
sha = lambda b: hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit('FAILED: ' + str(why))


class Node:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        need(sha(self.data) == SHA, 'node digest')
        self.elf = ELFFile(io.BytesIO(self.data))
        self.secs = [s for s in self.elf.iter_sections() if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS']
        hdr = self.elf.get_section_by_name('.eh_frame_hdr')
        self.hdr = hdr['sh_addr']
        raw = hdr.data()
        n = struct.unpack_from('<I', raw, 8)[0]
        rows = [struct.unpack_from('<ii', raw, 12 + 8 * i) for i in range(n)]
        self.starts = [self.hdr + a for a, _ in rows]
        self.fdes = [self.hdr + b for _, b in rows]
        rel = self.elf.get_section_by_name('.rela.dyn').data()
        self.slots = {off: add for off, info, add in struct.iter_unpack('<QQq', rel) if info == 8}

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
        lsda = f + 17 + struct.unpack('<i', self.read(f + 17, 4))[0] if b'L' in aug else None
        return dict(start=start, end=start + size, fde=f, cie=cie, lsda=lsda)


class Objects:
    def __init__(self, blobs):
        self.fn = {}
        for blob in blobs.values():
            e = ELFFile(io.BytesIO(blob))
            for s in e.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                    self.fn.setdefault(s.name, (e, s))

    def get(self, name):
        """Code, relocations [(offset, kind, addend, name, symbol)] and exception table of one function."""
        e, s = self.fn[name]
        sec = e.get_section(s['st_shndx'])
        need(s['st_value'] == 0 and s['st_size'] == sec.data_size, 'one function per section: ' + name)
        syms = e.get_section_by_name('.symtab')
        r = e.get_section_by_name('.rela' + sec.name)
        rel = []
        for x in r.iter_relocations() if r else ():
            y = syms.get_symbol(x['r_info_sym'])
            label = y.name or e.get_section(y['st_shndx']).name.removeprefix('.text.')
            rel.append((x['r_offset'], x['r_info_type'], x['r_addend'], label, y))
        lsda = e.get_section_by_name('.gcc_except_table.' + name)
        return e, sec.data(), rel, lsda.data() if lsda else b''


def build(_):
    with tempfile.TemporaryDirectory() as d:
        for f in (HERE / 'harness').iterdir():
            (Path(d) / f.name).write_bytes(f.read_bytes())
        subprocess.run(BUILD, cwd=d, check=True, env=dict(os.environ, TMPDIR=d), stderr=subprocess.DEVNULL)
        return {p.name: p.read_bytes() for p in sorted(Path(d).glob('probe.update.*.rcgu.o'))}


def tests():
    with tempfile.TemporaryDirectory() as d:
        for f in (HERE / 'harness').iterdir():
            (Path(d) / f.name).write_bytes(f.read_bytes())
        subprocess.run(TEST, cwd=d, check=True, stderr=subprocess.DEVNULL)
        return subprocess.run(['./tests', 'cases::', '--test-threads=1'], cwd=d, check=True, capture_output=True, text=True).stdout


def fields(rel):
    return [dict(offset=o, kind=k, addend=a) for o, k, a, *_ in rel]


def main():
    node = Node()
    with ThreadPoolExecutor(3) as ex:
        t, one, two = ex.submit(tests), ex.submit(build, 0), ex.submit(build, 1)
        log, one, two = t.result(), one.result(), two.result()
    need('3 passed; 0 failed' in log, log)
    need({k: sha(v) for k, v in one.items()} == {k: sha(v) for k, v in two.items()}, 'two builds differ')
    print('tests: 3 passed; two builds give', len(one), 'identical objects')
    obj, records, bodies = Objects(one), [], bytearray()
    slots, helpers = {}, {}
    for role, va, needle in WINDOWS:
        name, = [n for n in obj.fn if n == needle or (needle != 'changed' and needle in n)]
        e, code, rel, lsda = obj.get(name)
        frame = node.fde(va)
        target = node.read(va, frame['end'] - va)
        need(len(code) == len(target), (role, len(code), len(target)))
        got = compare(code, target, fields(rel))
        need(got['relocation_qualified'], (role, got['non_relocation_difference_offsets'][:20]))
        need(lsda and lsda == node.read(frame['lsda'], len(lsda)), role + ' exception table')
        rows = []
        for o, k, a, sym, y in rel:
            need(k in (2, 4, 9) and code[o:o + 4] == bytes(4), 'operand kind')
            dest = va + o - a + struct.unpack('<i', target[o:o + 4])[0]
            row = dict(offset=o, kind=k, addend=a, width=4, symbol=sym, target_destination=dest)
            if k == 9:
                need(slots.setdefault(sym, dest) == dest, 'one slot per symbol: ' + sym)
                row['check'] = f'GOT slot, RELATIVE {node.slots[dest]:#x}' if dest in node.slots else 'GOT slot, imported'
            elif k == 4 and sym in obj.fn:
                _, body, r2, _ = obj.get(sym)
                h = node.fde(dest)
                tb = node.read(dest, h['end'] - dest)
                same = len(body) == len(tb) and compare(body, tb, fields(r2))['relocation_qualified'] if r2 else body == tb
                row['check'] = f'callee {len(body)}/{len(tb)} bytes, ' + ('equal outside fields' if same else 'DIFFERENT')
                helpers[sym, dest] = same
            elif k == 4:
                need(sym == '_Unwind_Resume', 'unknown callee ' + sym)
                row['check'] = 'import stub'
            elif o in TEXT or o == 0x5a5:
                text = TEXT[o if o in TEXT else 0x5b0].encode()
                base = y['st_value']
                mine = e.get_section(y['st_shndx']).data()[base:base + len(text)]
                # The second load of the 35-byte message starts 16 bytes in.
                need(mine == text and node.read(dest, len(text)) == text, 'literal ' + hex(o))
                row['check'] = 'literal ' + text.decode()
            else:
                need(o == 0x827, 'unclassified data operand ' + hex(o))
                row['check'] = 'unwrap_failed Location in std, not compared'
            rows.append(row)
        rejected = 0
        mask = {o + i for o, *_ in rel for i in range(4)}
        for i in range(len(code)):
            if i not in mask:
                bad = bytearray(code)
                bad[i] ^= 1
                rejected += not compare(bytes(bad), target, fields(rel))['relocation_qualified']
        need(rejected == len(code) - len(mask), 'bit-flip controls')
        records.append(dict(role=role, start=va, end=frame['end'], frame=frame, symbol=name, source_offset=len(bodies),
                            source_body_sha256=sha(code), target_body_sha256=sha(target), lsda_sha256=sha(lsda),
                            lsda_bytes=len(lsda), relocations=rows,
                            comparison={k: v for k, v in got.items() if not k.endswith('offsets')}))
        bodies += code
        print(f"{va:#x} {role}: {got['bytes']} bytes, raw-equal {got['raw_equal_bytes']}, outside fields "
              f"{got['equal_non_relocation_bytes']}/{got['non_relocation_bytes']}, {len(rel)} operands, "
              f"LSDA {len(lsda)} bytes equal, {rejected} bit flips rejected")
        for r in rows:
            print(f"  +{r['offset']:#05x} -> {r['target_destination']:#x} {r['check']}")
    print('callees equal outside fields:', sum(helpers.values()), 'of', len(helpers))
    doc = json.dumps(dict(node_sha256=SHA, build=' '.join(BUILD), records=records,
                          inputs={f.name: sha(f.read_bytes()) for f in sorted((HERE / 'harness').iterdir())}),
                     indent=1, sort_keys=True).encode() + b'\n'
    for name, data in (('bodies.bin', bytes(bodies)), ('census.json', doc)):
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        need((HERE / name).read_bytes() == data, name + ' not reproduced')
    print('packet reproduced')


if __name__ == '__main__':
    main()
