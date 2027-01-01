#!/usr/bin/env python3
"""RE-001: compare the parallel collect of due users with #115.

  check.py --build DIR   build harness/ into the fresh directory DIR, write bodies.bin and windows.json
  check.py --rebuild DIR build again into DIR and require the committed bodies, relocations and callees
  check.py               verify the committed bodies, extents and every relocation destination
"""
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
NODE_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# (#115 start, pattern of the compiled symbol)
MATCHED = [(0x2a8ccc0, r'9due_users9due_users$')]
FLAGS = '--cap-lints allow -C save-temps -C symbol-mangling-version=v0'
# Several names may lead to one place only for these (bodies LLVM or rustc merged in #115).
SHARED = ()
sha = lambda b: hashlib.sha256(b).hexdigest()


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · Users kept at a step, collected in parallel: 0x2a8ccc0', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.', 'Question: what does the 1,653-byte rayon body called from 0x2be4066 compute?', '', '## Result', '', '| FDE | Bytes | Raw equal | Outside 25 fields | Status |', '| --- | ---: | ---: | ---: | --- |', '| [0x2a8ccc0,0x2a8d335) | 1,653 | 1,554 | 1,550/1,550 | matched |', '', '[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, no registry dependency.', 'rayon 1.10.0, rayon-core 1.12.1, indexmap 2.7.1 and hashbrown 0.15.2 are the copies already vendored under `src/`,', 'unchanged; `harness/deps` holds only manifests. [check.py](check.py) compares the complete FDE, resolves every field,', 'requires one name per place and one place per name, and that changing one unmasked byte fails.', '[test_packet.py](test_packet.py) repeats this on the committed body. [offline.log](offline.log) has two builds with empty', 'cargo homes and equal output.', '', 'One field is the thread-local load of the hash keys: the object has `mov rbx,[rip+GOTTPOFF]`, the linked node', 'the immediate -0x450. byte_progress.py checks this rewrite by name (`gottpoff-ie-le`).', '', '**No callee is credited.** windows.json lists each compiled callee against the item the node reaches. The parallel bridge', 'helper 0x29f97e0 (903 B) differs: the lookup that its leaf calls is a stand-in here.', '', '## Observations', '', "* Arguments: result slot, a Vec by reference, a pointer to a u64, a pointer to a large state. The Vec's pointer and length", '  go to the bridge helper with the two other pointers as the closure.', '* The helper returns a linked list of Vecs with 20-byte elements. Their lengths are summed with an overflow check, a table', '  of that capacity is made, and the random keys are read from the thread (std `RandomState`).', '* For each Vec: reserve its length, or half of it rounded up when the map is not empty; hash 20 raw bytes with SipHash-1-3,', '  no length; insert without a value.', '* In the leaf 0x24e5f90 rows are 96 bytes with the 20-byte key at +0x48. A key is pushed when its bytes 12..20, read as a', '  little-endian u64, modulo 40 differ from the u64 argument (jne at 0x24e6005), or one of five lookups through 0x2c32960', '  with kinds 0 to 4 finds something, or the IndexMap at state+0x3c58 has it. Only a key in the slot with none of these is left', '  out (je at 0x24e60b5). Earlier versions of this packet stated the reverse; the body of 0x2a8ccc0 is the same for both.', '', '## Inferences', '', "* The source is `rows.par_iter().map(..).filter(..).collect::<IndexMap<Address, ()>>()`. The leaf is read from the node's", '  code; it is not matched here.', '* Users are spread over 40 slots by address. The argument selects the slot whose idle users this step leaves out.', '* Names are ours. What the five kinds and the map at +0x3c58 hold is open.', '', '## What the match depends on', '', '* A second caller of `IndexMap::extend` for the same map type, here a second collect. `extend` then stays a call until', '  link time and `DefaultHasher::write` is inlined into the finished loop. With one caller the hash is reassociated once', '  more and `k1 ^ m` becomes `m ^ k1`: 38 bytes differ.', "* hashbrown's `inline-more` feature, and `Hash` for the address without a length prefix.", '* Codegen units 7, 8 and 9 give this body; 6, 10 and 16 place the small functions of this harness differently.', '', '## Limits', '', 'Unwind data is not compared. The state before +0x3c58 and the rest of the row are filler.', '', '## Replay', '', 'From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs', 'pyelftools 0.33.', '', '```sh', 'python3 -B research/work-items/RE-001-i3914-due-users-collect/check.py', 'python3 -B research/work-items/RE-001-i3914-due-users-collect/check.py --rebuild work/du', 'python3 -B -m unittest research/work-items/RE-001-i3914-due-users-collect/test_packet.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['827587b48f9306d48f2f4c2f9d129e55eae1e2e32b2f76e2be247ecb3d5e8082  README.md', '669d2e2f2eb7e00384d1e7a8257ed5030b118da88305fc8a3622feeb13ed9722  bodies.bin', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '36a89d45d8f9a979bd08d2ebd8d450d8c50ffa651fc8e31b5b0c010e8449faf3  harness/Cargo.lock', '252b39b28af6c149f0cd96e0375e69a903601666dde33b2949b3785303813723  harness/Cargo.toml', '712dbd5ce47bfec7b184bcd22f67f4d87165f689254f44aa47aaa868de14bbce  harness/deps/crossbeam-deque-0.8.8/Cargo.toml', '8e7257fc8e6040ddb9f99fcf3746352383aa9d34ddd2dadfd3c998597479ecdc  harness/deps/crossbeam-epoch-0.9.21/Cargo.toml', '42dadc67cf0de3527f88ee5ca99d39095208b0f8c2ef18ae0bdc6af35baedf5a  harness/deps/crossbeam-utils-0.8.23/Cargo.toml', 'fb02a90daf23a8f52548cb495b16a9f4c1cfd7f243284d051abd7218c0407622  harness/deps/either-1.19.0/Cargo.toml', '23c16efe3db02486f54bbb6db86077678acc16fcdbf147e3cea4e42915017088  harness/deps/equivalent-1.0.3/Cargo.toml', 'e47be1e74322cbb63bd703f09fc4a7692a3a4a9924f2fedaab199ee89318d70d  harness/deps/hashbrown-0.15.2/Cargo.toml', '4bd9fef817af4b1024251f0b2b1e83b1312972f3e268913d709069dceaf7bd01  harness/deps/indexmap-2.7.1/Cargo.toml', 'c65dd93a390dff32e841994bc9a2013cdde11ae1d266801322bb64ca976b003c  harness/deps/rayon-1.10.0/Cargo.toml', 'bac62ea45bbd5b08299f659388736edba6393a799b9bc12bd0245507b791fe51  harness/deps/rayon-core-1.12.1/Cargo.toml', '05f7558de67bd5c0065a697b419c3b58a7ed9329426aece4c4ddae2e7c8deeec  harness/jem/Cargo.toml', 'a84b72655dc72d55590139040dd6c71a1c3de04e4027c5b1b0c41518db08f06e  harness/jem/src/lib.rs', 'b7cbf4458422707efe8a849950b42050e60eb899585974fbce676e69759caedb  harness/src/main.rs', 'e94026905b02cfcd966498fe4e730d4e9fc5d2797f9ec964d587361728385f75  offline.log', '8950c8958cece18777e627d726d2aa162a67f544efd5b648718396180691b0ac  test_packet.py', '2b42379f177385389241f50f316c29fa61aeab40d1b602bfda9a98a442b83dcb  windows.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

class Target:
    def __init__(self):
        self.data = NODE.read_bytes()
        assert sha(self.data) == NODE_SHA, 'target SHA-256'
        self.elf = ELFFile(io.BytesIO(self.data))
        self.segs = [(s['p_vaddr'], s['p_filesz'], s['p_offset']) for s in self.elf.iter_segments('PT_LOAD')]
        self.ends = {f['start']: f['end'] for f in fde_extents(self.data)[1] if f['section'] == '.text'}
        self.dyn = {}
        table = self.elf.get_section_by_name('.rela.dyn')
        names = self.elf.get_section(table['sh_link'])
        for r in table.iter_relocations():
            sym = r['r_info_sym']
            self.dyn[r['r_offset']] = names.get_symbol(sym).name if sym else r['r_addend']

    def at(self, va, n):
        off = next(o + va - v for v, z, o in self.segs if v <= va and va + n <= v + z)
        return self.data[off:off + n]

    def reached(self, start, row):
        """Address the field leads to; an import name when it is a GOT slot of one."""
        va = start + row['offset']
        end = va + 4 + struct.unpack('<i', self.at(va, 4))[0]
        if row['kind'] == 22:  # relaxed to an immediate thread-pointer offset
            return f"tls{struct.unpack('<i', self.at(va, 4))[0]:+#x}"
        if row['kind'] in (9, 41, 42):
            end = self.dyn[end]
        return end if isinstance(end, str) else hex(end)


class Object:
    def __init__(self, path):
        self.elf = ELFFile(io.BytesIO(path.read_bytes()))
        self.syms = self.elf.get_section_by_name('.symtab')
        self.relas = {s['sh_info']: list(s.iter_relocations()) for s in self.elf.iter_sections('SHT_RELA')}
        self.places = {}
        for s in self.syms.iter_symbols():
            if s['st_info']['type'] in ('STT_FUNC', 'STT_OBJECT', 'STT_NOTYPE') and s.name:
                self.places.setdefault((s['st_shndx'], s['st_value']), s)

    def rows(self, index, lo, size):
        return sorted((r for r in self.relas.get(index, []) if lo <= r['r_offset'] < lo + size),
                      key=lambda r: r['r_offset'])

    def symbol(self, r):
        """(name, place) a relocation leads to; unnamed constants are called by their section."""
        sym = self.syms.get_symbol(r['r_info_sym'])
        if sym['st_info']['type'] != 'STT_SECTION':
            return sym.name, sym
        index, at = sym['st_shndx'], sym['st_value'] + r['r_addend'] + (4 if r['r_info_type'] in (2, 4, 9) else 0)
        if (index, at) in self.places:
            return self.places[index, at].name, self.places[index, at]
        section = self.elf.get_section(index)
        return f'{section.name}+{at:#x}', {'st_shndx': index, 'st_value': at, 'st_size': section['sh_size'] - at,
                                           'st_info': {'type': 'STT_OBJECT'}}

    def body(self, sym):
        index, lo, size = sym['st_shndx'], sym['st_value'], sym['st_size']
        return self.elf.get_section(index).data()[lo:lo + size], self.rows(index, lo, size)


def functions(deps):
    """Every defined function and constant of the post-ThinLTO probe objects."""
    out = {}
    for path in sorted(deps.glob('*.o')):
        if path.open('rb').read(4) == b'\x7fELF':
            f = Object(path)
            if f.syms is None:
                continue
            for s in f.syms.iter_symbols():
                if s['st_info']['type'] in ('STT_FUNC', 'STT_OBJECT') and s['st_shndx'] != 'SHN_UNDEF':
                    out.setdefault(s.name, (f, s))
            for index, rows in f.relas.items():
                if f.elf.get_section(index).name.startswith('.text'):
                    for r in rows:
                        name, s = f.symbol(r)
                        if s['st_shndx'] != 'SHN_UNDEF' and name.startswith(('.rodata', '.data')):
                            out.setdefault(name, (f, s))
    return out


def fields(f, rows, lo):
    return [{'offset': r['r_offset'] - lo, 'kind': r['r_info_type'], 'addend': r['r_addend'], 'width': 4,
             'to': f.symbol(r)[0], **({'relaxation': 'gottpoff-ie-le'} if r['r_info_type'] == 22 else {})} for r in rows]


def build(directory):
    directory.mkdir(parents=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()), RUSTFLAGS=FLAGS,
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='8')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q',
                    '--manifest-path', str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    defined = functions(directory / 'release/deps')
    found = {}
    for start, pattern in MATCHED:
        name, = [n for n in defined if re.search(pattern, n)]
        f, sym = defined[name]
        body, rows = f.body(sym)
        found[start] = (name, body, fields(f, rows, sym['st_value']))
    return found, defined


def callees(target, defined, doc):
    """Compare every compiled callee and constant with the #115 item its call reaches. None is credited."""
    out = {}
    for w in doc:
        at_copy = f"{w['start']:#x} "
        for row in w['relocations']:
            name, at = row['to'], row['reached']
            if at_copy + name in out or name not in defined or not at.startswith('0x'):
                continue
            f, sym = defined[name]
            body, rows = f.body(sym)
            at = int(at, 16)
            if sym['st_info']['type'] == 'STT_FUNC':
                size = target.ends[at] - at if at in target.ends else None
                same = size == len(body) and compare(body, target.at(at, size), fields(f, rows, sym['st_value']))['relocation_qualified']
                out[at_copy + name] = f"{at:#x} function, compiled {len(body)} B, target {size} B: {'equal outside fields' if same else 'DIFFERS'}"
            else:
                masked = {k for r in rows for k in range(r['r_offset'] - sym['st_value'], r['r_offset'] - sym['st_value'] + 8)}
                want = target.at(at, len(body))
                diff = {k for k in range(len(body)) if k not in masked and body[k] != want[k]}
                verdict = 'equal outside pointers' if not diff else 'DIFFERS'
                if diff and len(body) == 24 and diff <= set(range(8, 16)):
                    verdict = f"source location with the same line and column {struct.unpack('<II', body[16:])}, other path length"
                out[at_copy + name] = f"{at:#x} constant, {len(body)} B: {verdict}"
    return out


def verify(target, doc, bodies):
    assert [w['start'] for w in doc['windows']] == [m[0] for m in MATCHED]
    for w in doc['windows']:
        # Each copy has its own callees, so names and places pair up within one copy.
        forward, backward = {}, {}
        start, end = w['start'], w['end']
        assert target.ends[start] == end, 'extent is not a complete FDE'
        at = w['source']['offset']
        body = bodies[at:at + end - start]
        want = target.at(start, end - start)
        assert sha(body) == w['source']['body_sha256'] and sha(want) == w['target_body_sha256']
        r = compare(body, want, w['relocations'])
        assert r['relocation_qualified'], hex(start)
        for row in w['relocations']:
            reached = target.reached(start, row)
            assert row['reached'] == reached, (hex(start), row, reached)
            assert forward.setdefault(row['to'], reached) == reached, ('one name, two places', row)
            assert backward.setdefault(reached, row['to']) == row['to'] or row['to'] in SHARED, ('one place, two names', row)
        bad = bytearray(body)
        bad[next(i for i in range(len(bad)) if not any(x['offset'] - 3 <= i < x['offset'] + 4 for x in w['relocations']))] ^= 1
        assert not compare(bytes(bad), want, w['relocations'])['relocation_qualified'], 'corruption control'
        print(f"{start:#x} {end - start} B raw-equal {r['raw_equal_bytes']} relocated {r['relocation_bytes']} "
              f"fields {len(w['relocations'])} all destinations resolved")


def main():
    target = Target()
    path, blob = HERE / 'windows.json', HERE / 'bodies.bin'
    if len(sys.argv) == 3:
        found, defined = build(Path(sys.argv[2]))
        if sys.argv[1] == '--build':
            data, rows = b'', []
            for start, _ in MATCHED:
                symbol, body, relocations = found[start]
                end = target.ends[start]
                assert len(body) == end - start, (hex(start), len(body), end - start)
                relocations = [dict(row, reached=target.reached(start, row)) for row in relocations]
                rows.append({'start': start, 'end': end, 'symbol': symbol,
                             'target_body_sha256': sha(target.at(start, end - start)),
                             'source': {'offset': len(data), 'body_sha256': sha(body)}, 'relocations': relocations})
                data += body
            blob.write_bytes(data)
            doc = {'target_sha256': NODE_SHA, 'windows': rows, 'callees': callees(target, defined, rows)}
            path.write_text(json.dumps(doc, indent=1) + '\n')
        doc = json.loads(path.read_text())
        for w in doc['windows']:
            _, body, relocations = found[w['start']]
            assert sha(body) == w['source']['body_sha256'], 'rebuild differs'
            assert relocations == [{k: v for k, v in r.items() if k != 'reached'} for r in w['relocations']]
        assert callees(target, defined, doc['windows']) == doc['callees'], 'callees differ'
        for name, line in doc['callees'].items():
            print(line, name[:130])
    verify(target, json.loads(path.read_text()), blob.read_bytes())


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
