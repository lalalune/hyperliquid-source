#!/usr/bin/env python3
"""RE-001: compare the deposit vote function of the signature tracker with #115.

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
MATCHED = [(0x368d380, r'^a368d380$')]
# Matched before by RE-011-i3917-bridge-signature-trackers. The same source must still give it.
CONTROL = (0x368acd0, r'^a368acd0$')
FLAGS = '-C save-temps -C symbol-mangling-version=v0'
# Several names may lead to one place only for these (bodies LLVM or rustc merged in #115).
SHARED = ()
sha = lambda b: hashlib.sha256(b).hexdigest()


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · Vote on a bridge deposit: 0x368d380', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.', "Question: which source form of the signature tracker's `add` gives the instance with two signer kinds and two payload sizes?", '', '## Result', '', '| FDE | Bytes | Raw equal | Outside 37 fields | Status |', '| --- | ---: | ---: | ---: | --- |', '| [0x368d380,0x368e2dd) | 3,933 | 3,806 | 3,785/3,785 | matched |', '', '[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, default codegen units, no', 'registry dependency, no LLVM option. [check.py](check.py) compares the complete FDE, resolves every field, requires one name', 'per place and one place per name, and that changing one unmasked byte fails. The same generic source also gives the sibling', '0x368acd0 (3,316 B, matched before by RE-011-i3917-bridge-signature-trackers); each build checks that as a control. It is not', 'credited here. [test_packet.py](test_packet.py) repeats the checks on the committed body. [offline.log](offline.log) has two', 'builds with empty cargo homes and equal output.', '', '**No callee is credited.** windows.json lists each compiled callee against the function its call reaches. The map entry,', 'insert, iterator and quorum functions are stand-ins and differ.', '', '## Observations', '', '* Own panic location l1/src/raw_signature_tracker.rs:231:9, as in the other instances (component l1-shared).', '* The key is 64 bytes, the voted value 32 bytes with alignment 8, and the vote carries no signature. Signers are an optional', '  32-byte key and an optional 20-byte key.', '* A 32-byte signer must be in the map of the current epoch; a 20-byte signer must be in the ordered set.', '* The current signer is held as a tag, bytes 0..20 and bytes 20..32. The tag is stored before the two parts.', '', '## Inferences', '', '* The votes are for bridge deposits. Names are ours.', '', '## What the match depends on', '', '* `add_all` takes the two-option signer struct itself. Earlier probes took a trait with an `all()` method (packets RE-011', '  above and RE-010-node115-hash-signature-tracker-add-537aa60). Then rustc cannot inline `Chain::next` into the generic loop.', '  LLVM simplifies `next` alone first and copies 32 bytes from offset 1 of the item, so the item is never split at byte 20.', '* The signer kinds are `Copy`. With `Clone` alone the loop variable is copied once more and the tag is stored last: 48 bytes.', '* The sibling instance must stay in the build. It is a second user of the shared map code and decides what is inlined.', '', '## Limits', '', 'Unwind data is not compared. The twins 0x537aa60 and 0x537b870 (3,591 B) do not match yet: the same source gives the right', 'length, and 65 bytes differ, all in the block that builds the result, where the digest is copied at another point.', '', '## Replay', '', 'From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs', 'pyelftools 0.33.', '', '```sh', 'python3 -B research/work-items/RE-001-i3914-deposit-vote-add-368d380/check.py', 'python3 -B research/work-items/RE-001-i3914-deposit-vote-add-368d380/check.py --rebuild work/dva', 'python3 -B -m unittest research/work-items/RE-001-i3914-deposit-vote-add-368d380/test_packet.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['f3da17479eacf0b1ca9dc5c81df8ffca6c1bd4c75f42328347e1dfc9cceba4db  bodies.bin', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '0a33ab5f58740ec455fe7dcb84883747823ef53c8d9bb1ac15cc4b8b57cf8936  harness/base/Cargo.toml', '1ed99a69952399c1e1d9d88c31eb06cb9b7c01156fe509874271b1ba2e84b3f9  harness/base/src/lib.rs', '6c318cd42338282eee1c532dc6639ef92f72f59227353048f018b6029ecd6248  harness/Cargo.lock', '6c84f06e436016a079b6cee763860096b9c913c7e11afd6bb6223360fecfe5d6  harness/Cargo.toml', '62296180edf1323ac0758f558609ef9db1753099739d4430b4b498b654d00d28  harness/src/main.rs', 'd2aad62e1f0720bcd0d2b3a8f27fbe09e1cee066181192723e7aa53f80fffe42  offline.log', '1926ce439ba31f6d5d801c60218864b7421015bbc71570fcf73b23ce3e5af6d4  README.md', '5b9b3b4077e3483e8ca201606ca8cc3397037f1c68421d9c2322671bfec094b4  test_packet.py', 'e72822e7f5dde1a9098808e4a4623014d9b3ed5dd1d115405a14c7916086211c  windows.json']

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
             'to': f.symbol(r)[0]} for r in rows]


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
    start, pattern = CONTROL
    f, sym = defined[next(n for n in defined if re.search(pattern, n))]
    body, rows = f.body(sym)
    target = Target()
    size = target.ends[start] - start
    assert len(body) == size and compare(body, target.at(start, size), fields(f, rows, sym['st_value']))[
        'relocation_qualified'], 'the source no longer gives the sibling instance'
    print(f'control {start:#x} {size} B from the same source: equal outside fields')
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
        bad[next(i for i in range(len(bad)) if not any(x['offset'] <= i < x['offset'] + 4 for x in w['relocations']))] ^= 1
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
