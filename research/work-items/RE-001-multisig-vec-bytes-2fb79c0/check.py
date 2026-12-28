#!/usr/bin/env python3
"""RE-001: compare the MultiSigVecData reader over a byte string with node #115.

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
MATCHED = [(0x2fb79c0, r'MultiSigVecData.*9visit_seqINt.*5value15SeqDeserializer')]
FLAGS = '-C save-temps -C symbol-mangling-version=v0'
# Several names may lead to one place only for these (bodies LLVM or rustc merged in #115).
SHARED = ()
sha = lambda b: hashlib.sha256(b).hexdigest()


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · MultiSigVecData read from a byte string: 0x2fb79c0', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'ELF VAs, exclusive ends. Question: why did the sequence form of the `MultiSigVecData` reader', 'come out at 1,113 B in RE-008-alt-state-type-decoders, against 1,149 B in the node?', '', '## Result', '', '| FDE | Bytes | Raw equal | Outside 25 fields | Status |', '| --- | ---: | ---: | ---: | --- |', '| [0x2fb79c0,0x2fb7e3d) | 1,149 | 1,051 | 1,049/1,049 | matched |', '', "This is serde's derived `visit_seq` for `SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>`.", 'It runs when the record arrives as a message-pack byte string. Its only caller, 0x31fe860, is the', "record's own reader, already matched in RE-008-alt-state-type-decoders. The owners table had", 'this function as `MultiSigVecData (split)`, type unsettled; its caller and body settle it.', '', '[harness](harness/) is Rust, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 32 codegen', 'units, crates.io dependencies vendored in this repository. [check.py](check.py) compares the', 'complete FDE. It requires that each compiled name leads to one #115 address and each address to', 'one name, and that changing one unmasked byte fails. [offline.log](offline.log) has two builds.', '', 'Every callee compiled here also equals the function its call reaches, outside fields:', '0x3b6b000, 0x2f7fe90, 0x421a320, 0x4525390, 0x422f9b0, 0x3ee9ac0. They are registered elsewhere and not credited.', '', '## Observations', '', '* Record layout, 0x78 bytes: signatures 0, bytes 0x18, chain id 0x30, user 0x50, outer signer', '  0x64. The elements are read in the order chain id, user, signatures, outer signer, bytes.', '* 0x2fb79dc calls `next_element` 0x3b6b000 for the 256-bit chain id. The other four elements', '  are read inline. The `Signature` reader 0x2f8ddd0 calls the same function twice.', '* The iterator is read again from memory after every call.', '', '## What was wrong before', '', "* The earlier harness has its own 256-bit type. The node's 0x3b6b000 is `primitive_types::U256`", '  read by impl-serde, as RE-001-node115-foundation-signature-visit-seq found for `Signature`.', '  With the local type the first element is read inline.', '* With few codegen units the compiler sees 0x3b6b000 together with its caller, proves that it keeps no', '  pointer, and holds the iterator in registers: 1,107 B with 8 units. With 32, 64 and 128 units the', "  body is the node's. In the node the crate is much larger, so the two are apart anyway.", '', '## Limits', '', 'Field names come from the serde names in the binary. `User`, `Address` and `UnvalidatedVec` are', 'newtypes named in the binary; more wrappers would give the same code. The panic location', '0x6473f88 has the same line and column but another source path. Unwind data is not compared.', '', '## Replay', '', 'From the repository root, with fresh directories. Static comparison only; no built program or', 'node is run. Needs pyelftools 0.33.', '', '```sh', 'python3 -B research/work-items/RE-001-multisig-vec-bytes-2fb79c0/check.py', 'python3 -B research/work-items/RE-001-multisig-vec-bytes-2fb79c0/check.py --rebuild work/msv', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['f9eb9ba9ed5cdc8960ba4943b6449de0725828a3f74c2d1e8b4af312cfc48357  bodies.bin', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '7a0e294da0ac9a505179ebe1291cc05fc5e805f2f777e39e1e3f242d238a3a2a  harness/Cargo.lock', '063b18025e47d4a8055a491d73cedf5b6101eb9c6fe5b101989167f0e42b95d5  harness/Cargo.toml', '64962c8f68e53c9a2fe15753ea4806d32b8e8fe5930a7db295605134369fa017  harness/src/main.rs', '041998aebff94e1662b3ea3e0fd2b8121a2f09c34dc6ce60a4696070ea9bcdca  offline.log', 'b59c4dead4732bcb5f5342d8748ffbb00ef337c4588edc72c6433a81956fe81d  README.md', '62f038b6216a490674dd838b77396349e36c36cfba059897756a9badbe1414d5  windows.json']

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
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')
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
        for row in w['relocations']:
            name, at = row['to'], row['reached']
            if name in out or name not in defined or not at.startswith('0x'):
                continue
            f, sym = defined[name]
            body, rows = f.body(sym)
            at = int(at, 16)
            if sym['st_info']['type'] == 'STT_FUNC':
                size = target.ends[at] - at if at in target.ends else None
                same = size == len(body) and compare(body, target.at(at, size), fields(f, rows, sym['st_value']))['relocation_qualified']
                out[name] = f"{at:#x} function, compiled {len(body)} B, target {size} B: {'equal outside fields' if same else 'DIFFERS'}"
            else:
                masked = {k for r in rows for k in range(r['r_offset'] - sym['st_value'], r['r_offset'] - sym['st_value'] + 8)}
                want = target.at(at, len(body))
                diff = {k for k in range(len(body)) if k not in masked and body[k] != want[k]}
                verdict = 'equal outside pointers' if not diff else 'DIFFERS'
                if diff and len(body) == 24 and diff <= set(range(8, 16)):
                    verdict = f"source location with the same line and column {struct.unpack('<II', body[16:])}, other path length"
                out[name] = f"{at:#x} constant, {len(body)} B: {verdict}"
    return out


def verify(target, doc, bodies):
    assert [w['start'] for w in doc['windows']] == [m[0] for m in MATCHED]
    forward, backward = {}, {}
    for w in doc['windows']:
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
            print(line, name[:110])
    verify(target, json.loads(path.read_text()), blob.read_bytes())


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
