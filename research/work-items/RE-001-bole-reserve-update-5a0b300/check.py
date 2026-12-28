#!/usr/bin/env python3
"""RE-001: compare the BOLE reserve update probe with node #115.

  check.py --build DIR   build harness/ into the fresh directory DIR, write bodies.bin and windows.json
  check.py --rebuild DIR build again into DIR and require the committed bodies and relocations
  check.py               verify the committed bodies, extents and every relocation destination
"""
import hashlib
import io
import json
import os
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
LOCATION = ('l1/src/qtys/mod.rs', 835, 1)
MATCHED = [(0x5a0b300, '6capped6change'), (0x5a0b6e0, '8uncapped6change')]
MISMATCH = (0x2bbf970, '5retry6change')
# GOT slot -> what the compiled symbol must be, and where the target slot leads.
SLOTS = {
    0x64dfaf8: ('__udivti3', 0x63efec0),
    0x64df508: ('memcpy', 'memcpy'),
    0x64e4ea8: ('quantity_alert', 0x4524e40),
}
sha = lambda b: hashlib.sha256(b).hexdigest()


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · BOLE reserve update with and without cap checks: 0x5a0b300 and 0x5a0b6e0', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'ELF VAs, exclusive ends. Question: which source shape gives the three reserve', 'updates that [the earlier comparison](../RE-001-node115-l1-bole-update/) missed', 'by 1 and 7 bytes, and the open sibling 0x5a0b6e0 below 0x5491190?', '', '## Result', '', '| FDE | Bytes | Raw equal | Relocated | Outside fields | Status |', '| --- | ---: | ---: | ---: | ---: | --- |', '| [0x5a0b300,0x5a0b6de) | 990 | 957 | 44 | 946/946 | matched |', '| [0x5a0b6e0,0x5a0b987) | 679 | 652 | 36 | 643/643 | matched |', '| [0x2bbf970,0x2bbfd4c) | 988 | - | - | 14 differ | **not credited** |', '', '[harness](harness/) is independent Rust, rustc 1.95.0, opt-level 3, overflow', 'checks, ThinLTO, no external crates. [check.py](check.py) compares complete', 'FDEs, decodes all 20 relocated fields in the target and requires each one to', 'lead to the same thing as in the build: `__udivti3` through 0x64dfaf8 to', '0x63efec0, `memcpy` through 0x64df508, the quantity report through 0x64e4ea8 to', '0x4524e40, and a Location equal to l1/src/qtys/mod.rs:835:1. The body of the', 'report function is a stand-in and is not compared. Changing one unmasked byte', 'must fail. [offline.log](offline.log) has two builds with identical bodies.', '', '## Observations', '', '* Both take (result, pool by pointer, side flag, direction flag, record pointer,', '  &mut u64, &mut u64 on the stack) and copy 176 bytes into the result on success.', '  The first result word 2 marks failure with a one-byte code at +8.', '* 0x5a0b6e0 never reads its fifth argument. 0x5a0b300 reads only its byte +10.', '* The side flag picks 32-byte records at +64 or +96. The index is their last word.', '* Conversion is value * 10^14 / index, rounded up when the two flags differ.', '  With the direction flag set and the result at least the held value, the held', '  value is used and the amount is recomputed as held * index / 10^14.', '* 0x5a0b6e0 returns the arithmetic code itself: 2 zero input with nonzero', '  output, 3 quotient above u64, 5 subtraction underflow, 6 zero index.', '  0x5a0b300 maps all of those to 12, a cap failure to 3 and the +24 word', '  running short to 2.', '* The cap checks load both limits before the first multiplication, compare the', '  side total first and skip only the second comparison when byte +10 is set.', '', '## Inferences', '', '* The +24 word is cash, the flags are borrow and reduce, the limits are a pool', '  cap and a user cap. These names follow the earlier BOLE packets.', '* What the earlier probe missed: the +24 update sits in its own helper without', '  an inline attribute, which keeps the address of the word live in both arms,', '  and the limits are read before the conversion.', '* 0x2bbf970 is the capped source again as a private function: it does not return', '  the result pointer, and LLVM argument promotion passes byte +10 by value. The', '  build has the right length and every instruction, but swaps the spill slots', '  RSP+0x10 and RSP+0x18 (14 bytes). About 3,000 variants of the arithmetic,', '  the helpers and the callers left that swap unchanged, so no credit is taken.', '', '## Unknowns', '', 'Source names, real field types, the rest of the 176-byte record, the meaning of', 'the unread argument, the callers, and unwind data, which is not compared.', 'Field order is fixed with repr(C) in the probe; the original may differ.', '', '## Replay', '', 'From the repository root, with fresh directories. Static comparison only; no', 'built program or node is run. Needs Python 3.12 and pyelftools 0.33.', '', '```sh', 'python3 -B research/work-items/RE-001-bole-reserve-update-5a0b300/check.py', 'python3 -B research/work-items/RE-001-bole-reserve-update-5a0b300/check.py --rebuild work/bole-reserve', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['37885bac1f19abf0a80ff0f1bda5f27ad6db290666ded86a35e516383351d0ee  README.md', '9bfb84d80399a9134aea6725956f5d1a6dda8b29f5d7e637ff113c719140efe7  bodies.bin', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'd4bb5b6e9defb18f9827bbf98a312b224ab9ca11228ae77f1d69ff8b45389347  harness/Cargo.lock', '949c34c9fd3620abfaec70a0dc617f54c77bdeeda0b9245625f931ad4c1cce8a  harness/Cargo.toml', '80194cf777e288fb8b299c5e0e999fb764aa7387ffa80f2b02c6549706a4820b  harness/bin/Cargo.toml', 'bf9b34a0a6d71963925c7d60e7db7158e739e43f6697b952802cc7a51aace355  harness/bin/src/main.rs', 'e6e96065cc27bc7e818522dc705a53ed7fec827868b327ccbd9423a6f15957f0  harness/l1/Cargo.toml', '802b244cf60bf0921464b686c94bb70f165a9da7ca149fa2ee8881105c695498  harness/l1/src/capped.rs', 'cc4c61f98b055de1da9fe402eeb87dcf7a6a723e0a977dbf51a6037ff97039aa  harness/l1/src/lib.rs', '6fc3dd8fea227c7f7982bac0c6895d497c0d42a1aca926a8d1bdcd109d55cddd  harness/l1/src/pool.rs', '1b67c01126de286f6b1fac2cc1fa9112d8a2a0f8f6ebcc9556363b7ac88fdea9  harness/l1/src/qtys/Cargo.toml', '96285a25c49fac50918636eb27ec18e100f0a2d79673f47e39d5870a7cbb4bcf  harness/l1/src/qtys/mod.rs', '13cd98069731304f8ea49b6c52063d2ba9c3702e952ab8ab0507dbed10af2e87  harness/l1/src/retry.rs', 'c6f3dcf4e61b6d890ce043c8cc36f938d8b1ead60a534e617d7a25868e7987e1  harness/l1/src/uncapped.rs', 'd28a156702d7bfcf040c35c97a3d65cb391d974909a117bd9e11f3f9fbedf803  offline.log', 'fcd6d1115a7d013b03a94e04d3c0a6dc7d651ffe12d3cc63605bd27604650bb5  windows.json']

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

    def location(self, va):
        text = self.dyn[va]
        size, line, col = struct.unpack('<QII', self.at(va + 8, 16))
        return self.at(text, size).rstrip(b'\0').decode(), line, col


class Object:
    def __init__(self, path):
        self.elf = ELFFile(io.BytesIO(path.read_bytes()))
        self.syms = self.elf.get_section_by_name('.symtab')
        self.relas = {s['sh_info']: list(s.iter_relocations()) for s in self.elf.iter_sections('SHT_RELA')}

    def location(self, sym, addend):
        """Path, line and column of the Location at sym + addend."""
        index = sym['st_shndx']
        at = sym['st_value'] + addend
        size, line, col = struct.unpack_from('<QII', self.elf.get_section(index).data(), at + 8)
        ref = next(r for r in self.relas[index] if r['r_offset'] == at)
        text = self.syms.get_symbol(ref['r_info_sym'])
        start = text['st_value'] + ref['r_addend']
        data = self.elf.get_section(text['st_shndx']).data()
        return [data[start:start + size].rstrip(b'\0').decode(), line, col]


def objects(deps):
    """STT_FUNC bodies with named relocations from the retained post-ThinLTO objects."""
    files = [Object(p) for p in sorted(deps.glob('hl_rv_bin-*.o'))]
    files = [f for f in files if f.syms is not None]
    defined = {s.name: (f, s) for f in files for s in f.syms.iter_symbols()
               if s.name and s['st_info']['bind'] != 'STB_LOCAL' and s['st_shndx'] != 'SHN_UNDEF'}

    def name(f, sym, addend):
        """Function or import name, or the Location stored at referenced private data."""
        if sym['st_info']['type'] != 'STT_SECTION' and 'anon' not in sym.name:
            return sym.name
        if sym['st_shndx'] == 'SHN_UNDEF':
            f, sym = defined[sym.name]
        return f.location(sym, addend + 4)

    out = []
    for f in files:
        for sym in f.syms.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not any(k in sym.name for _, k in [*MATCHED, MISMATCH]):
                continue
            index, lo, size = sym['st_shndx'], sym['st_value'], sym['st_size']
            rows = [{'offset': r['r_offset'] - lo, 'kind': r['r_info_type'], 'addend': r['r_addend'], 'width': 4,
                     'to': name(f, f.syms.get_symbol(r['r_info_sym']), r['r_addend'])}
                    for r in f.relas.get(index, []) if lo <= r['r_offset'] < lo + size]
            body = f.elf.get_section(index).data()[lo:lo + size]
            out.append((sym.name, body, sorted(rows, key=lambda r: r['offset'])))
    return out


def build(directory):
    directory.mkdir(parents=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()), RUSTFLAGS='-C save-temps',
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--target', 'x86_64-unknown-linux-gnu', '--offline',
                    '--locked', '--manifest-path', str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    functions = objects(directory / 'x86_64-unknown-linux-gnu/release/deps')
    found = {}
    for start, key in [*MATCHED, MISMATCH]:
        hits = [f for f in functions if key in f[0]]
        assert len(hits) == 1, (key, len(hits))
        found[start] = hits[0]
    return found


def destinations(target, start, body, rows):
    """Every relocated field must lead to the same named thing in both images."""
    for r in rows:
        assert r['addend'] == -4, r
        va = start + r['offset']
        reached = va + 4 + struct.unpack('<i', target.at(va, 4))[0]
        if isinstance(r['to'], list):
            assert tuple(r['to']) == LOCATION == target.location(reached), (hex(va), r['to'])
        else:
            symbol, leads = SLOTS[reached]
            assert symbol in r['to'] and target.dyn[reached] == leads, (hex(va), r['to'], hex(reached))


def verify(target, doc, bodies):
    for w in doc['windows']:
        start, end = w['start'], w['end']
        assert target.ends[start] == end, 'extent is not a complete FDE'
        at = w['source']['offset']
        body = bodies[at:at + end - start]
        want = target.at(start, end - start)
        assert sha(body) == w['source']['body_sha256'] and sha(want) == w['target_body_sha256']
        r = compare(body, want, w['relocations'])
        assert r['relocation_qualified'], hex(start)
        destinations(target, start, body, w['relocations'])
        bad = bytearray(body)
        bad[next(i for i in range(len(bad)) if not any(x['offset'] <= i < x['offset'] + 4 for x in w['relocations']))] ^= 1
        assert not compare(bytes(bad), want, w['relocations'])['relocation_qualified'], 'corruption control'
        print(f"{start:#x} {end - start} B raw-equal {r['raw_equal_bytes']} relocated {r['relocation_bytes']} "
              f"fields {len(w['relocations'])} all destinations resolved")


def main():
    target = Target()
    path, blob = HERE / 'windows.json', HERE / 'bodies.bin'
    if len(sys.argv) == 3:
        found = build(Path(sys.argv[2]))
        if sys.argv[1] == '--build':
            data, rows = b'', []
            for start, _ in MATCHED:
                symbol, body, relocations = found[start]
                rows.append({'start': start, 'end': target.ends[start], 'symbol': symbol,
                             'target_body_sha256': sha(target.at(start, target.ends[start] - start)),
                             'source': {'offset': len(data), 'body_sha256': sha(body)}, 'relocations': relocations})
                data += body
            blob.write_bytes(data)
            path.write_text(json.dumps({'target_sha256': NODE_SHA, 'windows': rows}, indent=1) + '\n')
        for w in json.loads(path.read_text())['windows']:
            _, body, relocations = found[w['start']]
            assert sha(body) == w['source']['body_sha256'] and relocations == w['relocations'], 'rebuild differs'
        start = MISMATCH[0]
        _, body, relocations = found[start]
        want = target.at(start, target.ends[start] - start)
        r = compare(body, want, relocations)
        print(f"{start:#x} not credited: compiled {len(body)} B target {len(want)} B, "
              f"{len(r['non_relocation_difference_offsets'])} differing bytes outside relocations")
    verify(target, json.loads(path.read_text()), blob.read_bytes())


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
