#!/usr/bin/env python3
"""RE-001: compare the hash signature tracker probe with node #115.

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
# Compiled function -> (target start, its three callees that differ between the twins).
MATCHED = [
    (0x5afa7f0, '5First', {'conflicts': 0x57c9430, 'vote': 0x537b870, 'prune': 0x5376540}),
    (0x5afadd0, '6Second', {'conflicts': 0x57c96c0, 'vote': 0x537aa60, 'prune': 0x5376f80}),
]
ALERTS = (10, 11)
# Direct calls: compiled function -> target function.
CALLS = {'Result': 0x5b1b250, 'insert': 0x4dbe1e0, 'Quorum': 0x5b18960, '_Unwind_Resume': 0x63f0a50}
# GOT slots: compiled import -> (slot, what the slot holds).
SLOTS = {
    'is_known': (0x64e6470, 0x3c3a3f0), 'signer': (0x64e4f18, 0x3c3d240), 'recover': (0x64e6478, 0x36ca5b0),
    'alert': (0x64e4ea8, 0x4524e40), 'memcmp': (0x64dfb50, 'memcmp'), 'sdallocx': (0x64df4a0, 0x635de30),
    'Once4call': (0x64df9f0, 0x5c87d50), 'panic_in_cleanup': (0x64df4c0, 0x1680cab),
}
# Data: the lazy static, and the vtable and Location that std passes to Once::call.
FLAG, VTABLE, STD_LOCATION = 0x64f01c0, 0x63fe250, 0x63fe278
FILE = 'l1/src/abci/hash_signature_tracker.rs'
# Call site in harness/bin/src/tracker.rs -> call site in the target's file.
SITES = {'self.conflicts': (107, 28), 'quorum.hash': (123, 32), 'insert(': (174, 42), 'self.prune': (184, 22)}
sha = lambda b: hashlib.sha256(b).hexdigest()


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
        self.funcs = {(s['st_shndx'], s['st_value']): s.name for s in self.syms.iter_symbols()
                      if s['st_info']['type'] in ('STT_FUNC', 'STT_OBJECT')}

    def text(self, index, at):
        """The string that the pointer at index:at refers to, with the length stored after it."""
        size = struct.unpack_from('<Q', self.elf.get_section(index).data(), at + 8)[0]
        ref = next(r for r in self.relas[index] if r['r_offset'] == at)
        sym = self.syms.get_symbol(ref['r_info_sym'])
        start = sym['st_value'] + ref['r_addend']
        return self.elf.get_section(sym['st_shndx']).data()[start:start + size].rstrip(b'\0').decode()

    def name(self, r):
        """What a relocated field refers to: a symbol, a Location or a vtable."""
        sym = self.syms.get_symbol(r['r_info_sym'])
        index, at = sym['st_shndx'], sym['st_value'] + r['r_addend'] + 4
        if index == 'SHN_UNDEF':
            return sym.name
        if 'FLAG' in (base := self.funcs.get((index, sym['st_value']), '')):
            return [base, at - sym['st_value']]
        if (index, at) in self.funcs:
            return self.funcs[index, at]
        data = self.elf.get_section(index).data()
        if len(data) == 24:
            return [self.text(index, at), *struct.unpack_from('<II', data, at + 16)]
        refs = [self.syms.get_symbol(x['r_info_sym']) for x in self.relas[index]]
        return ['vtable', *struct.unpack_from('<QQ', data, at + 8), len(refs)]


def functions(deps):
    """The two add bodies with named relocations from the post-ThinLTO object."""
    out = {}
    for path in sorted(deps.glob('hl_rv_tracker-*.o')):
        if path.open('rb').read(4) != b'\x7fELF':
            continue
        f = Object(path)
        for sym in f.syms.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or '7tracker16Tracker$LT$K$GT$3add17h' not in sym.name:
                continue
            index, lo, size = sym['st_shndx'], sym['st_value'], sym['st_size']
            rows = [{'offset': r['r_offset'] - lo, 'kind': r['r_info_type'], 'addend': r['r_addend'], 'width': 4,
                     'to': f.name(r)} for r in f.relas.get(index, []) if lo <= r['r_offset'] < lo + size]
            body = f.elf.get_section(index).data()[lo:lo + size]
            out[alert_id(body)] = (sym.name, body, sorted(rows, key=lambda r: r['offset']))
    return out


def alert_id(body):
    """The constant both alert calls pass in EDI. It is the only difference between the twins."""
    ids = {n for n in ALERTS if body.count(b'\xbf' + struct.pack('<I', n)) == 2}
    assert len(ids) == 1, ids
    return ids.pop()


def build(directory):
    directory.mkdir(parents=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()), RUSTFLAGS='-C save-temps',
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--target', 'x86_64-unknown-linux-gnu', '--offline',
                    '--locked', '--manifest-path', str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    found = functions(directory / 'x86_64-unknown-linux-gnu/release/deps')
    assert sorted(found) == list(ALERTS), found.keys()
    return {start: found[n] for (start, _, _), n in zip(MATCHED, ALERTS)}


def site(line):
    """Which of the four annotated calls a source line of the probe belongs to."""
    text = (HERE / 'harness/bin/src/tracker.rs').read_text(encoding="utf-8").split('\n')
    code = text[line - 1].strip()
    # Both alerts are the only statement of an if block, so the condition above names them.
    return next(k for k in SITES if k in (text[line - 2] if code.startswith('alert(') else code))


def destinations(target, start, body, rows):
    """Every relocated field must lead to the same named thing in both images."""
    twin = next(m[2] for m in MATCHED if m[0] == start)
    sites = []
    for r in rows:
        va, to = start + r['offset'], r['to']
        reached = va + 4 + struct.unpack('<i', target.at(va, 4))[0]
        if isinstance(to, str):
            slot = next((v for k, v in SLOTS.items() if k in to), None)
            if slot:
                assert reached == slot[0] and target.dyn[reached] == slot[1], (hex(va), to, hex(reached))
            else:
                want = [v for k, v in {**twin, **CALLS}.items() if k in to]
                assert want == [reached], (hex(va), to, hex(reached))
        elif 'FLAG' in to[0]:
            assert reached == FLAG + to[1], (hex(va), to, hex(reached))
        elif to[0] == 'vtable':
            assert reached == VTABLE and struct.unpack('<QQ', target.at(VTABLE + 8, 16)) == tuple(to[1:3]), hex(va)
        elif to[0].endswith('tracker.rs'):
            name = site(to[1])
            assert target.location(reached) == (FILE, *SITES[name]), (hex(va), to, target.location(reached))
            sites.append(name)
        else:
            assert reached == STD_LOCATION and target.location(reached) == tuple(to), (hex(va), to)
    assert sorted(sites) == sorted(SITES), sites


def verify(target, doc, bodies):
    assert [w['start'] for w in doc['windows']] == [m[0] for m in MATCHED]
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
        other = next(m[0] for m in MATCHED if m[0] != start)
        assert not compare(body, target.at(other, end - start), w['relocations'])['relocation_qualified'], 'twin control'
        print(f"{start:#x} {end - start} B raw-equal {r['raw_equal_bytes']} relocated {r['relocation_bytes']} "
              f"fields {len(w['relocations'])} all destinations resolved")


def main():
    target = Target()
    path, blob = HERE / 'windows.json', HERE / 'bodies.bin'
    if len(sys.argv) == 3:
        found = build(Path(sys.argv[2]))
        if sys.argv[1] == '--build':
            data, rows = b'', []
            for start, _, _ in MATCHED:
                symbol, body, relocations = found[start]
                rows.append({'start': start, 'end': target.ends[start], 'symbol': symbol,
                             'target_body_sha256': sha(target.at(start, target.ends[start] - start)),
                             'source': {'offset': len(data), 'body_sha256': sha(body)}, 'relocations': relocations})
                data += body
            blob.write_bytes(data)
            path.write_text(json.dumps({'target_sha256': NODE_SHA, 'windows': rows}, indent=1) + '\n', encoding="utf-8")
        for w in json.loads(path.read_text(encoding="utf-8"))['windows']:
            _, body, relocations = found[w['start']]
            assert sha(body) == w['source']['body_sha256'] and relocations == w['relocations'], 'rebuild differs'
    verify(target, json.loads(path.read_text(encoding="utf-8")), blob.read_bytes())


if __name__ == '__main__':
    main()
