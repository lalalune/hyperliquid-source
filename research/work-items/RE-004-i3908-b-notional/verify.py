"""Uncredited #115 upper notional comparison. Only Rust compilation and ELF reads."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records, sections

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BUILD = ROOT / 'work/assets-b-notional'
CAP = HERE.parent / 'RE-004-node115-perp-notional-cap'
VA = 0x5b00f70
SIZE = 223
LITERALS = ((0xa2, 16), (0xaa, 16), (0xbe, 8))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.sections = {s['name']: s for s in sections(self.data)}

    def read(self, address, size, name='.text'):
        s = self.sections[name]
        index = address - s['address']
        require(0 <= index and index + size <= s['size'], 'outside ' + name)
        pos = s['offset'] + index
        return self.data[pos:pos + size]

    def relocations(self, name):
        s = self.sections[name]
        return struct.iter_unpack('<QQq', self.read(s['address'], s['size'], name))

    def references(self, va):
        def rip(offset):
            return va + offset + 4 + struct.unpack('<i', self.read(va + offset, 4))[0]

        slot = rip(0x78)
        helper, = (value for loc, kind, value in self.relocations('.rela.dyn')
                   if loc == slot and kind == 8)
        literals = [dict(offset=o, address=rip(o), value=self.read(rip(o), n, '.rodata').hex())
                    for o, n in LITERALS]
        return dict(start=va, got=slot, helper=helper, literals=literals)


def rebuild():
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--target-dir', str(BUILD), '--', '-C', 'link-arg=-Wl,--emit-relocs']
    subprocess.run(cmd, cwd=HERE, check=True)
    binary = BUILD / 'release/assets-nt'
    image = Image(binary)
    symbols = subprocess.check_output(['readelf', '-Ws', binary], text=True).splitlines()
    symbol, = (line.split() for line in symbols if line.split()[-1:] == ['upper_notional'])
    va = int(symbol[1], 16)
    require(symbol[3] == 'FUNC' and int(symbol[2]) == SIZE, 'wrong body size')
    refs = image.references(va)
    cap, = (line.split() for line in symbols if '12notional_cap17h' in line)
    require(int(cap[1], 16) == refs['helper'] and int(cap[2]) == 545, 'wrong GOT target')
    relocations = sorted((addr - va, info & 0xffffffff, addend)
                         for addr, info, addend in image.relocations('.rela.text')
                         if va <= addr < va + SIZE)
    require(relocations == [(120, 9, -4), (162, 2, -4), (170, 2, -4), (190, 2, -4)],
            'unexpected linked relocations')
    return image.read(va, SIZE), image.read(refs['helper'], 545), refs


def compare(left, right, offsets):
    require(len(left) == len(right), 'extent mismatch')
    differences = [i for i, (a, b) in enumerate(zip(left, right)) if a != b]
    allowed = {i for off in offsets for i in range(off, off + 4)}
    require(not set(differences) - allowed, 'non-relocation difference')
    return dict(raw_equal=len(left) - len(differences), differences=differences,
                source_sha256=digest(left), target_sha256=digest(right))


def measure(source, helper, refs):
    image = Image(NODE)
    require(digest(image.data) == SHA, 'wrong node')
    _, frames = eh_frame_records(image.data)
    fde, = (r for r in frames if r['start'] == VA)
    require(fde['end'] == VA + SIZE and len(source) == SIZE, 'bad FDE')
    sites = [0x517ad1b, 0x517be0b]
    for site in sites:
        opcode, rel = struct.unpack('<Bi', image.read(site, 5))
        require(opcode == 232 and site + 5 + rel == VA, 'wrong caller')
    for offset, dest in [(0x78, refs['got'])] + [(r['offset'], r['address']) for r in refs['literals']]:
        rel, = struct.unpack_from('<i', source, offset)
        require(refs['start'] + offset + 4 + rel == dest, 'linked destination changed')
    found = image.references(VA)
    require(found['helper'] == 0x3d19870 and found['got'] == 0x64e4e88, 'wrong cap binding')
    for a, b in zip(found['literals'], refs['literals'], strict=True):
        require(a['offset'] == b['offset'] and a['value'] == b['value'], 'literal differs')
    prior = json.loads((CAP / 'windows.json').read_text(encoding="utf-8"))
    target_cap = image.read(found['helper'], 545)
    require(digest(target_cap) == prior['windows'][0]['target_body_sha256'], 'cap hash')
    cap_offsets = [r['offset'] for r in prior['relocations'][0]]
    return dict(target_sha256=SHA, fde=fde, callers=sites, target_refs=found, source_refs=refs,
                body=compare(source, image.read(VA, SIZE), [120, 162, 170, 190]),
                cap=compare(helper, target_cap, cap_offsets), credited=False,
                unresolved=['cap allow-list predicate', 'cap table resolution', 'cap panic Location'])


def verify(live=False):
    records = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    source = (HERE / 'body.bin').read_bytes()
    helper = (HERE / 'cap.bin').read_bytes()
    refs = records['source_refs']
    if live:
        live_body, live_cap, live_refs = rebuild()
        # Link addresses can vary with the absolute source path. Always resolve
        # references again, including the GOT slot, before comparing code.
        measure(live_body, live_cap, live_refs)
        compare(source, live_body, [120, 162, 170, 190])
        prior = json.loads((CAP / 'windows.json').read_text(encoding="utf-8"))
        compare(helper, live_cap, [r['offset'] for r in prior['relocations'][0]])
    require(measure(source, helper, refs) == records, 'record mismatch')
    print(HERE.name, SHA, 'raw', records['body']['raw_equal'], '/ 223, 40 literal bytes equal')
    print('Uncredited. Unresolved:', ', '.join(records['unresolved']))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    verify(parser.parse_args().rebuild)
