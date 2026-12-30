"""RE-004 #3913. Retain the unmatched two-lane daily window, without registration."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
START = 0x3674670
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SITES = [0x94, 0x194, 0x19d, 0x1b9, 0x1bf, 0x237, 0x2d8, 0x2f1, 0x361,
         0x367, 0x384, 0x38a, 0x3b3, 0x3ba, 0x3c5]
REFERENTS = {
    0x64e0aa0: 'NaiveDate::add_days',
    0x6493948: 'overflow Location',
    0x64e4ea8: 'report_overflow',
    0x4551c20: 'VecDeque::binary_search_by',
    0x465a95: 'date failure message',
    0x63fc148: 'date Location',
    0x64df770: 'expect_failed',
}


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(b):
    return hashlib.sha256(b).hexdigest()


def check(ok, message):
    if not ok:
        raise ValueError(message)


def extract(path):
    from elftools.elf.elffile import ELFFile
    with path.open('rb') as f:
        elf = ELFFile(f)
        section = elf.get_section_by_name('.text.daily_sum')
        if section is None:
            return None
        symbol = elf.get_section_by_name('.symtab').get_symbol_by_name('daily_sum')[0]
        check(symbol['st_size'] == section['sh_size'] and symbol['st_info']['type'] == 'STT_FUNC',
              'function size')
        fields = [(r['r_offset'], r['r_info_type'], r['r_addend']) for r in
                  elf.get_section_by_name('.rela.text.daily_sum').iter_relocations()]
        return section.data(), fields


def build():
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS='-C save-temps')
        subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release',
                        '-j', '5'], cwd=HERE, env=env, check=True)
        objects = Path(tmp, 'release/deps').glob('fees_daily.fees_daily*.rcgu.o')
        (candidate,) = [result for obj in objects if (result := extract(obj))]
        return candidate


def analyze(body, fields):
    from elftools.elf.elffile import ELFFile
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
        check(digest(f.read()) == SHA, 'target')
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        hdr = elf.get_section_by_name('.eh_frame_hdr')
        frame = elf.get_section_by_name('.eh_frame')
        h = hdr.data()
        record, = [p + hdr['sh_addr'] - frame['sh_addr']
                   for a,p in struct.iter_unpack('<ii', h[12:12+8*struct.unpack_from('<I',h,8)[0]])
                   if a + hdr['sh_addr'] == START]
        delta, size = struct.unpack_from('<iI', frame.data(), record+8)
        check(frame['sh_addr']+record+8+delta == START and size == 969, 'FDE')
        pos = START - text['sh_addr']
        native = text.data()[pos:pos+size]
        got = {addr: val for addr, info, val in
               struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
               if info == 8 and addr in REFERENTS}
    check(got == {0x64e0aa0: 0x16290d0, 0x64e4ea8: 0x4524e40, 0x64df770: 0x1680bd0,
                  0x6493948: 0x43df4b, 0x63fc148: 0x44583a}, 'dynamic slots')
    refs = []
    for site in SITES:
        va = START + site + 4 + struct.unpack_from('<i', native, site)[0]
        check(va in REFERENTS, 'reference')
        refs.append(dict(offset=site, va=hex(va), name=REFERENTS[va]))
    check(len(body) == size and len(fields) == len(refs), 'compiled shape')
    diffs = [i for i in range(size) if body[i] != native[i]]
    return dict(packet=HERE.name, target_sha256=SHA, start=START, end=START+size,
                native_sha256=digest(native), compiled_sha256=digest(body),
                raw_equal_bytes=size-len(diffs), raw_differences=diffs,
                compiler_relocations=fields, target_references=refs,
                relative={hex(k): hex(v) for k,v in got.items()}, credited=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', action='store_true')
    args = parser.parse_args()
    records = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    body = (HERE / 'candidate.bin').read_bytes()
    if args.build:
        rebuilt, fields = build()
        check(rebuilt == body and [list(x) for x in fields] == records['compiler_relocations'],
              'rebuild')
    check(records == analyze(body, records['compiler_relocations']), 'comparison')
    print(HERE.name, SHA)
    print('0x3674670..0x3674a39', records['raw_equal_bytes'], '/ 969 raw equal, unmatched')


if __name__ == '__main__':
    main()
