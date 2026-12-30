"""Static partial comparison of the read counter in node #115."""
from pathlib import Path
import argparse
import json
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path[:0] = ['tools', 'research/work-items/RE-002-node115-elf-json-struct-readers']
import replay
from replay import require
from byte_progress import digest
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
START, END = 0x5647da0, 0x56483fe
LOW, HIGH = 0x5647e27, 0x5647ec6
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def extract(path):
    with (path / 'target/release/hl_utc_millis_seed_probe').open('rb') as fp:
        elf = ELFFile(fp)
        symbol, = elf.get_section_by_name('.symtab').get_symbol_by_name('increment')
        section = elf.get_section(symbol['st_shndx'])
        offset = symbol['st_value'] - section['sh_addr']
        return section.data()[offset:offset + symbol['st_size']]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = replay.Image()
    require(digest(image.data) == replay.SHA, 'node #115')
    print(replay.SHA)
    _, frames = eh_frame_records(image.data)
    frame, = [f for f in frames if f['start'] < END and f['end'] > START]
    require((frame['start'], frame['end']) == (START, END), 'parent bounds')
    body = image.read(START, END - START, '.text')
    require(image.relative[0x64e0990] == 0x1629690, 'UTC provider')
    require(image.read(0x92a7f5, 31, '.rodata') == b'slow_abci_engine_read_increment', 'metric')
    with Path('artifacts/node/115/hl-node').open('rb') as fp:
        text = ELFFile(fp).get_section_by_name('.text')
        base, data = text['sh_addr'], text.data()
    sites, i = [], 0
    while (i := data.find(b'\xe8', i, len(data) - 4)) != -1:
        if base + i + 5 + struct.unpack_from('<i', data, i + 1)[0] == START:
            sites.append(base + i)
        i += 1
    require(sites == [0x5a6d8fc] and START not in image.relative.values(), 'caller census')
    caller = image.read(0x5a6d760, image.fdes[0x5a6d760] - 0x5a6d760, '.text')
    require(any(ins.address == sites[0] and ins.mnemonic == 'call'
                for ins in CS.disasm(caller, 0x5a6d760)), 'caller alignment')
    print('FDE', hex(frame['fde']), len(body), 'bytes, E8 sites', list(map(hex, sites)))
    ins = list(CS.disasm(body, START))
    require(sum(x.size for x in ins) == len(body), 'parent disassembly')
    listing = [f'{x.address:x} {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip() for x in ins]
    path = HERE / 'comparison.json'
    if args.builds:
        a, b = args.builds
        probe = extract(a)
        require(a.resolve() != b.resolve() and probe == extract(b), 'probe drift')
        print('Two linked probe symbols agree')
    else:
        require(not args.write, 'two builds required')
        probe = bytes.fromhex(json.loads(path.read_bytes())['probe'])
    # In both bodies the first instruction after the three clock-result loads
    # copies the date word into r8d. End at the clamp, before the divisor load.
    decoded = list(CS.disasm(probe, 0))
    first_call = next(i for i, x in enumerate(decoded) if x.mnemonic == 'call')
    lo = decoded[first_call + 4].address
    hi, = [x.address + x.size for x in decoded if x.mnemonic == 'cmovg' and x.op_str == 'rax, rcx']
    require((lo, hi, len(probe)) == (36, 195, 283), 'probe bounds')
    actual, source = body[LOW-START:HIGH-START], probe[lo:hi]
    require(source == actual, 'UTC mismatch')
    for i in range(len(actual)):
        wrong = bytearray(actual)
        wrong[i] ^= 1
        require(wrong != source, 'mutation')
    for wrong in (actual[:-1], actual + b'\0', body[LOW-START+1:HIGH-START+1]):
        require(wrong != source, 'boundary control')
    print('UTC', len(source), 'raw equal, 159 flips and 3 boundaries rejected')
    print('Uncompared', len(body) - len(actual), 'parent bytes,', len(probe) - len(source), 'probe bytes')
    report = json.dumps(dict(target_sha256=replay.SHA, parent_sha256=digest(body),
                             frame=frame, sites=sites, instructions=listing,
                             probe=probe.hex(), probe_sha256=digest(probe),
                             target_range=[LOW, HIGH], probe_range=[lo, hi],
                             raw_equal=len(source), interval_sha256=digest(source)), indent=2) + '\n'
    if args.write:
        path.write_text(report, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == report, 'record drift')


if __name__ == '__main__':
    main()
