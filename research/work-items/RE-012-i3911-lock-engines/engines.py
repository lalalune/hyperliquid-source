"""Same-link engine drops behind the fast lock and in the slow constructor."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-i3911-lock-drop'))
import compare_drop as ck
from fde_extents import eh_frame_records

FAST, SLOW, ARC, SUMMARY = 0x5628d20, 0x56419c0, 0x5a8c0f0, 0x56324b0
NEW = {FAST: (169, 'Engine$LT$2503'), SLOW: (150, 'Engine$LT$2137')}
ck.TARGETS[ARC] = (30, 'Arc$LT$T$C$A$GT$9drop_slow')
ck.EDGES[ARC] = [ck.FREE]
ck.TARGETS.update(NEW)
ck.ROLES.update({FAST: 'RawRwLock$C$rw_tracking..Engine$LT$2503',
                 SLOW: NEW[SLOW][1], ARC: '9drop_slow', SUMMARY: 'rw_tracking..Summary$u20$as'})
for addr, payload in [(FAST, 0x563e6b0), (SLOW, 0x5642360)]:
    ck.ROLES[payload] = 'rw_tracking..Payload$LT$'
    ck.EDGES[addr] = [payload, ck.FREE, ARC, SUMMARY, ck.FREE, ARC, SUMMARY, 0x63f0a50, 0x1680cab]


def negative(native, swapped, addr):
    size, _ = NEW[addr]
    tag = NEW[SLOW if addr == FAST else FAST][1]
    _, _, code, rel = swapped.function(tag)
    native_body = native.read(addr, size)
    score = ck.elf.bp.compare(code, native_body, rel)
    ck.require(not score['relocation_qualified'], 'exchanged heap extents')
    differs = score['non_relocation_bytes'] - score['equal_non_relocation_bytes']
    wanted, other = (0x4e38, 0x42c8) if addr == FAST else (0x42c8, 0x4e38)
    # Both normal and unwinding paths must carry the same allocation size.
    offsets = []
    for i in range(size-4):
        if native_body[i:i+5] == b'\xbe' + struct.pack('<I', wanted):
            ck.require(code[i:i+5] == b'\xbe' + struct.pack('<I', other), 'heap size')
            offsets.append(i)
    ck.require(len(offsets) == 2 and differs == 4, 'non-relocation differences')
    return dict(address=addr, source=code.hex(), relocations=rel, size_loads=offsets, score=score)


def run(native, directory):
    link = ck.Image(directory / 'regular')
    swapped = ck.Image(directory / 'exchanged')
    known = {}
    results = [ck.compare(native, link, a, known) for a in ck.TARGETS]
    ck.require(known[0x64965b8] == known[0x64965a8] + 16, 'map constant')
    ck.require(results[0]['bindings'][0]['target'] == FAST, 'lock to state')
    controls = []
    for r in results[-2:]:
        addr = r['start']
        controls.append(negative(native, swapped, addr))
        target = bytes.fromhex(r['target_bytes'])
        code = bytes.fromhex(r['source_bytes'])

        def matches(data):
            if len(data) != len(code) or not ck.elf.bp.compare(code, data, r['relocations'])['relocation_qualified']:
                return False
            return all(addr + x['offset'] + 4 + struct.unpack_from('<i', data, x['offset'])[0]
                       == x['target_operand'] for x in r['bindings'])

        ck.require(matches(target), 'unchanged target')
        for i in range(len(target)):
            ck.require(not matches(target[:i] + bytes([target[i] ^ 1]) + target[i+1:]), i)
        for bad in (target[:-1], target + bytes(1), target[1:] + target[:1]):
            ck.require(not matches(bad), 'extent')
    helpers = []
    for a in [0x563e6b0, 0x5642360, SUMMARY]:
        pc = known[a]
        sym, = (s for s in link.syms if s[1] == 2 and s[3] == pc and s[4])
        end = native.extents[a]['end']
        helpers.append(dict(address=a, target_size=end-a, source_size=sym[4],
                            target_sha256=ck.sha(native.read(a, end-a)), source_sha256=ck.sha(link.read(pc, sym[4]))))
    return dict(comparisons=results, exchanged=controls, helpers=helpers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    ck.require(not (args.first/'regular').samefile(args.second/'regular'), 'distinct links')
    native = ck.Image(ck.elf.NODE, True)
    native.extents = {r['start']: r for r in eh_frame_records(native.blob)[1]
                      if r['start'] in (0x563e6b0, 0x5642360, ARC, SUMMARY, 0x5649680)}
    doc = run(native, args.first)
    ck.require(doc == run(native, args.second), 'rebuild drift')
    doc['target_sha256'] = ck.elf.SHA256
    fde = native.extents[0x5649680]
    ck.require(fde['end'] == 0x5649deb, 'slow constructor')
    doc['caller'] = fde
    doc['calls'] = {}
    for pc in [0x5649d4d, 0x5649d5a, 0x5649dad]:
        code = native.read(pc, 5)
        ck.require(code[0] == 0xe8 and pc+5+struct.unpack_from('<i', code, 1)[0] == SLOW, 'slow cleanup')
        doc['calls'][hex(pc)] = code.hex()
    # The caller passes through the fast constructor before enabling tracking.
    for pc, dest in [(0x5a6c21c, 0x567bd50), (0x5a6c25d, ck.BUILDER)]:
        code = native.read(pc, 5)
        ck.require(code[0] == 0xe8 and pc+5+struct.unpack_from('<i', code, 1)[0] == dest, 'fast edge')
    doc['fast_sequence'] = native.read(0x5a6c21c, 0x5a6c262-0x5a6c21c).hex()
    path = HERE/'records.json'
    text = json.dumps(doc, indent=2, sort_keys=True)+'\n'
    if args.write:
        path.write_text(text)
    ck.require(path.read_text() == text, 'records')
    print(HERE.name, ck.elf.SHA256, 'two independent builds agree')
    for r in doc['comparisons']:
        c = r['comparison']
        print(hex(r['start']), c['bytes'], 'raw', c['raw_equal_bytes'], 'fields', len(r['bindings']),
              'outside', c['equal_non_relocation_bytes'], '/', c['non_relocation_bytes'],
              'LSDA ranges', len(r['target_fde'].get('sites', {}).get('call_sites', [])))
    for control in doc['exchanged']:
        c = control['score']
        print(hex(control['address']), 'exchanged', c['equal_non_relocation_bytes'], '/',
              c['non_relocation_bytes'], 'size loads', control['size_loads'])
    print('319 low-bit mutations and short, long and shifted controls rejected')
    for helper in doc['helpers']:
        print(hex(helper['address']), 'source', helper['source_size'], 'target', helper['target_size'])


if __name__ == '__main__':
    main()
