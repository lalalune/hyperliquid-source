#!/usr/bin/env python3
"""RE-007 #3920: run the two other copies of the #115 deploy dispatcher on five committed record sets.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed.

Five packets of this issue run the dispatcher 0x2c47660 from its entry to its
return and store the results in oracle.tsv. Here their harnesses start at
0x55aca20 or 0x55b2720 instead. The rows that come out are rendered by the
packet's own code and must equal its oracle.tsv byte for byte.

0x55b2720 takes the same exchange image. In 0x55aca20 the fields from +0x7c0 on
stand 0xb70 bytes later (LAYOUT). The gap is filled with 0xee, and neither the
gap nor another inline byte of the moved image may change.

Every FDE start in .text counts as real code. bodies.tsv pins what ran: start,
end and SHA-256 of each body, per copy.

    python3 research/work-items/RE-007-i3920-dispatcher-copies/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
PACKETS = ['RE-007-i3920-set-fee-recipient', 'RE-007-i3920-set-margin-modes', 'RE-007-i3920-set-funding-values',
           'RE-007-i3920-set-margin-table-ids', 'RE-010-node115-set-sub-deployers-action']
MAIN = 0x2c47660
SPLIT, GAP = 0x7c0, 0xb70
COPIES = {0x55aca20: (0x55b271b, GAP), 0x55b2720: (0x55b841b, 0)}
TEXT = (0x13b9000, 0x63f0a00)
BODIES = HERE / 'bodies.tsv'


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_').lower(), ITEMS / name / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Starts:
    """The set of FDE starts; remembers the extent of each one that was asked for."""

    def __init__(self, image):
        self.image, self.used, self.known = image, {}, {}

    def __contains__(self, va):
        if va not in self.known:
            found = False
            if TEXT[0] <= va < TEXT[1]:
                try:
                    start, end = self.image.fde(va)[:2]
                    found = start == va
                except Exception:       # no FDE covers this address
                    found = False
                if found:
                    self.used[va] = end
            self.known[va] = found
        return self.known[va]


def rerouted(packet, entry, gap):
    x = packet.x

    class Harness(packet.Harness):
        def __init__(self, image, patches=None):
            super().__init__(image, patches)
            self.m.real = Starts(image)
            statics = dict(image.relative())
            statics.update(self.m.memory.statics)       # the hooks and data of the packet win
            self.m.memory.statics = statics
            inner = self.m.run

            def run(at, args, *rest):
                if at != MAIN:
                    return inner(at, args, *rest)
                if not gap:
                    return inner(entry, args, *rest)
                old, memory = args[x.RSI], self.m.memory
                size = self.sizes[old]
                body = bytes(memory.bytes_at(old, size))
                moved = body[:SPLIT] + b'\xee' * gap + body[SPLIT:]
                new = self.alloc(len(moved), 16)
                memory.put_bytes(new, moved)
                try:
                    return inner(entry, {**args, x.RSI: new}, *rest)
                finally:
                    if bytes(memory.bytes_at(new, len(moved))) != moved:
                        raise x.Halt('an inline byte of the exchange changed')
            self.m.run = run
    return Harness


def derive(packet, image, entry, gap, patches=None, safe=False):
    original = packet.Harness
    packet.Harness = rerouted(packet, entry, gap)
    try:
        return packet.derive(image, patches, safe)
    finally:
        packet.Harness = original


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--write', action='store_true', help='rewrite bodies.tsv')
    args = ap.parse_args()
    packets = [(name, load(name)) for name in PACKETS]
    x = packets[0][1].x
    try:
        image = x.load_image(str(x.BINARY))
    except x.EvidenceError as err:
        sys.exit('refusing input: %s' % err)
    blob, failures = image.blob, []

    def digest(start, end):
        return hashlib.sha256(bytes(blob[image.offset(start):image.offset(start) + end - start])).hexdigest()

    for entry in (MAIN, *COPIES):
        start, end = image.exact_fde(entry)
        print('dispatcher %#x..%#x %d B sha256 %s' % (start, end, end - start, digest(start, end)))
        if entry in COPIES and end != COPIES[entry][0]:
            failures.append('%#x ends at %#x' % (entry, end))
    used, lines = {}, []
    for entry, (_, gap) in COPIES.items():
        used[entry] = {}
        for name, packet in packets:
            rows, h = derive(packet, image, entry, gap)
            text = packet.render(rows)
            same = text == (ITEMS / name / 'oracle.tsv').read_text()
            print('%#x %-42s %3d records, %7d steps: %s' % (
                entry, name, len(rows), h.m.steps, 'equal to its oracle.tsv' if same else 'DIFFERENT'))
            if not same:
                failures.append('%#x: %s differs' % (entry, name))
            ran = {image.fde(va)[0] for va in h.m.seen}
            used[entry].update({va: end for va, end in h.m.real.used.items() if va in ran})
            # Each action number (mov cl, imm8) that this packet reaches in the copy, one at a time.
            sites = [va for va in sorted(h.m.seen) if entry <= va < COPIES[entry][0]
                     and blob[image.offset(va)] == 0xb1 and blob[image.offset(va) + 1] >= 7]
            hits = []
            for va in sites:
                byte = blob[image.offset(va) + 1]
                other, _ = derive(packet, image, entry, gap, {va + 1: 0x18 if byte != 0x18 else 0x17}, safe=True)
                changed = sum(a != b for a, b in zip(rows, other))
                hits.append('%#x (%d) %d' % (va, byte, changed))
            print('    records that change with another action number: %s' % ', '.join(hits))
            if not any(not hit.endswith(' 0') for hit in hits):
                failures.append('%#x: no action number matters for %s' % (entry, name))
        for start, end in sorted(used[entry].items()):
            lines.append('%#x\t%#x\t%#x\t%s' % (entry, start, end, digest(start, end)))
    for entry, gap in ((0x55aca20, 0), (0x55b2720, GAP)):
        name, packet = packets[1]
        rows, _ = derive(packet, image, entry, gap, safe=True)
        want = [tuple(l.split('\t')) for l in (ITEMS / name / 'oracle.tsv').read_text().splitlines() if l[:1] != '#']
        changed = sum(tuple(a) != b for a, b in zip(rows, want))
        print('control: %#x with the layout of the other copy: %d/%d records of %s change' % (entry, changed, len(want), name))
        if not changed:
            failures.append('layout control of %#x not detected' % entry)
    one, two = (set(used[entry]) for entry in COPIES)
    print('bodies: %d in 0x55aca20, %d in 0x55b2720, %d in both' % (len(one), len(two), len(one & two)))
    text = '\n'.join(['# copy\tstart\tend\tsha256'] + lines) + '\n'
    if args.write:
        BODIES.write_text(text)
    elif not BODIES.exists() or BODIES.read_text() != text:
        failures.append('bodies.tsv differs')
    if failures:
        print('\n'.join('FAIL ' + f for f in failures))
        sys.exit(1)
    print('OK: both copies give the records of 0x2c47660')


if __name__ == '__main__':
    main()
