"""Predict Pool::new's relocation bytes using disjoint #115 functions and ELF data."""
from collections import defaultdict
from pathlib import Path
import argparse
import copy
import json
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
SOURCE = HERE.with_name('RE-012-node115-pool-constructor')
sys.path.insert(0, str(SOURCE))
import proof
from abci_greeting_115 import eh_frame_records, sections

START, END = 0x47710e0, 0x477165a
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
require = proof.require

# Each triple identifies a different function, a field's instruction and
# the instruction prefix. The final four bytes are derived from the peer.
PEERS = {
    '_rjem_malloc': (0x476fb90, 0x476fbde, 'ff15'),
    'usize::Display': (0x476fb90, 0x476fdbd, '488b05'),
    '9panic_fmt': (0x476fb90, 0x476fddc, 'ff15'),
    '18handle_alloc_error': (0x476fb90, 0x476fdec, 'ff15'),
    '9drop_slow': (0x476fb90, 0x476fe44, 'ff15'),
    '16panic_in_cleanup': (0x476fb90, 0x476fe4c, 'ff15'),
    '_Unwind_Resume': (0x476fb90, 0x476fe69, 'e8'),
    'Display$GT$3fmt': (0x4770930, 0x4770999, '488d05'),
    '12format_inner': (0x4770930, 0x47709b6, 'ff15'),
    '8Observer3new': (0x4770930, 0x47709d6, 'ff15'),
    'memcpy': (0x4770930, 0x4770a02, 'ff15'),
    '_rjem_sdallocx': (0x4770930, 0x4770a43, 'ff15'),
    'observer..Observer$GT$': (0x4770930, 0x4770bf7, 'e8'),
    'String::Display': (0x4771660, 0x4771676, '488d05'),
    '7raw_vec12handle_error': (0x47721f0, 0x477230c, 'ff15'),
    '6LockId3new': (0x5649680, 0x56498df, 'ff15'),
    'lock_id..LockId$u20$as$u20$core..ops..drop..Drop': (0x5649680, 0x5649d81, 'ff15'),
}
EXTERNAL = {
    '_rjem_malloc': '72c29274a75359df7c598d254d102cbab84f51d359256facb415bb90bffec5af', '_rjem_sdallocx': '714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61',
    '6LockId3new': '65e33f9813de2a02aabb29da8e9865546b86e0b44fd1a1e0886eede63d043a43', '8Observer3new': 'c3170fc950213862ae36e96ef5708fdde181ae700d2059620f390a0e12f3eb8b',
    'lock_id..LockId$u20$as$u20$core..ops..drop..Drop': 'b73fb67e6c9ab1cbbc4c3bc7989dfe24dbe3d085ca561c1e12a6b59e98f84111',
}


def unique(seq, role):
    values = list(seq)
    require(len(values) == 1, f'{role} has {len(values)} candidates')
    return values[0]


def function_role(name):
    if '7Display3fmt' in name:
        if '6String' in name:
            return 'String::Display'
        require('3impj' in name, 'usize Display type')
        return 'usize::Display'
    if 'ip_semaphore..Registry' in name:
        return 'mutex cleanup' if 'RawMutex' in name else 'registry cleanup'
    return unique((frag for frag in PEERS if frag in name), name)


class Link:
    def __init__(self, im, inputs):
        self.im = im
        self.inputs = inputs
        self.objects = bytes.fromhex((SOURCE / 'rebuilt.hex').read_text())
        self.decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.relative = im.relative()
        self.sizes = defaultdict(list)
        self.functions = {}
        self.instructions = {}
        self.helpers = {}
        self.checks = []
        for entry in eh_frame_records(im.blob, sections(im.blob))[1]:
            pc, end = entry['start'], entry['end']
            self.functions[pc] = end
            if end <= START or pc >= END:
                self.sizes[end-pc].append(pc)
        require(self.functions[START] == END, 'constructor FDE')

    def source(self, name):
        row = self.inputs['symbols'][name]
        off = row['offset']
        src = self.objects[off:off+row['length']]
        require(proof.sha(src) == row['sha256'], 'object bytes ' + name)
        return src

    def read(self, va, length):
        require(va + length <= START or va >= END, 'forbidden constructor read')
        buf = self.im.read(va, length)
        require(len(buf) == length, 'short read')
        return buf

    def peer(self, anchor, site, opcode):
        if anchor not in self.instructions:
            body = self.read(anchor, self.functions[anchor]-anchor)
            self.instructions[anchor] = {
                i.address: bytes(i.bytes) for i in self.decoder.disasm(body, anchor)}
        code = self.instructions[anchor][site]
        require(code[:-4] == bytes.fromhex(opcode), f'peer opcode {site:#x}')
        return site + len(code) + int.from_bytes(code[-4:], 'little', signed=True)

    def helper(self, name, pc=None):
        if name in self.helpers:
            old = self.helpers[name]['start']
            require(pc is None or old == pc, 'conflicting destinations')
            return old
        src = self.source(name)
        fields = self.inputs['symbols'][name]['fields']

        def qualifies(addr):
            body = self.read(addr, len(src))
            return proof.compare(src, body, fields)['relocation_qualified']

        if pc is None:
            pc = unique((v for v in self.sizes[len(src)] if qualifies(v)), name)
        require(self.functions[pc] == pc+len(src) and qualifies(pc), name)
        self.helpers[name] = dict(start=pc, end=pc+len(src), compared=len(src)-4*len(fields))
        return pc

    def call(self, r):
        name = r['symbol']
        role = function_role(name)
        if role.endswith(' cleanup'):
            require(r['kind'] == 4, 'local call')
            return self.helper(name), 'unique non-field FDE'
        anchor, site, opcode = PEERS[role]
        want = {'ff15': 9, '488d05': 2, '488b05': 9, 'e8': 4}[opcode]
        require(r['kind'] == want, role)
        addr = self.peer(anchor, site, opcode)
        if role == 'memcpy':
            require(self.im.imports[addr] == name, 'memcpy import')
        elif role == '_Unwind_Resume':
            stub = self.read(addr, 6)
            require(stub[:2] == b'\xff\x25', 'PLT')
            require(self.im.imports[proof.displacement(addr, stub, 2)] == name, 'unwind import')
        else:
            pc = self.relative[addr] if want == 9 else addr
            if role in EXTERNAL:
                digest = proof.sha(self.read(pc, self.functions[pc]-pc))
                require(digest == EXTERNAL[role], role)
            else:
                self.helper(name, pc)
        return addr, f'{anchor:#x} at {site:#x}'

    def table(self, r, data):
        # The compute implementation is the first aligned FDE following this
        # constructor. Two equivalent methods share its address.
        compute = (END + 15) & ~15
        require(compute in self.functions, 'adjacent compute FDE')
        candidates = (a-32 for a, v in self.relative.items()
                      if v == compute and self.relative.get(a+8) == compute)
        pos = unique((p for p in candidates if self.read(p, 48) == data), 'capture table')
        require([a for a, _ in r['functions']] == [0, 24, 32, 40], 'method offsets')
        for off, name in r['functions']:
            self.helper(name, self.relative[pos+off])
        shim = self.relative[pos+24]
        require(self.peer(shim, shim+32, 'e8') == compute, 'FnOnce shim')
        return pos, 'adjacent compute, two methods and shim'

    def data(self, r):
        data = bytes.fromhex(r['data'])
        require(r['kind'] == 2, 'data PC32')
        if 'functions' in r:
            return self.table(r, data)
        if 'controls' in r:
            pos = self.peer(0x47718a0, 0x4771909, '0f1005')
            require(self.peer(0x47718a0, 0x47718fb, '0f1005') == pos+16, 'second half')
            require(data == bytes(32) == self.read(pos, 32), 'empty map')
            require(bytes.fromhex(r['controls']) == self.read(self.relative[pos], 16) ==
                    b'\xff'*16, 'control group')
            return pos, 'empty table loads at 0x4771909 and 0x47718fb'
        if 'file' in r:
            loc = r['file']
            zero, length, line, col = struct.unpack('<QQII', data)
            require(not zero, 'source pointer')
            if loc.startswith('tokio-'):
                addr = self.peer(0x476fb90, 0x476fdd0, '488d15')
                path, ln, column = self.im.location(addr, self.relative)
                require(path.endswith('/tokio/src/sync/batch_semaphore.rs') and
                        (ln, column) == (line, col) == (141, 9), 'Tokio panic')
                return addr, 'Tokio caller at 0x476fdd0'
            require(len(loc.encode()) == length and (line, col) == (28, 35), 'caller')
            addr = unique((a for a, ptr in self.relative.items()
                           if self.read(a, len(data)) == data and
                           self.read(ptr, length) == loc.encode()), 'pool location')
            return addr, 'unique relocated file, line and column'
        if len(data) == 8:
            triple = ((0x4771660, 0x47716af, 'f20f1005') if r['symbol'] == '.LCPI'
                      else (0x476fb90, 0x476fdb1, '488d05'))
            addr = self.peer(*triple)
            require(self.read(addr, 8) == data, 'numeric literal')
            return addr, f'numeric literal at {triple[1]:#x}'
        ro = self.im.named['.rodata']
        content = self.read(ro['address'], ro['size'])
        require(len(data) > 8 and content.count(data) == 1, 'format literal')
        return ro['address'] + content.index(data), 'unique rodata format descriptor'

    def callers(self):
        # Validate incoming references before reading the held-out body.
        callers = []
        for site in (0x2afa224, 0x5a5e3a2, 0x5a5e3c6):
            lo, hi = self.im.fde(site)
            slot = self.peer(lo, site, 'ff15')
            require(slot == 0x64e7520 and self.relative[slot] == START, 'constructor caller')
            callers.append(dict(start=lo, end=hi, site=site, slot=slot,
                                instruction=self.instructions[lo][site].hex()))
        return callers

    def run(self):
        root = self.inputs['root']
        src = self.source(root)
        fields = self.inputs['fields']
        slots = [r['offset'] for r in fields]
        require([{k: r[k] for k in ('offset', 'kind', 'addend')} for r in fields] ==
                self.inputs['symbols'][root]['fields'] and len(slots) == 40 and
                all(a+4 <= b for a, b in zip(slots, slots[1:])) and
                slots[0] >= 0 and slots[-1]+4 <= len(src) == END-START, 'field coverage')
        placed = bytearray(src)
        for r in fields:
            off, addend = r['offset'], r['addend']
            addr, why = self.data(r) if 'data' in r else self.call(r)
            require(addend == (12 if off == 691 else -4), 'R_X86_64 addend')
            value = addr + addend - (START+off)
            require(src[off:off+4] == bytes(4), 'unplaced field')
            struct.pack_into('<i', placed, off, value)
            self.checks.append(dict(offset=off, kind=r['kind'], symbol=r['symbol'],
                                    address=hex(addr), addend=addend, field=value, basis=why))
        require(len(self.helpers) == 15, 'supporting function count')
        return bytes(placed)


def controls(link, expected):
    # Change link inputs. Re-derive the result with the same absent target.
    for label, off, key, bad in [
            ('wrong symbol', 56, 'symbol', '_rjem_sdallocx'),
            ('wrong kind', 56, 'kind', 4),
            ('wrong offset', 56, 'offset', 57),
            ('lost addend', 691, 'addend', -4),
            ('bad location', 391, 'file', 'net_utils/src/ip_semaphore.rx'),
            ('bad controls', 676, 'controls', '00'*16),
            ('missing format', 195, 'data', '00'*16)]:
        trial = copy.copy(link)
        trial.inputs = copy.deepcopy(link.inputs)
        trial.helpers, trial.checks = {}, []
        field = unique((r for r in trial.inputs['fields'] if r['offset'] == off), label)
        field[key] = bad
        try:
            observed = trial.run()
        except ValueError:
            continue
        require(observed != expected, 'accepted ' + label)
    try:
        link.read(START-1, 2)
    except ValueError:
        return
    raise ValueError('accepted crossing read')


def main():
    opt = argparse.ArgumentParser(description=__doc__)
    opt.add_argument('--write', action='store_true')
    args = opt.parse_args()
    im = proof.image()
    require(proof.sha(im.blob) == TARGET, 'node digest')
    # Clear the complete target FDE before ELF analysis and prediction.
    offset = im.offset(START)
    authentic = im.blob
    im.blob = authentic[:offset] + bytes(END-START) + authentic[offset+END-START:]
    require(im.read(START, END-START) == bytes(END-START), 'withheld span')
    inputs = json.loads((HERE / 'inputs.json').read_bytes())
    link = Link(im, inputs)
    callers = link.callers()
    placed = link.run()
    expected = authentic[offset:offset+len(placed)]
    require(placed == expected, 'placed bytes differ')
    controls(link, expected)
    source = link.source(inputs['root'])
    # The archival comparisons are read only after independent placement.
    from rebuild import baselines, PRIOR
    history, base = baselines(expected, source, inputs['symbols'][inputs['root']]['fields'])
    raw = base['raw_equal_bytes']
    require(proof.compare(placed, expected, [])['raw_equal'], 'unmasked placement')
    # Individual mutations of all displacement and non-displacement bytes.
    damaged = bytearray(placed)
    for i in range(len(placed)):
        damaged[i] ^= 1
        require(proof.compare(damaged, expected, [])['raw_difference_offsets'] == [i],
                f'mutation {i}')
        damaged[i] ^= 1
    records = dict(target_sha256=TARGET, start=START, end=END, file_offset=offset,
                   callers=callers, e122cba201_sha256=PRIOR, e122cba201_comparison=history,
                   unplaced_comparison=base,
                   unplaced_sha256=proof.sha(source), unplaced_equal=raw,
                   placed_sha256=proof.sha(placed), placed_equal=len(placed),
                   bindings=link.checks, supporting=link.helpers)
    for name, data in [('placement.json', json.dumps(records, indent=2, sort_keys=True) + '\n'),
                       ('placed.hex', placed.hex() + '\n')]:
        path = HERE / name
        if args.write:
            path.write_text(data)
        require(path.read_text() == data, name)
    print(f'node115 {TARGET} constructor {START:#x}..{END:#x} withheld during placement')
    print(f'incoming calls {len(callers)} through {callers[0]["slot"]:#x}')
    for name, result in [('e122cba201', history), ('unplaced', base)]:
        print(f'{name} raw {result["raw_equal_bytes"]}/{len(placed)} '
              f'outside fields {result["equal_non_relocation_bytes"]}/{result["non_relocation_bytes"]}')
    print(f'independent placements {len(link.checks)} changed bytes {len(placed)-raw}')
    print(f'placed {len(placed)}/{len(placed)} {proof.sha(placed)} no masks')
    print('rejected 7 input mutations and a cross-boundary read')
    print(f'helper comparisons {len(link.helpers)} single-byte mutations rejected {len(placed)}')


if __name__ == '__main__':
    main()
