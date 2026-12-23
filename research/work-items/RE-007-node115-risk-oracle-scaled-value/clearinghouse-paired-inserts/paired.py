"""RE-007 #3916. Companion insert and demotion placements. MIT."""
import collections
import math
import struct
import sys
from hashlib import sha256
from pathlib import Path

import capstone

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'cap-demotion-collect'))
from demote import rows, link

t = rows.insert.Target()
print('RE-007 #3916', rows.insert.SHA)
_, raw, fields, lsda = rows.insert.extract(Path(sys.argv[1]))['u64_opt_u64']
print('insert', raw.hex(), fields, lsda.hex())
assert len(raw) == 1129 and len(fields) == 13
objects = rows.functions(Path(sys.argv[2]))
entry, = [v for k, v in objects.items() if '6Tagged' in k and 'IntoIteryBW_EE9from_iter' in k]
code, reloc, table = rows.describe(entry)
assert len(code) == 641 and code == entry[0] and len(reloc) == 14
print('collector', code.hex(), reloc, table.hex())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def caller(a, insert):
    body = t.body(a)
    assert len(body) == 2801
    print('caller', hex(a), hex(a+len(body)), sha256(body).hexdigest())
    paths = set()
    instructions = {i.address-a: i for i in md.disasm(body, a)}
    assert sum(i.size for i in instructions.values()) == len(body)
    for off, i in instructions.items():
        if i.mnemonic == 'lea' and 'rip' in i.op_str:
            loc = i.address+i.size+i.disp
            if loc not in t.relative:
                continue
            ptr = t.relative[loc]
            size, line, col = struct.unpack('<QII', t.read(loc+8, 16))
            if size > 128:
                continue
            path = t.read(ptr, size)
            if path.endswith(b'.rs'):
                print('location', hex(i.address), i.bytes.hex(), hex(loc),
                      t.read(loc, 24).hex(), hex(ptr), path, line, col)
                paths.add(path)
    assert {b'l1/src/spot_meta.rs', b'l1/src/dex_registry/clearinghouses.rs'} <= paths
    call = instructions[0x51a]
    assert call.mnemonic == 'call' and call.operands[0].imm == insert
    assert body[0x500:0x51a].hex() == '4c8b7c241031d2488bb42410010000488dbc24200100004c89f9'
    print('xref', hex(a+0x500), body[0x500:0x51f].hex(), hex(insert))


def report(a, placed, original):
    body = t.body(a)
    assert body == placed
    diff = [i for i, x in enumerate(original) if body[i] != x]
    print('raw differences', diff)
    print('equal', hex(a), hex(a+len(body)), len(body)-len(diff),
          len(body), sha256(placed).hexdigest(), placed.hex())


for anchor, start, callers in [(0x2dbefa0, 0x2dc1c50, [0x2bf9e20]),
                                (0x4dd3d10, 0x4dd0660, [0x54dda00, 0x54de500])]:
    for a in callers:
        caller(a, start)
    _, refs = rows.insert.compare(t, anchor, raw, fields, lsda)
    choices = collections.defaultdict(set)
    # Retain every helper trial, including failed placements, from the
    # cap insert search. Use only the first offset to index repeated calls.
    for line in Path(sys.argv[3]).read_text().splitlines():
        if line.startswith(f'trial {anchor:#x} '):
            address, trial = line.split(' ', 3)[2:]
            offset = int(trial[2:trial.index(',')])
            choices[offset].add(int(address, 16))
    groups = collections.defaultdict(list)
    for (off, kind, add, sym), ref in zip(fields, refs, strict=True):
        assert raw[off:off+4] == bytes(4) and add == -4
        groups[sym].append(off)
        if kind != 4 or sym == '_Unwind_Resume':
            choices[groups[sym][0]] = {int(ref.get('slot', ref['destination']), 16)}
    assert set(choices) == {v[0] for v in groups.values()}
    combinations = math.prod(map(len, choices.values()))
    print('placements', combinations)
    assert combinations == 60480
    assert t.read(t.fdes[start]['lsda'], len(lsda)) == lsda
    body = t.body(start)
    placed = bytearray(raw)
    selected = {}
    for offsets in groups.values():
        winners = []
        for addr in sorted(choices[offsets[0]]):
            trial = {o: struct.pack('<i', addr-start-o-4) for o in offsets}
            bad = [o+j for o,data in trial.items() for j,b in enumerate(data) if body[o+j] != b]
            print('trial', offsets, hex(addr), bad)
            if not bad:
                winners.append((addr, trial))
        (address, writes), = winners
        for off, value in writes.items():
            placed[off:off+4] = value
            selected[off] = address
    report(start, placed, raw)
    for off in [56, 202, 759, 1053, 1125]:
        altered = placed.copy()
        altered[off] ^= 1
        assert altered != body
        print("reject insert bit", off, sha256(altered).hexdigest())
    peer = int(refs[0]['destination'], 16)
    _, targets = rows.compare(t, peer, code, reloc, table)
    mapping = {}
    for field, ref in zip(reloc, targets, strict=True):
        address = int(ref.get('slot', ref['destination']), 16)
        assert mapping.setdefault(field['symbol'], address) == address
        if 'dying_next' in field['symbol']:
            assert selected[327] == selected[759] == address
    predicted = link(selected[202], code, reloc, mapping)
    report(selected[202], predicted, code)
    assert t.read(t.fdes[selected[202]]['lsda'], len(table)) == table
    print('bindings', hex(peer), mapping)
    for symbol in sorted(mapping):
        wrong = dict(mapping)
        wrong[symbol] += 8
        alternate = link(selected[202], code, reloc, wrong)
        bad = [j for j,b in enumerate(alternate) if b != predicted[j]]
        assert bad
        print('reject', symbol, bad)
