"""MIT. Withhold the entire #115 history split while selecting all 19 placements."""
from bisect import bisect_right
import contextlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile

import capstone
from replay import HERE, PATH, SHA, START, WORK, build, dump, sha, unwind


def destination(ins):
    assert ins.mnemonic in ('call', 'lea')
    if ins.bytes[0] == 0xe8:
        return ins.operands[0].imm
    assert 'rip' in ins.op_str
    return ins.address + ins.size + ins.disp


def predict(image, unit, units):
    _, _, code, fields = unit
    assert len(code) == image.fdes[START]['end']-START == 1594
    assert image.body(START, len(code)) == bytes(len(code))
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    entries = sorted(image.fdes)

    def instruction(pc):
        start = entries[bisect_right(entries, pc)-1]
        end = image.fdes[start]['end']
        assert start <= pc < end and (end <= START or start >= START+len(code))
        for ins in decoder.disasm(image.body(start, end-start), start):
            if ins.address == pc:
                return ins
            if ins.address > pc:
                break
        raise ValueError(f'not an instruction boundary at {pc:#x}')

    # Use the corresponding calls and data operands in the outlined-search
    # sibling, except for the collector chosen by the insertion specialization.
    sibling = 0x4de5ad0
    assert image.fdes[sibling]['end'] == sibling+1390
    assert image.fdes[0x4dce8b0]['end'] == 0x4dced3e
    donors = {k: sibling+offset for k, offset in [
        (0x58, 0x52), (0x78, 0x72), (0x23e, 0x4e0), (0x245, 0x4e7),
        (0x250, 0x4f3), (0x307, 0x2a6), (0x407, 0x3b6),
        (0x46e, 0xf2), (0x487, 0x10b), (0x508, 0x43b), (0x564, 0x482),
        (0x5c8, 0x4f9), (0x5ce, 0x500), (0x5dd, 0x50f),
        (0x630, 0x563), (0x636, 0x568)]}
    donors[0x278] = donors[0x3bf] = 0x4dce979
    bindings = {k: destination(instruction(pc)) for k, pc in donors.items()}
    assert bindings[0x307] == bindings[0x407]

    def helper(offset):
        _, name, _ = next(e for e in fields if e[0]['offset'] == offset)
        _, _, obj, relas = next(u for u in units if u[1] == name.removeprefix('.text.'))
        masks = {r['offset']+i for r, _, _ in relas for i in range(4)}
        nexts = [r['offset'] for r, sym, _ in relas if 'dying_next' in sym]
        assert len(nexts) == (1 if offset == 0x628 else 5)
        sizes = [s for s, f in image.fdes.items() if f['end']-s == len(obj)]
        fixed, linked = [], []
        for addr in sizes:
            target = image.body(addr, len(obj))
            if any(x != y and i not in masks for i, (x, y) in enumerate(zip(obj, target))):
                continue
            fixed.append(addr)
            if all(addr+k+4+struct.unpack_from('<i', target, k)[0] == bindings[0x307]
                   for k in nexts):
                linked.append(addr)
        print(f'helper +{offset:#x}', len(obj), sha(obj), 'same size/fixed/iterator',
              len(sizes), len(fixed), len(linked))
        return linked

    collectors = helper(0x278)
    assert len(collectors) == 3 and bindings[0x278] in collectors
    drops = helper(0x628)
    assert len(drops) == 10
    # Conditional discriminator. Nine of the ten drop copies have outside
    # direct callers. This assumes the unaccounted-for copy is used here.
    s = image.secs['.text']
    pos, end = s['offset'], s['offset']+s['size']
    used = {}
    while (pos := image.data.find(b'\xe8', pos, end-4)) >= 0:
        pc = pos - s['offset'] + s['address']
        addr = pc + 5 + struct.unpack_from('<i', image.data, pos+1)[0]
        pos += 1
        if addr in drops and addr not in used:
            assert destination(instruction(pc)) == addr
            used[addr] = pc
            print(f'drop {addr:#x} outside call {pc:#x}')
    bindings[0x628], = set(drops)-used.keys()
    assert len(fields) == len(bindings) == 19
    predicted = bytearray(code)
    for f, _, _ in fields:
        off = f['offset']
        assert f['width'] == 4 and f['addend'] == -4 and predicted[off:off+4] == bytes(4)
        if off in donors:
            donor = instruction(donors[off])
            kind = 2 if donor.mnemonic == 'lea' else 4 if donor.bytes[0] == 0xe8 else 9
            assert f['kind'] == kind
        else:
            assert f['kind'] == 4
        struct.pack_into('<i', predicted, off, bindings[off]-START-off-4)
        source = f'from {donors[off]:#x}' if off in donors else 'by exclusion'
        print(f'+{off:#x} {source} -> {bindings[off]:#x}')
    return bytes(predicted), bindings, drops, collectors


def main():
    if not __debug__:
        raise ValueError('assertions required')
    os.sched_setaffinity(0, [min(os.sched_getaffinity(0))])
    WORK.mkdir(exist_ok=True, parents=True)
    os.environ.update(TMPDIR=str(WORK), RAYON_NUM_THREADS='1')
    with tempfile.TemporaryDirectory(dir=WORK) as tmp, contextlib.redirect_stdout(io.StringIO()):
        unit, units = build(Path(tmp))
    node = Path(unwind.TARGET)
    data = bytearray(node.read_bytes())
    assert sha(data) == SHA
    print('Linux x86-64 node #115', SHA)
    sec = next(s for s in unwind.sections(data) if s['name'] == '.text')
    at = sec['offset'] + START - sec['address']
    data[at:at+1594] = bytes(1594)
    predicted, fields, drops, collectors = predict(unwind.Image(data), unit, units)
    print('predicted', len(predicted), sha(predicted))

    # Compare only after the predicted bytes have been fixed.
    with node.open('rb') as stream:
        stream.seek(at)
        actual = stream.read(1594)
    assert predicted == actual == (HERE/'placed.bin').read_bytes()
    assert unit[2] == (HERE/'compiler.bin').read_bytes()
    for off, options in [(0x628, drops), (0x278, collectors), (0x3bf, collectors)]:
        for alternative in options:
            wrong = bytearray(predicted)
            struct.pack_into('<i', wrong, off, alternative-START-off-4)
            assert (wrong == actual) == (fields[off] == alternative)
    print('rejected 9 other drop copies and 2 alternate collectors per site')
    prior, = json.loads((HERE/'candidate.json').read_bytes())['windows']
    source = dict(prior['source'], path=PATH+'/placed.bin', body_sha256=sha(predicted))
    row = dict(prior, prior_candidate=prior, source=source, relocations=None,
               source_kind='Rust 1.95.0 ThinLTO, placed from sibling, insertion and drop evidence')
    payload = dump(dict(schema_version=1, windows=[row]))
    path = HERE/'placed-candidate.json'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(payload)
    assert path.read_bytes() == payload
    print('1594/1594 no masks', path.name, sha(payload))


if __name__ == '__main__':
    main()
