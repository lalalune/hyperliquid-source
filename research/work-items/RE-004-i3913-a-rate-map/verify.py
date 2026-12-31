"""RE-004 #3913. Validate the lower FeeRateMap wrapper against authenticated node #115."""
import argparse
import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path

from rebuild import BASE, HERE, ROOT, SOURCE, build, extract

sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, NAME, CALL = 0x36a5440, 0x79d4bf, 0x2f58790
LABEL = b'FeeRateMapSerde'
SHARDS = ROOT / 'research/byte-windows'
FIELDS = [(11, 2, NAME), (26, 4, CALL)]
# Operand sites in FeeSchedule validation, separate from the decoder evidence.
RATES = [(0x36a2a0d, 0x4593d0, 5.), (0x36a2a1b, 0x459490, .5),
         (0x36a2a5f, 0x4592b0, 1.), (0x36a2ef3, 0x459b50, .0001),
         (0x36a2f2b, 0x459af0, .001)]


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dest(body, start, offset):
    return start + offset + 4 + struct.unpack_from('<i', body, offset)[0]


def compare(body, target, literal, start=START):
    check(len(body) == len(target) == 96, 'extent')
    check(literal == LABEL, 'name')
    pos = 0
    for offset, _, address in FIELDS:
        check(body[pos:offset] == target[pos:offset], 'non-relocation mismatch')
        check(body[offset:offset+4] == bytes(4), 'placed operand')
        check(dest(target, start, offset) == address, 'wrong referent')
        pos = offset + 4
    check(body[pos:] == target[pos:], 'tail')


def target_data():
    from elftools.elf.elffile import ELFFile
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as stream:
        check(sha(stream.read()) == SHA, 'target digest')
        elf = ELFFile(stream)
        def section(name):
            s = elf.get_section_by_name(name)
            return s['sh_addr'], s.data()
        text, code = section('.text')
        ro, data = section('.rodata')
        hdr, index = section('.eh_frame_hdr')
        eh, frame = section('.eh_frame')
    check(index[:4] == bytes([1, 27, 3, 59]), 'header format')
    extents = {}
    for off in range(12, 12 + 8 * struct.unpack_from('<I', index, 8)[0], 8):
        address, record = struct.unpack_from('<ii', index, off)
        address += hdr
        if address in (START, CALL, 0x27667a0, 0x36a1c20):
            p = record + hdr - eh
            delta, length = struct.unpack_from('<iI', frame, p+8)
            check(p >= 0 and p+8+eh+delta == address and address not in extents, 'FDE')
            extents[address] = length
    check(extents == {START: 96, CALL: 3806, 0x27667a0: 96, 0x36a1c20: 5599}, 'extents')
    def read(a, n):
        base, buf = (text, code) if a >= text else (ro, data)
        check(base <= a and a+n <= base+len(buf), 'section')
        return buf[a-base:a-base+n]
    return read


def analyze(body, literal, helper):
    read = target_data()
    target = read(START, 96)
    check(read(NAME, len(LABEL)) == literal, 'compiled string')
    compare(body, target, literal)
    # This is the exact dependency FDE called here. No credit for other copies.
    census = json.loads((BASE.parent / 'census.json').read_text())
    dep, = [w for w in census['windows'] if w['start'] == CALL]
    native = read(CALL, 3806)
    check(sha(helper) == dep['body_sha256'] and sha(native) == dep['target_body_sha256'],
          'dependency body')
    check('FeeRateMapSerde' in dep['symbol'], 'dependency type')
    masks = {i for r in dep['relocations'] for i in range(r['offset'], r['offset']+4)}
    check(len(helper) == len(native) and all(a == b or i in masks
          for i, (a, b) in enumerate(zip(helper, native))), 'dependency mismatch')
    twin = read(0x27667a0, 96)
    other = [dest(twin, 0x27667a0, off) for off, _, _ in FIELDS]
    check(other == [0x5f70d5, 0x17c4630], 'twin changed')
    check(read(other[0], 15) == LABEL and read(other[1], 3806) != native, 'twin controls')
    callers = [0x305008f, 0x30675fc, 0x3067de6, 0x31d904b, 0x337e037]
    for site in callers:
        ins = read(site, 5)
        check(ins[0] == 232 and dest(ins, site, 1) == START, 'caller')
    for site, va, value in RATES:
        check(dest(read(site, 8), site, 4) == va and read(va, 8) == struct.pack('<d', value),
              'fee schedule constant')
    return dict(task=HERE.name, target_sha256=SHA, source_sha256=sha(SOURCE.read_bytes()),
                start=START, end=START+96, body_sha256=sha(body), target_body_sha256=sha(target),
                raw_equal_bytes=sum(x == y for x, y in zip(body, target)),
                raw_differences=[i for i in range(96) if body[i] != target[i]],
                relocations=[dict(offset=o, width=4, type=k, addend=-4, target_va=hex(a))
                             for o,k,a in FIELDS], non_relocation_diffs=0,
                helper_sha256=sha(helper), target_helper_sha256=sha(native),
                literal=literal.decode(), callers=callers, validator_literals=RATES,
                uncredited_twin=dict(start=0x27667a0, references=other))


def saved():
    return ((HERE / 'body.bin').read_bytes(), LABEL,
            (BASE.parent / 'bodies.bin').read_bytes()[7872:7872+3806])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', action='store_true')
    args = parser.parse_args()
    records = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_222_0134)
    check(json.loads(json.dumps(analyze(*saved()))) == records, 'saved comparison')
    window, = [unfilled(w) for path in sorted(SHARDS.glob('*.json'))
               for w in json.loads(path.read_text()).get('windows', [])
               if w.get('target') == 'node115' and w['start'] == START]
    check((window['start'], window['end']) == (START, START+96)
          and window['source']['body_sha256'] == records['body_sha256']
          and window['target_body_sha256'] == records['target_body_sha256'], 'registry')
    if args.build:
        (ROOT / 'work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
            check(extract(build(Path(tmp))) == saved(), 'build differs')
    print(HERE.name, SHA)
    print('0x36a5440..0x36a54a0', records['raw_equal_bytes'], '/ 96 raw equal, 88/88 outside operands')
    print('PC32 FeeRateMapSerde 0x79d4bf, PLT32 deserialize_newtype_struct 0x2f58790')
    print('0x27667a0 excluded, fee validator constants verified:', len(RATES))


if __name__ == '__main__':
    main()
