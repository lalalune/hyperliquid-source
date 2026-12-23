"""RE-007 #3916. Static placement of both cap promotion collectors."""
from pathlib import Path
import json
import struct
import sys
from hashlib import sha256

import capstone

family = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(family / 'RE-001-node115-alt-l1map-library'))
import rebuild as lib


def digest(data):
    return sha256(data).hexdigest()


def calls(code):
    result = []
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    end = 0
    for ins in decoder.disasm(code, 0):
        end = ins.address + ins.size
        if ins.mnemonic == 'call':
            assert ins.bytes[:-4] in (b'\xe8', b'\xff\x15')
            result.append(end - 4)
    assert end == len(code)
    return result


def main():
    target = lib.insert.Target()
    print('RE-007 #115', lib.insert.SHA, capstone.__version__)
    packet = json.loads((lib.HERE / 'records.json').read_bytes())
    fn = packet['functions'][5]
    assert packet['target_sha256'] == lib.insert.SHA
    code, rows, table = lib.rows.describe(lib.functions(Path(sys.argv[1]))[fn['symbol']])
    assert rows == fn['relocations'] and table.hex() == fn['exception_table']
    assert len(code) == 407 and calls(code) == [x['offset'] for x in rows]
    print('object', fn['symbol'], digest(code), table.hex(), rows)
    # Two other instantiations share the direct helper calls and allocator slots.
    pool = {}
    for sibling in (0x23a34c0, 0x516bc70):
        _, refs = lib.compare(target, sibling, code, rows, table)
        print('peer', hex(sibling), refs)
        for row, ref in zip(rows, refs, strict=True):
            sym = row['symbol']
            place = int(ref.get('slot', ref['destination']), 16)
            pool.setdefault(sym, set()).add(place)
            if 'driftsort_main' in sym:
                anchor = target.relative[place]
                template = target.body(anchor)
                mask = {i+j for i in calls(template) for j in range(4)}
                assert len(template) == 272 and len(mask) == 32
                print('sort peer', hex(anchor), digest(template), sorted(mask))
                for slot, dest in target.relative.items():
                    if dest not in target.fdes or target.fdes[dest]['end'] - dest != len(template):
                        continue
                    other = target.body(dest)
                    if all(a == b or i in mask for i, (a, b) in enumerate(zip(template, other))):
                        pool[sym].add(slot)
    for caller, start in [(0x2dbefa0, 0x23b0ae0), (0x4dd3d10, 0x5168930)]:
        call = target.body(caller)[478:483]
        assert call[0] == 232 and caller+483+struct.unpack('<i', call[1:])[0] == start
        print('xref', hex(caller+478), call.hex(), hex(start))
        body = target.body(start)
        placed = bytearray(code)
        for sym, choices in pool.items():
            good = []
            for address in sorted(choices):
                fields = {}
                for row in rows:
                    if row['symbol'] != sym:
                        continue
                    off = row['offset']
                    assert row['kind'] in (4, 9) and row['addend'] == -4
                    assert code[off:off+4] == bytes(4)
                    fields[off] = struct.pack('<i', address-4-start-off)
                bad = [i for i, b in fields.items() if body[i:i+4] != b]
                print('trial', hex(address), [(i, b.hex()) for i, b in fields.items()], bad)
                if not bad:
                    good.append(fields)
            solution, = good
            for off, value in solution.items():
                placed[off:off+4] = value
        assert placed == body
        _, refs = lib.compare(target, start, code, rows, table)
        for ref in refs:
            dest = int(ref['destination'], 16)
            print('chosen', ref, digest(target.body(dest)) if dest in target.fdes else 'external extent')
        print('equal', hex(start), hex(start+len(body)), sum(a == b for a,b in zip(code, body)),
              len(body), digest(placed), digest(body), placed.hex())
        for off in [0] + calls(code):
            wrong = placed.copy()
            wrong[off] ^= 1
            assert wrong != body
            print('reject', off, digest(wrong))


if __name__ == '__main__':
    main()
