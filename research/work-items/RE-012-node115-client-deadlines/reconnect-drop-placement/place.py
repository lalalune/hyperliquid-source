"""Static placement of retained rustc functions in the #115 ELF layout."""
import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[1]
NODE = ITEMS.parents[1] / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Fixed external layout. Distinguish the erased Arc specializations by testing both.
SOCKET, TIMEOUT = 0x5a41f10, 0x5a419f0
HANDLE = (0x64dfdc8, 0x64dfdb8)
SLOTS = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab,
         HANDLE[0]: 0x5ce8da0, HANDLE[1]: 0x5ce86d0}
NAMES = {'TcpStream..connect$LT$': SOCKET, 'Timeout$LT$net_utils': TIMEOUT,
         'connect_mio..': 0x5a5be00, 'io..error..Error': 0x5a4b8f0,
         '_Unwind_Resume': 0x63f0a50, '_rjem_sdallocx': 0x64df4a0,
         'panic_in_cleanup': 0x64df4c0, 'runtime..Timer': 0x5a52490,
         'sleep..Sleep': 0x5a423a0}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def image():
    data = NODE.read_bytes()
    assert sha(data) == SHA
    # #115 .eh_frame_hdr, data-relative table and pcrel sdata4 FDEs
    h = 0xb9ea40
    assert data[h:h+4] == bytes.fromhex('011b033b')
    count, = struct.unpack_from('<I', data, h+8)
    fdes = {}
    for start, off in struct.iter_unpack('<ii', data[h+12:h+12+8*count]):
        pc, f = h+start, h+off
        delta, size = struct.unpack_from('<iI', data, f+8)
        assert f+8+delta == pc and pc not in fdes
        fdes[pc] = (size, f)
    rel = {slot: addr for slot, kind, addr in
           struct.iter_unpack('<QQq', data[0x6be8:0x16a8b0]) if kind == 8}
    assert all(rel[s] == a and a in fdes for s, a in SLOTS.items())
    return data, fdes, rel


def inputs(item, pc):
    base = ITEMS / ('RE-012-node115-' + item)
    report = json.loads((base/'records.json').read_text())
    assert report['target_sha256'] == SHA
    row, = (r for r in report['records'] if r['start'] == pc)
    obj = bytes.fromhex((base/'rebuilt.hex').read_text())
    pos = row['source_offset']
    src = obj[pos:pos+row['source_size']]
    assert sha(src) == row['source_body_sha256']
    return src, row


def link(src, va, fields):
    out = bytearray(src)
    for off, value in fields:
        struct.pack_into('<i', out, off, value-va-off)
    return bytes(out)


def compare(data, fdes, src, row, layouts):
    n, pc = len(src), row['start']
    assert n == fdes[pc][0] == row['end']-pc
    target = data[pc-4096:pc-4096+n]
    assert sha(target) == row['target_body_sha256']
    trials = []
    for va, (size, _) in fdes.items():
        if size != n or not 0x1419300 <= va <= 0x63f0a00-n:
            continue
        for k, fields in enumerate(layouts):
            candidate = link(src, va, fields)
            actual = data[va-4096:va-4096+n]
            diff = sum(x != y for x, y in zip(candidate, actual))
            trials.append([hex(va), k, diff])
    hits = [(a, k) for a, k, d in trials if d == 0]
    assert (hex(pc), 0) in hits, hits
    fields = layouts[0]
    for i, (off, value) in enumerate(fields):
        wrong = fields.copy()
        wrong[i] = (off, value+1)
        assert link(src, pc, wrong) != target
    linked = link(src, pc, fields)
    for i in range(n):
        bad = bytearray(linked)
        bad[i] ^= 1
        assert bad != target
    raw = sum(x == y for x, y in zip(src, target))
    print(hex(pc), 'raw', raw, 'placed', n, 'fields', len(fields),
          'trials', len(trials), 'hits', hits)
    return dict(start=pc, end=pc+n, fde=fdes[pc][1], symbol=row['symbol'],
                source_sha256=sha(src), raw_equal=raw, fields=fields,
                placed_sha256=sha(linked), target=target.hex(), trials=trials,
                hits=hits, bad_fields_rejected=len(fields), bad_bytes_rejected=n), linked


def main():
    data, fdes, _ = image()
    output, blob = [], bytearray()
    for pc in (0x5a5b2e0, 0x5a485d0, 0x5a47e40, TIMEOUT, SOCKET):
        src, row = inputs('tcp-client' if pc == SOCKET else 'client-deadlines', pc)
        layouts = []
        for handles in ([HANDLE, HANDLE[::-1]] if pc == TIMEOUT else [()]):
            arcs = iter(handles)
            fields = []
            for r, b in zip(row['relocations'], row['bindings'], strict=True):
                name = b['object_symbol']
                if 'drop_slow' in name:
                    addr = next(arcs)
                else:
                    addr, = (v for k, v in NAMES.items() if k in name)
                off = r['offset']
                assert off == b['offset'] and r['addend'] == -4
                assert r['kind'] == (9 if addr in SLOTS else 4)
                assert addr in SLOTS or addr in fdes or addr == 0x63f0a50
                assert src[off:off+4] == bytes(4)
                fields.append((off, addr-4))
            layouts.append(fields)
        result, linked = compare(data, fdes, src, row, layouts)
        result['offset'] = len(blob)
        output.append(result)
        blob.extend(linked)
    (HERE/'placed.bin').write_bytes(blob)
    (HERE/'results.json').write_text(json.dumps(output, indent=1, sort_keys=True)+'\n')
    print('target', SHA, 'FDEs', len(fdes), 'image', sha(blob))


if __name__ == '__main__':
    main()
