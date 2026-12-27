"""Check the 848-byte join capture using complete post-ThinLTO symbols."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-foundation-marker-join-2b19ea0')
from replay_join import c, digest, eh_frame_records, resolve, symbol, unwind

HERE = Path(__file__).resolve().parent
ROOT, STATE, OWNERS, BLOCK = 0x2a9fba0, 0x2ac3a80, 0x2a93270, 0x2abca20
PANIC, RESUME, ARC = 0x64df4c0, 0x63f0a50, 0x64e7220
NAMES = {ROOT: '7Capture', STATE: '3F13E', OWNERS: '6Owners', BLOCK: '5Block'}
SLOTS = {PANIC: (0x1680cab, 'panic_in_cleanup'), ARC: (0x5a8eef0, 'dep::Config'),
         0x64e71d8: (0x5a8ddf0, 'dep::Queue'), 0x64e4ca8: (0x5a8c0f0, 'dep::Count'),
         0x64e7240: (0x5a8b840, 'dep::Context'), 0x64e6f20: (0x5a8ca60, 'dep::Left'),
         0x64e72b8: (0x5a8da20, 'dep::Right')}
EDGES = {
    ROOT: [STATE, OWNERS, ARC, BLOCK, OWNERS, ARC, BLOCK, RESUME, PANIC],
    OWNERS: [0x2cd9a10, 0x64e71d8, 0x64e4ca8, 0x64e71d8, 0x64e4ca8, RESUME, PANIC, PANIC],
    BLOCK: [0x2a93e20, 0x2ab92a0, 0x64e7240, 0x64e6f20, 0x64e72b8, 0x64e72b8,
            PANIC, 0x2ab92a0, 0x64e7240, 0x2ab9c50, RESUME, PANIC],
}
LEAVES = {0x2cd9a10: 'Receiver', 0x2a93e20: 'Back', 0x2ab92a0: 'Front',
          0x2ab9c50: 'Pair', RESUME: '_Unwind_Resume'}


def xrefs(t):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    before, = decoder.disasm(t.read(0x2a987db, 4), 0x2a987db)
    assert before.mnemonic == 'lea' and before.op_str == 'rdi, [rbx + 0x58]'
    for parent, site in [(0x2a98740, 0x2a987df), (0x2aaf100, 0x2aaf175),
                         (0x2b1df60, 0x2b1f007), (0x2b3aba0, 0x2b3ae14)]:
        code = t.read(parent, t.fde[parent] - parent)
        ins = next(i for i in decoder.disasm(code, parent) if i.address == site)
        assert ins.bytes[0] in (0xe8, 0xe9) and ins.size == 5 and resolve(site, ins.bytes, 1) == ROOT
        print(hex(parent), hex(site), ins.bytes.hex(), ins.mnemonic, ins.op_str)


def select(directory):
    result = {}
    for obj in map(c.Obj, sorted(directory.glob('app.app.*rcgu.o'))):
        for fn in obj.funcs:
            for va, token in NAMES.items():
                if token in fn[0] and 'drop_in_place' in fn[0] and (va != STATE or '3Box' in fn[0]):
                    assert va not in result and fn[4] == 0 and len(obj.bytes(fn[3])) == len(fn[1])
                    result[va] = obj, fn
    assert result.keys() == NAMES.keys()
    return result


def controls(code, body, rows):
    def matches(candidate):
        return (len(candidate) == len(body)
                and c.byte_progress.compare(body, candidate, rows)['relocation_qualified']
                and all(resolve(ROOT, candidate, r['offset']) == d
                        for r, d in zip(rows, EDGES[ROOT], strict=True)))
    assert matches(code)
    assert not any(map(matches, [code[1:], code + b'\0', code[1:] + b'\0']))
    for i in range(len(body)):
        altered = bytearray(code)
        altered[i] ^= 1
        assert not matches(bytes(altered))
    for r, dest in zip(rows, EDGES[ROOT], strict=True):
        i = r['offset']
        redirect = STATE if dest != STATE else OWNERS
        altered = code[:i] + struct.pack('<i', redirect-ROOT-i-4) + code[i+4:]
        assert c.byte_progress.compare(body, altered, rows)['relocation_qualified']
        assert not matches(altered)
    print('rejected 141 bit flips, 9 redirects, shift and both extent errors')


def compare(t, frames, directory):
    selected = select(directory)
    helpers = []
    pool = selected[ROOT][1][1]
    for va in (STATE, OWNERS, BLOCK, ROOT):
        o, fn = selected[va]
        body = fn[1]
        frame = frames[va]
        assert frame['end'] == t.fde[va] == va + len(body)
        code = t.read(va, len(body))
        rows = c.rows_for(fn)
        for index, (r, (off, kind, sym, add)) in enumerate(zip(rows, fn[2], strict=True)):
            key = symbol(o, sym)
            label = c.demangle([key])[0] if va != STATE else key
            r['symbol'] = label
            if va == STATE:
                continue
            dest = EDGES[va][index]
            assert add == -4 and resolve(va, code, off) == dest
            assert kind == (9 if dest in SLOTS else 4)
            if dest in selected:
                other, sub = selected[dest]
                assert key == sub[0] and o is other and sym['st_shndx'] == sub[3]
            elif dest in SLOTS:
                address, token = SLOTS[dest]
                assert t.rel[dest] == address and token in label
            else:
                assert LEAVES[dest] in label and (dest == RESUME or dest in t.fde)
            print(hex(va), off, kind, hex(dest), label)
        if va == STATE:
            assert digest(body) == '9ccffa65e4d4f4ac5772cc8802ab300b813e29254fdc6a449de5d81f06c8af15'
        else:
            assert len(rows) == len(EDGES[va])
        stats = c.byte_progress.compare(body, code, rows)
        assert stats['relocation_qualified']
        lsda = unwind(t, frame, o, fn)
        print(hex(va), hex(frame['fde']), hex(frame['lsda']), len(lsda)//2, len(body),
              stats['raw_equal_bytes'], 'raw', len(rows), 'fields', digest(body))
        entry = dict(start=va, end=frame['end'], body_sha256=digest(body),
                     target_body_sha256=digest(code), exception_table=lsda,
                     **{k: frame[k] for k in ('cie','fde','lsda')}, **stats)
        if va != ROOT:
            helpers.append(entry)
            continue
        assert len(body) == 141 and [r['offset'] for r in rows] == [15,27,47,66,91,111,123,131,137]
        controls(code, body, rows)
        entry.update(offset=0, component='foundation', dependency='rust-core',
                     symbol='Join capture '+c.demangle([fn[0]])[0], relocations=rows,
                     destinations=list(map(hex, EDGES[ROOT])))
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(pool),
               raw_equal_bytes=entry['raw_equal_bytes'], windows=[entry], uncredited_helpers=helpers)
    return pool, json.dumps(doc, indent=2).encode()+b'\n'


EXPECTED_OFFLINE_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '0x2a98740 0x2a987df e8bc730000 call 0x2a9fba0', '0x2aaf100 0x2aaf175 e9260affff jmp 0x2a9fba0', '0x2b1df60 0x2b1f007 e8940bf8ff call 0x2a9fba0', '0x2b3aba0 0x2b3ae14 e8874df6ff call 0x2a9fba0', '0x2ac3a80 0x117a918 0x25c324 276 3464 3087 raw 96 fields 9ccffa65e4d4f4ac5772cc8802ab300b813e29254fdc6a449de5d81f06c8af15', '0x2a93270 8 4 0x2cd9a10 <app::Receiver as core::ops::drop::Drop>::drop', '0x2a93270 26 9 0x64e71d8 <alloc::sync::Arc<dep::Queue>>::drop_slow', '0x2a93270 56 9 0x64e4ca8 <alloc::sync::Arc<dep::Count>>::drop_slow', '0x2a93270 90 9 0x64e71d8 <alloc::sync::Arc<dep::Queue>>::drop_slow', '0x2a93270 113 9 0x64e4ca8 <alloc::sync::Arc<dep::Count>>::drop_slow', '0x2a93270 121 4 0x63f0a50 _Unwind_Resume', '0x2a93270 127 9 0x64df4c0 core::panicking::panic_in_cleanup', '0x2a93270 133 9 0x64df4c0 core::panicking::panic_in_cleanup', '0x2a93270 0x1170080 0x255fbc 36 137 106 raw 8 fields e92928a33abec87ea9b7607a562d92309054acd1d9305a8e95256b4fc6fe6836', '0x2abca20 15 4 0x2a93e20 <app::Back as core::ops::drop::Drop>::drop', '0x2abca20 23 4 0x2ab92a0 <app::Front as core::ops::drop::Drop>::drop', '0x2abca20 49 9 0x64e7240 <alloc::sync::Arc<dep::Context>>::drop_slow', '0x2abca20 84 9 0x64e6f20 <alloc::sync::Arc<dep::Left>>::drop_slow', '0x2abca20 120 9 0x64e72b8 <alloc::sync::Arc<dep::Right>>::drop_slow', '0x2abca20 160 9 0x64e72b8 <alloc::sync::Arc<dep::Right>>::drop_slow', '0x2abca20 168 9 0x64df4c0 core::panicking::panic_in_cleanup', '0x2abca20 189 4 0x2ab92a0 <app::Front as core::ops::drop::Drop>::drop', '0x2abca20 215 9 0x64e7240 <alloc::sync::Arc<dep::Context>>::drop_slow', '0x2abca20 230 4 0x2ab9c50 core::ptr::drop_in_place::<app::Pair>', '0x2abca20 238 4 0x63f0a50 _Unwind_Resume', '0x2abca20 244 9 0x64df4c0 core::panicking::panic_in_cleanup', '0x2abca20 0x117914c 0x25b5bc 52 248 200 raw 12 fields 76e8aef5ce52032ff7d600e0f688f9f5aa297ef7b2b16d40888d222fa6f8badd', '0x2a9fba0 15 4 0x2ac3a80 core::ptr::drop_in_place::<alloc::boxed::Box<app::Outer<app::F13>>>', '0x2a9fba0 27 4 0x2a93270 core::ptr::drop_in_place::<app::Owners>', '0x2a9fba0 47 9 0x64e7220 <alloc::sync::Arc<dep::Config>>::drop_slow', '0x2a9fba0 66 4 0x2abca20 core::ptr::drop_in_place::<app::Block>', '0x2a9fba0 91 4 0x2a93270 core::ptr::drop_in_place::<app::Owners>', '0x2a9fba0 111 9 0x64e7220 <alloc::sync::Arc<dep::Config>>::drop_slow', '0x2a9fba0 123 4 0x2abca20 core::ptr::drop_in_place::<app::Block>', '0x2a9fba0 131 4 0x63f0a50 _Unwind_Resume', '0x2a9fba0 137 9 0x64df4c0 core::panicking::panic_in_cleanup', '0x2a9fba0 0x1172c34 0x25798c 36 141 108 raw 9 fields 9349043b759078bcdf971a77f25df2ab55cf1997f2a55c751e24f39cd32f632d', 'rejected 141 bit flips, 9 redirects, shift and both extent errors', '0x2ac3a80 0x117a918 0x25c324 276 3464 3087 raw 96 fields 9ccffa65e4d4f4ac5772cc8802ab300b813e29254fdc6a449de5d81f06c8af15', '0x2a93270 8 4 0x2cd9a10 <app::Receiver as core::ops::drop::Drop>::drop', '0x2a93270 26 9 0x64e71d8 <alloc::sync::Arc<dep::Queue>>::drop_slow', '0x2a93270 56 9 0x64e4ca8 <alloc::sync::Arc<dep::Count>>::drop_slow', '0x2a93270 90 9 0x64e71d8 <alloc::sync::Arc<dep::Queue>>::drop_slow', '0x2a93270 113 9 0x64e4ca8 <alloc::sync::Arc<dep::Count>>::drop_slow', '0x2a93270 121 4 0x63f0a50 _Unwind_Resume', '0x2a93270 127 9 0x64df4c0 core::panicking::panic_in_cleanup', '0x2a93270 133 9 0x64df4c0 core::panicking::panic_in_cleanup', '0x2a93270 0x1170080 0x255fbc 36 137 106 raw 8 fields e92928a33abec87ea9b7607a562d92309054acd1d9305a8e95256b4fc6fe6836', '0x2abca20 15 4 0x2a93e20 <app::Back as core::ops::drop::Drop>::drop', '0x2abca20 23 4 0x2ab92a0 <app::Front as core::ops::drop::Drop>::drop', '0x2abca20 49 9 0x64e7240 <alloc::sync::Arc<dep::Context>>::drop_slow', '0x2abca20 84 9 0x64e6f20 <alloc::sync::Arc<dep::Left>>::drop_slow', '0x2abca20 120 9 0x64e72b8 <alloc::sync::Arc<dep::Right>>::drop_slow', '0x2abca20 160 9 0x64e72b8 <alloc::sync::Arc<dep::Right>>::drop_slow', '0x2abca20 168 9 0x64df4c0 core::panicking::panic_in_cleanup', '0x2abca20 189 4 0x2ab92a0 <app::Front as core::ops::drop::Drop>::drop', '0x2abca20 215 9 0x64e7240 <alloc::sync::Arc<dep::Context>>::drop_slow', '0x2abca20 230 4 0x2ab9c50 core::ptr::drop_in_place::<app::Pair>', '0x2abca20 238 4 0x63f0a50 _Unwind_Resume', '0x2abca20 244 9 0x64df4c0 core::panicking::panic_in_cleanup', '0x2abca20 0x117914c 0x25b5bc 52 248 200 raw 12 fields 76e8aef5ce52032ff7d600e0f688f9f5aa297ef7b2b16d40888d222fa6f8badd', '0x2a9fba0 15 4 0x2ac3a80 core::ptr::drop_in_place::<alloc::boxed::Box<app::Outer<app::F13>>>', '0x2a9fba0 27 4 0x2a93270 core::ptr::drop_in_place::<app::Owners>', '0x2a9fba0 47 9 0x64e7220 <alloc::sync::Arc<dep::Config>>::drop_slow', '0x2a9fba0 66 4 0x2abca20 core::ptr::drop_in_place::<app::Block>', '0x2a9fba0 91 4 0x2a93270 core::ptr::drop_in_place::<app::Owners>', '0x2a9fba0 111 9 0x64e7220 <alloc::sync::Arc<dep::Config>>::drop_slow', '0x2a9fba0 123 4 0x2abca20 core::ptr::drop_in_place::<app::Block>', '0x2a9fba0 131 4 0x63f0a50 _Unwind_Resume', '0x2a9fba0 137 9 0x64df4c0 core::panicking::panic_in_cleanup', '0x2a9fba0 0x1172c34 0x25798c 36 141 108 raw 9 fields 9349043b759078bcdf971a77f25df2ab55cf1997f2a55c751e24f39cd32f632d', 'rejected 141 bit flips, 9 redirects, shift and both extent errors', 'shifted Arc b5a3bb3eedcd6cd80e0cfbb50ca489c4381764487ba70979a61ac90ec3b6a00e [34, 44, 98, 108]', 'bodies.bin 9349043b759078bcdf971a77f25df2ab55cf1997f2a55c751e24f39cd32f632d', 'census.json 77bdcb86b6b4ffc147e883e9429d577af71b62b423876b502b3ef93385cb3da9']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=3)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert len({p.resolve() for p in args.dirs}) == 3
    t = c.Target()
    print(c.SHA)
    cies, fs = eh_frame_records(t.raw)
    frames = {f['start']: f for f in fs}
    for va in NAMES:
        assert cies[frames[va]['cie']]['personality_slot'] == 0x64efa28
    xrefs(t)
    first, second = [compare(t, frames, d) for d in args.dirs[:2]]
    assert first == second
    shifted = select(args.dirs[2])[ROOT][1]
    result = c.byte_progress.compare(shifted[1], t.read(ROOT, 141), c.rows_for(shifted))
    assert result['non_relocation_difference_offsets'] == [34, 44, 98, 108]
    print('shifted Arc', digest(shifted[1]), result['non_relocation_difference_offsets'])
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, digest(data))


if __name__ == '__main__':
    main()
