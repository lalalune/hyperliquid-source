"""Rebuild and validate the drop at 0x2a94e10, never running the probe."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-foundation-marker-join-2b19ea0')
from replay_join import c, digest, eh_frame_records, resolve, symbol, unwind

HERE = Path(__file__).resolve().parent
ROOT = 0x2a94e10
END = 0x2a9500b
EDGES = [
    (0x64dfdc8, 'dep::Wall', 0x5ce8da0),
    (0x2ac6e40, 'app::Stream', None),
    (0x2ac0500, 'app::Exchange as', None),
    (0x64dfdb8, 'dep::Mono', 0x5ce86d0),
    (0x2abc7e0, 'app::Timer', None),
    (0x2a9d0a0, 'app::Transfer as', None),
    (0x2a991a0, 'app::ExchangeStep', None),
    (0x2aa3f90, 'app::TransferStep', None),
    (0x64df4a0, '_rjem_sdallocx', 0x635de30),
    (0x2abc7e0, 'app::Timer', None),
    (0x64df4c0, 'panic_in_cleanup', 0x1680cab),
    (0x64df4a0, '_rjem_sdallocx', 0x635de30),
    (0x63f0a50, '_Unwind_Resume', None),
]


def callers(t):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent, sites in [(0x2ac2050, [0x2ac2086]), (0x2af45f0, [0x2af4d3e, 0x2af6057, 0x2af618e])]:
        code = t.read(parent, t.fde[parent]-parent)
        ins = {i.address: i for i in decoder.disasm(code, parent)}
        for addr in sites:
            i = ins[addr]
            assert i.bytes[0] == 0xe8 and resolve(addr, i.bytes, 1) == ROOT
            print(hex(parent), hex(addr), i.bytes.hex(), i.mnemonic, i.op_str)
        if parent == 0x2ac2050:
            assert ins[0x2ac2076].op_str == 'byte ptr [rbx + 0x10b8], 3'
            assert ins[0x2ac207f].op_str == 'rdi, [rbx + 0xb8]'


def select(directory):
    (obj, fn), = [(o, fn) for o in map(c.Obj, sorted(directory.glob('app.app.*rcgu.o')))
                  for fn in o.funcs if '5cycle' in fn[0] and 'drop_in_place' in fn[0]]
    assert fn[4] == 0 and obj.bytes(fn[3]) == fn[1] and len(fn[1]) == END-ROOT
    return obj, fn


def controls(t, code, body, rows):
    def qualified(candidate):
        return (len(candidate) == len(body)
                and c.byte_progress.compare(body, candidate, rows)['relocation_qualified'])

    def bound(candidate):
        return qualified(candidate) and all(
            resolve(ROOT, candidate, row['offset']) == dst
            for row, (dst, _, _) in zip(rows, EDGES, strict=True))

    assert bound(code)
    assert not any(map(bound, [code[1:], code+b'\0', t.read(ROOT+1, len(code))]))
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        assert not bound(bytes(changed))
    for row, (dst, _, slot) in zip(rows, EDGES, strict=True):
        other = next(a for a, _, s in EDGES if a != dst and bool(s) == bool(slot))
        i = row['offset']
        alternative = code[:i] + struct.pack('<i', other-ROOT-i-4) + code[i+4:]
        assert qualified(alternative) and not bound(alternative)
    peers = [a for a in t.bylen[len(body)] if 0x28182e0 <= a < 0x372eed0]
    assert [a for a in peers if qualified(t.read(a, len(body)))] == [ROOT]
    print(len(peers), 'same-size lane FDEs, one match. Rejected 507 flips, 13 redirects, shift and both lengths')


def compare(t, frame, directory):
    obj, fn = select(directory/'outlined')
    code, body = t.read(ROOT, END-ROOT), fn[1]
    rows = c.rows_for(fn)
    for row, (off, kind, s, add), (dst, token, address) in zip(rows, fn[2], EDGES, strict=True):
        name, = c.demangle([symbol(obj, s)])
        assert token in name and add == -4 and resolve(ROOT, code, off) == dst
        if address is None:
            assert kind == 4 and (dst in t.fde or name == '_Unwind_Resume')
        else:
            assert kind == 9 and t.rel[dst] == address
        row['symbol'] = name
        print(off, kind, add, hex(dst), hex(address or 0), name)
    stats = c.byte_progress.compare(body, code, rows)
    assert stats['relocation_qualified'] and stats['raw_equal_bytes'] == 465
    lsda = unwind(t, frame, obj, fn)
    assert len(lsda) == 144
    print(hex(ROOT), hex(frame['fde']), hex(frame['lsda']), '72 LSDA bytes')
    controls(t, code, body, rows)
    _, bad = select(directory/'larger')
    mismatch = c.byte_progress.compare(bad[1], code, c.rows_for(bad))
    assert mismatch['non_relocation_difference_offsets'] == [236, 237, 329]
    print('larger capture', digest(bad[1]), mismatch['non_relocation_difference_offsets'])
    record = dict(start=ROOT, end=END, offset=0, component='foundation', dependency='rust-core',
                  symbol='Startup cycle '+c.demangle([fn[0]])[0], body_sha256=digest(body),
                  target_body_sha256=digest(code), relocations=rows, exception_table=lsda,
                  destinations=[hex(d) for d, _, _ in EDGES], **stats,
                  **{k: frame[k] for k in ('cie', 'fde', 'lsda')})
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=stats['raw_equal_bytes'], windows=[record])
    return body, json.dumps(doc, indent=2).encode()+b'\n'


EXPECTED_PLAN_EXACT = {'prefix': 'node115-foundation-startup-cycle-'}

def plan_exact_mismatch(value):
    return None if value == EXPECTED_PLAN_EXACT else 'plan.json'

EXPECTED_CYCLE_EXACT = ['// MIT. Opaque leaves represent calls with unknown effects. Only drop glue is compared.', 'macro_rules! opaque {', '    ($name:ident,$n:expr,$id:expr) => {', '        struct $name([u64; $n]);', '        impl Drop for $name {', '            #[inline(never)]', '            fn drop(&mut self) {', '                unsafe { sink($id, self as *mut _ as P) }', '            }', '        }', '        impl Future for $name {', '            type Output = ();', "            fn poll(self: Pin<&mut Self>, _: &mut Cx<'_>) -> Poll<()> {", '                Poll::Pending', '            }', '        }', '    };', '}', '#[cfg(not(larger))]', 'opaque!(Exchange, 156, 10);', '#[cfg(larger)]', 'opaque!(Exchange, 157, 10);', 'opaque!(ExchangeStep, 174, 11);', 'opaque!(Transfer, 135, 12);', 'opaque!(TransferStep, 147, 13);', 'opaque!(Stream, 284, 14);', 'extern "Rust" {', '    fn exchange_step(e: Exchange) -> ExchangeStep;', '    fn transfer_step(e: Transfer) -> TransferStep;', '}', 'async fn exchange0(e: Exchange) {', '    let b = black_box(0u8);', '    #[cfg(not(larger))]', '    let extra = black_box([0u64; 4]);', '    #[cfg(larger)]', '    let extra = black_box([0u64; 3]);', '    unsafe { exchange_step(e) }.await;', '    black_box(extra);', '    black_box(b);', '}', 'async fn exchange1(copy: [u64; 3], e: Exchange, #[cfg(not(larger))] tail: u64) {', '    exchange0(e).await', '}', 'async fn first(copy: [u64; 3], d: u16, f: u8) {', '    #[cfg(not(larger))]', '    exchange1(copy, Exchange([0; 156]), 0).await;', '    #[cfg(larger)]', '    exchange1(copy, Exchange([0; 157])).await;', '    let value = black_box(1u64);', '    let p = unsafe { failure() };', '    let q = unsafe { failure() };', '    let r = unsafe { failure() };', '    black_box((p, q, r));', '    Stream([0; 284]).await;', '    black_box(value);', '}', 'async fn transfer0(e: Transfer) {', '    let b = black_box(0u8);', '    unsafe { transfer_step(e) }.await;', '    black_box(b);', '}', 'async fn transfer1(e: Transfer, copy: [u64; 5]) {', '    transfer0(e).await', '}', 'async fn transfer2(copy: [u64; 11]) {', '    transfer1(Transfer([0; 135]), [0; 5]).await', '}', 'async fn transfer3() {', '    transfer2([0; 11]).await', '}', 'async fn cycle() {', '    let vec = Vec::<u32>::new();', '    let copy = black_box([0u64; 8]);', '    first([0; 3], 0, 0).await;', '    transfer3().await;', '    let value = black_box([0u64; 3]);', '    sleep_outer().await;', '    black_box((value, &vec, copy));', '}', 'fn cycle_drop<T>(_: fn() -> T) -> unsafe fn(*mut T) {', '    const {', '        assert!(std::mem::size_of::<T>() == 4096);', '    }', '    std::ptr::drop_in_place::<T>', '}', '#[no_mangle]', 'pub fn expose_cycle() -> *const () {', '    cycle_drop(cycle) as *const ()', '}']

def cycle_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CYCLE_EXACT else 'cycle.rs'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if plan_exact_mismatch(_exact_json.load(open(_exact_dir / 'plan.json'))):
        raise AssertionError('plan.json exact mismatch')
    if cycle_exact_mismatch(open(_exact_dir / 'cycle.rs').read().splitlines()):
        raise AssertionError('cycle.rs exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs', type=Path, nargs=2)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t = c.Target()
    print(c.SHA)
    callers(t)
    cies, fs = eh_frame_records(t.raw)
    frame, = [f for f in fs if f['start'] == ROOT]
    assert frame['end'] == t.fde[ROOT] == END
    assert cies[frame['cie']]['personality_slot'] == 0x64efa28
    first, second = [compare(t, frame, d) for d in args.dirs]
    assert first == second
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, digest(data))


if __name__ == '__main__':
    main()
