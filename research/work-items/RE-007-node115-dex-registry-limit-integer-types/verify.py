"""Recover the integer type of each Hip3Limits field from the #115 JSON decoder's array path.

visit_seq reads the six fields in declaration order. Each field's reader is named by
the `expecting` text behind its vtable, so call order gives field -> Rust type.
"""
import json, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-007-node115-dex-registry-identity-batch-4'))
import verify as b4
bp = b4.bp

READERS = {0x1d772e0: 'u64', 0x1d77620: 'usize', 0x1e3e440: 'a nonzero u64'}
FIELDS = ['total_oi_cap2', 'oi_sz_cap_per_perp', 'max_transfer_ntl2', 'max_under_initial_margin_transfer_ntl2',
          'daily_px_range', 'max_n_users_with_positions']
HAS_NEXT = 0x1dbe700  # SeqAccess::next_element_seed::has_next_element
LIMITS, STATE = 0x1f17dc0, 0x1e53280


def listing(t, start):
    out = subprocess.check_output(['objdump', '-d', '-Mintel', '--no-show-raw-insn', f'--start-address={start:#x}',
                                   f'--stop-address={t.fde[start]:#x}', b4.IMAGE], text=True)
    return [(int(m[1], 16), m[2]) for m in re.finditer(r'^ *([0-9a-f]+):\t(.*)$', out, re.M)]


def calls(ins):
    for i, (va, s) in enumerate(ins):
        m = re.match(r'call\s+([0-9a-f]+)\b', s)
        if m: yield i, va, int(m[1], 16)


def expecting(t, reader):
    """Texts written by every `expecting` function reachable through the reader's vtables."""
    found = set()
    for _, s in listing(t, reader):
        m = re.search(r'^lea .*# ([0-9a-f]+)', s)
        if not m or t.sec(int(m[1], 16)) != '.data.rel.ro': continue
        fmt = t.got.get(int(m[1], 16) + 24)
        if fmt not in t.fde: continue
        body = listing(t, fmt)
        ptr = [int(x[1], 16) for _, s in body if (x := re.search(r'^lea .*# ([0-9a-f]+)', s)) and t.sec(int(x[1], 16)) == '.rodata']
        size = [int(x[1], 16) for _, s in body if (x := re.match(r'mov\s+edx,0x([0-9a-f]+)$', s))]
        if len(ptr) == len(size) == 1: found.add(t.read(ptr[0], size[0]).decode())
    return found


def follow(ins, i, want, limit=60):
    """Next call in `want` along the fall-through and unconditional-jump path after a call."""
    at = {va: k for k, (va, _) in enumerate(ins)}
    seen, todo, hit = set(), [(i + 1, 0)], set()
    while todo:
        k, depth = todo.pop()
        if k in seen or depth > limit or k >= len(ins): continue
        seen.add(k)
        va, s = ins[k]
        m = re.match(r'call\s+([0-9a-f]+)\b', s)
        if m and int(m[1], 16) in want: hit.add((k, int(m[1], 16))); continue
        if m or s.startswith(('ret', 'ud2')): continue
        j = re.match(r'(j\w+)\s+([0-9a-f]+)\b', s)
        if j and int(j[2], 16) in at: todo.append((at[int(j[2], 16)], depth + 1))
        if not (j and j[1] == 'jmp'): todo.append((k + 1, depth + 1))
    return hit


def seq_types(t, start):
    """Reader reached from each has_next_element call, ordered by the chain between them."""
    ins = listing(t, start)
    seq = [(i, va) for i, va, d in calls(ins) if d == HAS_NEXT]
    reads = {i: follow(ins, i, set(READERS)) for i, _ in seq}
    nxt = {i: {k for r, _ in reads[i] for k, _ in follow(ins, r, {HAS_NEXT})} for i, _ in seq}
    first, = [i for i, _ in seq if not any(i in n for j, n in nxt.items() if j != i)]
    order, cur = [], first
    while cur is not None and len(order) <= len(seq):
        kinds = {READERS[d] for _, d in reads[cur]}
        bp.require(len(kinds) == 1, f'{start:#x}: ambiguous reader after {ins[cur][0]:#x}: {kinds}')
        order.append((hex(ins[cur][0]), kinds.pop()))
        n = nxt[cur]
        bp.require(len(n) <= 1, f'{start:#x}: branching element chain')
        cur = next(iter(n), None)
    return order


def main():
    t = b4.Target()
    texts = {hex(r): sorted(expecting(t, r)) for r in READERS}
    bp.require(texts == {hex(r): [v] for r, v in READERS.items()}, f'expecting text {texts}')
    order = seq_types(t, LIMITS)
    bp.require([k for _, k in order] == ['u64'] * 4 + ['a nonzero u64', 'usize'], f'field types {order}')
    state = {READERS[d] for _, _, d in calls(listing(t, STATE)) if d in READERS}
    bp.require(state == {'usize'}, f'Hip3State integer readers {state}')
    result = dict(work_item=HERE.name, target_sha256=b4.SHA, readers=texts, hip3_state_integer_reader='usize',
                  hip3_limits=[dict(field=f, element_call=c, expecting=k) for f, (c, k) in zip(FIELDS, order)])
    data = json.dumps(result, indent=1, sort_keys=True) + '\n'
    if '--write' in sys.argv: (HERE / 'records.json').write_text(data)
    else: bp.require((HERE / 'records.json').read_text() == data, 'stale records.json')
    for row in result['hip3_limits']: print(row['field'], row['element_call'], row['expecting'])
    print('Hip3State integer reader: usize')


if __name__ == '__main__':
    main()
