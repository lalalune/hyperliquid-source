# RE-009 #3923 · Compact begin-block action counter reset

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This follows the [incoming bucket](../begin-block-guard/README.md)
through the normal return of the conditional helper. It repairs two
already modeled words in node115-abci before prepared rows execute.

## Control flow and fields

At 0x5483867 r13 holds the compact state S. A later incoming clock
moves current to previous and replaces current at 0x54838b2..0x54838d3.
The incoming quotient is compared with the old bucket even when this
rotation was skipped. At 0x5483a5b JBE skips the helper on equality or
rollback. Otherwise 0x5483a78 calls 0x54b66b0 with S at capture +0.
The callee saves S at stack +0x18 at 0x54b66ed, then reloads it into
r14 at 0x54bcbdd. The inner quotient store at S+0x4080 can be skipped.
Both paths continue to the signed date test after 0x54bcc5f returns.

At 0x54bcc64 and 0x54bcce4 the signed dword at S+0x6c (previous date)
must be less than S+0x60 (current date). Either JGE skips to 0x54bcf5a.
The intervening zero-length branch at 0x54bcc7a reaches a failure call
and UD2. The normal path updates a separate +0x4b8 field through the
pointer at S+0x7c8. The second comparison precedes the clear. XORPD at
0x54bcd34 supplies zeros to the 16-byte stores at 0x54bcd89 and
0x54bcd92. Their ranges [S+0xb38,S+0xb48) and [S+0xb48,S+0xb58)
contain the check count and successful check count. The increments at
0x560dcbc and 0x560dd1b independently identify the same two qwords.

The reset depends on the stored pair after clock handling. For example,
a clock at Jan 2 00:00:09 with previous Jan 1 stays ahead of a Jan 2
00:00:01 input. If the bucket still advances, the counters clear. They
survive when previous is also Jan 2. Conversely, an actual date change
with an equal incoming bucket skips the helper.

Both paths initialize the action tag and index at 0x5483e0e. The call
through 0x64e4f00 at 0x5483e4a consumes S+0x40c0 and the current clock.
The 0x148-stride result flows through 0x5b30f30 to 0x5863ab0, where equal
iterator bounds skip the item body at 0x5863adb. This reconstruction
assumes successful external helpers and no intervening delayed actions.
It does not model the other cleared fields, inner divisor faults, missing
book failure, nonempty delayed processing or full root equivalence.
A synthetic compact image supplies only the fields read by the Rust
fixture. No native execution, compiler match or coverage change.

## Static replay

[static.log](static.log) records selected ELF VAs, bytes, unwind spans
and selected reachability checks. The intraprocedural graph includes
both outcomes of conditional branches and all four signed offsets from
0x926a0c at each indirect jump. Calls fall through, including potential
failure calls, so unreachable results are conservative for normal return.
Zero in the omission column means no vertex removed. Symbol annotations
are stripped. Reproduce from repository root with GNU binutils 2.47.

```bash
set -eu
PYTHONPATH=tools python3 -B - <<'PY'
from bole_rate115 import load_image, SHA256
from hashlib import sha256
from struct import unpack_from
from subprocess import check_output
im = load_image()
print('Linux x86-64 #115', SHA256)
print(check_output(['objdump', '--version'], text=True).splitlines()[0])
for va in (0x5483850, 0x54b66b0, 0x3bed8a0, 0x5b30f30, 0x5863ab0):
    lo, hi = im.exact_fde(va)
    print('FDE', hex(lo), hex(hi), sha256(im.blob[im.offset(lo):im.offset(hi)]).hexdigest())
print('0x64e4f00 ->', hex(im.relative()[0x64e4f00]))
base = 0x926a0c
table = [base + v for v in unpack_from('<4i', im.blob, im.offset(base))]
print(hex(base), 'targets', *map(hex, table))
entry, end = im.exact_fde(0x54b66b0)
raw = check_output(['objdump', '-dw', '-Mintel', '--start-address='+hex(entry),
                    '--stop-address='+hex(end), 'artifacts/node/115/hl-node'], text=True)
edges, returns = {}, []
for row in raw.splitlines():
    if '\t' not in row:
        continue
    addr, code, text = row.split('\t')[:3]
    pc = int(addr[:-1], 16)
    op = text.split()[0]
    if op == 'ret':
        returns.append(pc)
    targets = []
    if op.startswith('j'):
        target = text.split()[1]
        if target == 'rdx':
            assert pc in (0x54b8ccc, 0x54b8dbb)
            targets.extend(table)
        else:
            targets.append(int(target, 16))
    if op not in ('jmp', 'ret', 'ud2', 'int3'):
        after = pc + len(bytes.fromhex(code))
        if after < end:
            targets.append(after)
    edges[pc] = targets
assert all(dst in edges for row in edges.values() for dst in row)
print('decoded', len(edges), 'ret', *map(hex, returns))
def reaches(start, stop, omit=None):
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen or pc == omit:
            continue
        if pc == stop:
            return True
        seen.add(pc)
        todo.extend(edges[pc])
    return False
for start, stop, omit in [(entry, returns[0], None), (entry, returns[0], 0x54bcc64),
                          (0x54bcc72, returns[0], 0x54bcce4),
                          (0x54bccf2, returns[0], 0x54bcd89),
                          (0x54bccf2, returns[0], 0x54bcd92),
                          (0x54bcf5a, 0x54bcd89, None)]:
    print(hex(start), 'to', hex(stop), 'without', hex(omit or 0), reaches(start, stop, omit))
PY
for range in 5483861:548386a 548388a:54838d3 54839e4:54839ff 5483a24:5483a2e \
    5483a42:5483a4a 5483a5b:5483a7d 54b66c1:54b66e1 54b66ed:54b66f2 \
    54b8c7c:54b8c89 54b8cb0:54b8cce 54b8d9f:54b8dbd 54bcbbf:54bcbf5 \
    54bcc5f:54bcca0 54bccb4:54bccba 54bccdd:54bccf2 54c1be8:54c1bfa \
    54c1e4a:54c1e55 54c1f90:54c1f92 54bcd34:54bcdad 54c058e:54c058f \
    5483e0e:5483e63 5483e7a:5483e8c 5b30ff5:5b30ffa 5863ac1:5863ae1 \
    5863fe3:5863ffc 560dcbc:560dcd8 560dd1b:560dd30; do
    objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} \
        artifacts/node/115/hl-node | grep '^ [0-9a-f]*:' | sed -E 's/ <.*$//; s/[[:space:]]+$//'
done
```

## Offline Rust replay

Base `262332a995094be9b8e0cea975efee9748667348`. With only the added
tests, [before.log](before.log) retains two failures. The original
counters survived as (13, 9) and (u64::MAX, 9). After the fix the
first successful group starts at zero and finishes at (2, 2).
[after.log](after.log) records the five passing focused cases.
[checks.log](checks.log) includes source pins, 174 passing debug tests,
the one ignored host LZ4 case replayed separately, and five passing
focused release cases. The final five negative controls each change one
condition in isolation. They use an inclusive bucket comparison, unsigned
dates, unequal dates, inclusive dates, or require clock rotation.

```bash
export RUSTDOC=$(rustup which --toolchain 1.95.0 rustdoc)
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=2
manifest=src/node115-abci/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path "$manifest" --test checkpoint_execution compact_begin -- --test-threads=1
cargo +1.95.0 test --locked --offline --manifest-path "$manifest" -- --test-threads=1
cargo +1.95.0 test --locked --offline --manifest-path "$manifest" --test checkpoint_compression -- --ignored --test-threads=1
cargo +1.95.0 test --locked --offline --manifest-path "$manifest" --release --test checkpoint_execution compact_begin -- --test-threads=1
```
