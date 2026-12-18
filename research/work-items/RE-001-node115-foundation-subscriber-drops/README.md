# RE-001 #3906 | Bounded sender cleanup in both map representations

Foundation dependencies, Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 1075ff88c9 plus the sibling foundation header-index,
lock-finalizers and counted-drops comparators. MIT. Static analysis only.
Four dependency comparisons. No first-party or acceptance gate change.

## Observations

In the out_recver capture teardown, calls at 0x5a4e8b6 and 0x5a4ea3a
use slot 0x64e72c0, RELATIVE addend 0x5a8c530. That finalizer tests
+0x6c0 against the high bit alone. The sentinel arm constructs a tree
iterator and calls 0x5251260 at 0x5a8c5ef. The other computes two spans
of 40-byte elements, calls 0x57d8c40 at 0x5a8c60f and 0x5a8c61a, then
frees storage when capacity is nonzero. 0x5a8c79c handles the trailing
span on unwind. [Offline output](offline.log) pins the actual calls.

| Complete .text FDE, end exclusive | Role inferred from compiled Rust | Raw equal | Outside fields |
| --- | --- | ---: | ---: |
| 0x5251260..0x525139c | IntoIter destruction | 283/316 | 280/280 |
| 0x51bef80..0x51bf0a9 | Its DropGuard, called at 0x5251383 | 271/297 | 269/269 |
| 0x57d8c40..0x57d8d8a | Slice destruction | 310/330 | 302/302 |
| 0x57d7ed0..0x57d7f85 | One row, called at 0x57d8d6c | 166/181 | 161/161 |

Both tree loops step via 0x51e8020, then scale the index by 16. The
row loop instead addresses the handle at +24. Both decrement the count
at handle +0x1f0. At zero they close the queue via 0x581b8c0 and test
the waker at +0x100, including a possible indirect call through +8.
The subsequent strong release uses slot 0x64e5b80, addend 0x5a8bd00.
The repeated loop in the tree guard has its own unwind exit.

## Reproduce

Run in the repository root on x86-64 Linux with Rust/Cargo 1.95.0,
Python 3, pyelftools 0.33, Capstone 5.0.7, binutils and Bash. Only
the initial locked fetch may require network access.

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml
d=research/work-items/RE-001-node115-foundation-subscriber-drops
python3 "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5a8c530 --stop-address=0x5a8c863 artifacts/node/115/hl-node
```

[Build script](build.sh) uses the locked sender probe for Tokio 1.53.1
and tikv-jemallocator 0.6.0. [up.rs](up.rs) owns channel construction.
[main.rs](main.rs) retains the consuming iterator and slice with ThinLTO,
two codegen units and overflow checks. One unit yields 116 bytes for
the slice instead of 330. Neither build is executed. To register from a
clean tree run the replay with `--register` and then `make catalogue`.

The [replay](replay.py) follows the compiled iterator shim and slice,
then follows the internal calls to the guard and row. Two compilations
agree on these four bodies, fields, symbol addresses, CFI and LSDA.
The comparison requires the entire FDE span, the same CFI instruction
bytes ignoring trailing zero padding, and equal LSDA bytes. The
[compiled bodies](bodies.bin) agree at 1,030/1,124 bytes raw and
1,012/1,012 outside 28 four-byte PLT32 and GOTPCREL fields. Each is
checked against the linked destination, including GOT addends and the
unwind PLT symbol. [Records](windows.json) retain offsets, relocation
types, addends and bindings. Short, extended and one-bit mutations at
each byte fail, including changes to masked operands. Zero complete
raw matches, four relocation-qualified matches, zero unmatched in this
selected set. No twin reuse.

## Limits

A 20-byte key, a sender plus one word, and an Arc buffer with Instant
are layout witnesses. The evidence does not identify the original types.
The [bridge retain investigation](../RE-001-i3917-bridge-retain-predicates/)
reported a mismatch for 0x57d8c40. This comparison uses a bounded Tokio
sender. It establishes no bridge ownership or predicate equivalence.

The already registered dying_next (922 built vs 938 target) and close
(450 vs 443) differ in this build. The channel Arc finalizer is 109 on
both sides. Its nested channel drop remains open. None of those helpers
is counted. Waker vtable identity, personalities, full exception tables,
placement, the enclosing finalizer and the whole component remain open.
Next compare the 205-byte channel drop at 0x5a43f70 reached from 0x5a8bd00.
