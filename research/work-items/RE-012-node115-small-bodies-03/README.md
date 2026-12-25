# RE-012 · #3927 · Reserved address ranges and one future cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; addresses are linked ELF virtual addresses. Partial
identity evidence, no gate change.

## Result

| FDE | Bytes | Raw equal | Body |
|---|---:|---:|---|
| 0x421a740 | 362 | 338 | membership of a 20-byte address in three ranges |
| 0x2a9fee0 | 122 | 109 | cleanup of the future that serves one accepted stream |

Both complete FDE ranges, 484 bytes, equal the compiled bodies outside actual
object relocations, with equal unwind programs and, for the second, an equal
exception table. Every field resolves to the address bound in
[cases.json](cases.json).

## What the bytes determine

- 0x421a740 builds both bounds of each range on the stack: one leading tag
  byte, eleven zero bytes and a big-endian 64-bit number. The half-open ranges
  are 0x30 with numbers below 1,000,000, 0x31 below 1,000,000 and 0x32 below
  99,999. The last limit is 99,999, not 100,000.
- 0x2a9fee0 has the outer state byte at +0x2e88. Unstarted, it releases a
  0xb8-byte stream through 0x2ab9750. Suspended, it follows the state at
  +0x2e78, releasing 0x2aa1c40 at +0xb8, and then the state at +0x2e72,
  releasing the same type at +0xfc0 or the time-limited form 0x2aa7210 at
  +0x1ee0. The flag at +0x2e71 is cleared after that release and on unwinding.

## Assumptions and models

The meaning of the three tags is not established. The three parts of the
future are opaque: only size, spare values of the state byte and an unwinding
cleanup are modeled, and their names are descriptive.

## Controls

`verify.py --controls` rejects flipped fixed bits, removed relocations,
exchanged or renamed symbols, changed unwind programs, shortened bodies, and a
changed exception table where one exists. Harness tests check the boundaries
of each range, neighboring tags, a nonzero middle byte and the future size.

## Reproduce

rustc 1.95.0, edition 2024, opt-level 3, ThinLTO, 16 codegen units, overflow
checks, vendored path dependencies, no network.

```sh
p=research/work-items/RE-012-node115-small-bodies-03
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml" --target-dir work/pr-test
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/verify.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The callees 0x2aa1c40 and 0x2ab9750 and the callers are not part of this
packet. Linked placement is open.
