# RE-010 · Special addresses in the class check

Component `action-dispatch`. Static analysis of Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which callers bypass the user-class lookup after the
asset keys have been reconciled.

## Observations

All 92 central wrappers in [the admission call list](../RE-010-node115-dispatch-admission/calls.tsv)
have a call to 0x2c206b0. The verifier checks each complete FDE, its hash
and that call. The class check handles zero separately. Its call at
0x2c2093a uses slot 0x64e7a98, relocated to 0x4200710. This predicate
loads the address enumerator through 0x64e7140 and calls it via r15
at 0x420073d. It compares all 20 bytes and exits on the first match.

The table at 0x7c7548 indexes 30 distinct blocks of 0x4200a50. Each
stores the first 16 bytes and an immediate dword. Twenty-nine read a
literal. The all-ones case uses pcmpeqd and a final dword of 0xffffffff.
The [independent key list](../RE-021-scaled-precompile-route-115/iterator-cases.json)
agrees on every table entry, case, data address, store and key. In
particular the suffix order starts 0x0800, 0x0813, 0x0801.

The remaining comparisons use unsigned byte order over entire addresses.
A range endpoint has the indicated first byte, eleven zeros and an
eight-byte big-endian suffix. The lower bound is inclusive.

| First byte | First suffix | Excluded suffix |
|---|---:|---:|
| 20, 32, 50 (hex) | 0 | 99,999 |
| 30, 31 (hex) | 0 | 1,000,000 |
| 40 (hex) | 1 | 2,000 |

Five families are inlined. The final branch supplies family index 5
to 0x4200d90. The two table loads there refer to 0x7c75c0. Masks 0x29
and 6 exclude index 4, which constructs the 0x40 endpoints directly.
Thus the instructions at 0x4200df5 and 0x4200df7, although targeted by
the table, are unreachable with the six defined indices.

## Reconstruction and limits

The public predicate in `src/action-dispatch/src/checks` now follows
the iterator and range order. The names and enum types are inferred.
The verifier compiles those two modules as separate Rust units via
`main.rs`. This isolates the call boundary. It compares ET_REL FUNC
sections against complete FDEs and resolves all fields separately.
Only four-byte PC32, PLT32 and GOTPCREL operands with addend −4 are
masked. No other bytes are normalized.

| FDE | Target bytes | Rust bytes | Raw equal | Equal outside relocations |
|---|---:|---:|---:|---:|
| 0x4200a50 | 825 | 825 | 705 | 705 / 705 |
| 0x4200710 | 690 | 690 | 644 | 642 / 642 |
| 0x4200d90 | 249 | 248 | — | — |

The unequal helper differs in register allocation, table destinations
and store order and gets no byte credit. The data-only interpreter
checks each version using its own table entries, intercepting table
base loads and imported memcmp calls after verifying the references.
All 42 pairs agree on argument bytes, comparison count and return.
Index 5 is the only observed input to this helper from 0x4200710.
Full caller identity, memcmp internals, ELF layout, state mutation
downstream and whole-component identity remain open.

## Reproduction

Proof: [Rebuilt bytes](rebuilt.hex), [records and operand bindings](records.json)
and [offline verification](validation.txt). Negative controls alter
the key order, all literal loads, the range table, calls, non-relocated
instructions and the input digest. The first Rust neighbor test missed
the valid transition from a low address into the 0x20 range. The first
instruction corruption control changed a masked tail displacement. The
revised tests check that actual destination separately and corrupt a
non-relocated byte for the byte comparison.

Runtime logs: [Offline rebuild, tests and Clippy](validation.txt).
No captured executable was launched.

```sh
p=research/work-items/RE-010-node115-special-addresses
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_special_addresses_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/exchange/Cargo.toml --tests
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
