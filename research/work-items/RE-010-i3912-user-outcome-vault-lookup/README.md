# RE-010 · #3912 · Which UserOutcome callers receive error 21?

The input was Linux x86-64 node #115 at `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked ELF VAs with exclusive ends. Base
`62fe561a8b1b088ce04d158294d1f1ec537c891a`. Only the Rust reconstruction
and static analysis tools ran.

## Observations

After the enable and pause checks, each caller copies 20 bytes from RDX.
The comparison of zero with the first map word overflows only for the
minimum signed 64-bit value, selecting a tree. A null tree root skips
lookup. Otherwise a nonzero first result byte branches past the rejection.
In the deque path a zero RAX branches to the same error store. The word
at output +16 becomes 21 and output byte zero becomes 15.

| Handler | Map offset | Tree call | Deque call | Error 21 store |
| --- | --- | --- | --- | --- |
| 0x283b5b0 | 0xa18 | 0x283b649 | 0x283b67e | 0x283b65e |
| 0x567c830 | 0xa18 | 0x567c8c9 | 0x567c8fe | 0x567c8de |
| 0x567d220 | 0x1588 | 0x567d2b9 | 0x567d2ee | 0x567d2ce |

In the first tree search, 0x1d66028 compares 20 bytes and equality
branches at 0x1d66048 to 0x1d66083, clearing the result discriminant.
The final deque comparison at 0x24cd5fc sets AL on inequality at
0x24cd615. The searches agree with the original
[handler study](../RE-010-node115-user-outcome/README.md) and extend it
to both other call pairs. The [layout study](../RE-010-node115-dispatch-admission/README.md)
supplies the 184-byte value and 208-byte deque row. The unknown prefix
is opaque in [lookup.rs](lookup.rs). The type name is inferred from
[error Display](../../../src/action-wire/src/error_display/messages.rs)
which renders tag 21 as “Vault may not perform this action.”

## Evidence

Change types: non-ui

Proof of change: The old `src/action-wire/src/rmp_signable.rs` tested
`!user_exists`, rejecting an absent user and allowing a present vault.
The new guard tests membership of the supplied original caller only after
both flags pass. The API takes the caller and a predicate to make the
change explicit at call sites. `src/action-wire/tests/integration.rs`
checks both containers on empty, last-byte miss, hit and self-mapping
cases, plus skipped lookups and the error text. The guard has no other
in-tree callers.

Test results: [verify.py](verify.py) uses Capstone 5.0.7, Python 3.12
and two fresh rustc 1.95.0 builds (LLVM 22.1.2, edition 2021, opt-level
3, overflow checks on, 16 codegen units, library object emission).
The complete STT_FUNC sections are compared with the .eh_frame ranges.
The three new rust-alloc windows have 940/963 raw-equal and 935/935
non-relocation bytes. All seven four-byte GOTPCREL fields have addend
−4 and reference memcmp. Binding them to the memcmp GLOB_DAT slot at
0x64dfb50 reproduces every byte. The fourth row rechecks an existing
action-dispatch dependency and receives no additional credit.

Runtime logs: [Offline replay](validation.txt), [object code](rebuilt.hex)
and [raw differences, bindings and caller instructions](records.json).
The checks reject each one-bit target change at every byte including
displacements, four shortened sources and nine inverted branch conditions.

```sh
p=research/work-items/RE-010-i3912-user-outcome-vault-lookup
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml
make index fde-index
python3 -B -m unittest tests.test_action_wire_closure_115 tests.test_node115_outcome_admission tests.test_action_wire_error_display_115
```

The searches establish the key test. No match is claimed for any of the
three 2,541-byte callers or the recovery collector. The operation switch,
conversion calls and result construction still need compiled comparisons.
No first-party or identity credit follows from these dependency matches.
