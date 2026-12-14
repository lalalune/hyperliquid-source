# RE-010 · Central GovVote wrapper

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `action-dispatch`, base `043140db1f03cf49f10d462436a5f385ad28abb3`.
The question is whether the shared result exit in the central wrapper can
be recovered from Rust. The [earlier governance work](../RE-010-node115-governance-handlers/)
checks the inputs and downstream behavior. Its 1,304-byte result is preserved
and reproduced byte for byte before the comparison.

## Evidence

All addresses are linked virtual addresses. The signed table at 0x609f00
takes index 50 to 0x2bda8fb. At 0x2bda90b the router calls 0x2c19100.
The full wrapper FDE ends at 0x2c1960a. After the two admission checks the
caller copies the original sender and compares exchange byte +0xb9a with
three at 0x2c193fa. The equal path stores error 0x91. Otherwise the call
at 0x2c1955c passes state +0xd88, sender, proposal bytes +0x20..+0x40,
choice +0x49 and the time copied from exchange +0x60. The slot at 0x64e5bc0
resolves to 0x3c33f10. The status compare at 0x2c19562 selects success
0x0e or error 0x0f. Both tags reach the store at 0x2c195c2.

`vote.patch` scopes the mode error and vote result to the same Rust
expression. The projection and external callee ABI are unchanged.
The comparison uses rustc 1.95.0 with the sink split probability
threshold set to 100 and tail duplication size set to one.
These choices reproduce the placement of the success and error exits.
They do not identify the original source syntax or compiler settings.

Two builds agree on the symbol, relocations and complete 1,290 bytes.
The raw comparison has 1,238 equal bytes. All 1,234 bytes outside the
14 four-byte ELF fields agree. `records.json` lists every PC32, PLT32
and GOTPCREL operand, including the panic data reference. The verifier
checks each address and the dynamic bindings, flips a bit in every
unmasked byte and corrupts each operand separately. The referenced data,
admission helpers, voting routine, unwinding and linked ELF need separate
proof. The probe represents the vote call with an opaque function.
`core.log` covers selected downstream windows. Reconstructing the full
vote routine remains separate from matching this caller.

## Replay

`comparison.log` records the static comparison. `validation.log` contains
offline test output with compiler warnings omitted. No captured executable,
chain state, keys or public networking were used.

```sh
e=research/work-items/RE-010-node115-governance-vote-wrapper
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
python3 -B research/work-items/RE-010-node115-governance-vote-source/verify.py
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission vote
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test handler_admission vote
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml governance
make catalogue
python3 -B -m unittest tests.test_node115_catalogue.CatalogueTests.test_dependency_bytes_do_not_count_as_first_party tests.test_first_party_byte_census_115 -v
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
