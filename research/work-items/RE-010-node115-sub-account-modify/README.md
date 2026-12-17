# RE-010 · Sub-account modification

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis at base `043140db1f03cf49f10d462436a5f385ad28abb3`.
The new Rust probe and Python checks are MIT. Neither the captured program
nor the linked probe runs.

## Question and observations

Can the independent handler for action 31 reproduce the complete FDE at
`[0x2c03970,0x2c03ec2)`? Wire tag 0xa5 selects entry 31 of the table at
0x609f00. Its signed displacement leads to 0x2bdad1f and the direct call
at 0x2bdad2f. See `src/action-dispatch/src/{selection,sub_accounts}.rs`
and `src/action-dispatch/tests/handler_admission.rs` for the corresponding
reconstruction and behavioral tests.

After admission, 0x2c03c4f copies the original sender into the stack
slot at +0x100. The overflow branch at 0x2c03c72 distinguishes the
signed minimum in the first action word. For a present name the length
comes from +0x10. Only a nonempty name reaches allocation at 0x2c03d94
and copying at 0x2c03daf. The empty case uses the pointer value 1.
At 0x2c03dc5 and 0x2c03dcc the code adds 0x3c58 to the exchange base
and 0x18 to the action base, then copies 20 bytes from the latter.

The call at 0x2c03e05 uses slot 0x64e6a58, bound to 0x366b0d0.
The writer reads a 20-byte address at +0x18 and advances by 64 bytes
per row on the absent-name path. The present path compares length to
100 at 0x366b1a6 and calls 0x366b350 at 0x366b1e7. The probe inherits
the field name `owner` for the child address. The controlling owner
is the separate sender argument. The [account checks](../RE-010-node115-sub-account-handlers/README.md)
cover ownership and rename behavior.

## Comparison and limits

The [earlier comparison](../RE-010-node115-validator-dispatch/records.json)
retains the 1,359-byte candidate. Its compiler folded the address offset
into two reads. The new patch binds the destination and then a slice of
the child address before constructing the argument. Converting the
fixed-length slice back to an array needs no runtime length check.

Two independent builds agree on the object section and relocations.
Raw equality is 1,296/1,362 bytes. All 1,294 bytes outside 17 four-byte
relocation fields agree. The verifier checks each operand's type,
addend, destination and applicable dynamic binding. It detects changes
to all 17 operands and 11 opcodes. The hex file contains independent
compiler output only. The writer remains an opaque boundary in this
comparison. Its linked address and selected reads are checked separately.
This result leaves whole-node identity open.

## Replay

Python 3.14.10 with Capstone 5.0.7, patch, Rust 1.95.0 and offline Cargo
dependencies. The imported compiler driver uses edition 2021, -O,
overflow checks, 16 codegen units, thin LTO, and an external boundary
crate compiled separately. The logs replace the checkout prefix with
`<repo>`. Vendored cfg warnings are retained.

```sh
e=research/work-items/RE-010-node115-sub-account-modify
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
python3 -B research/work-items/RE-010-node115-sub-account-handlers/verify.py
for opts in '' '--release'; do
  cargo +1.95.0 test --offline --locked $opts --manifest-path src/action-dispatch/Cargo.toml \
    --test handler_admission sub_account
done
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
