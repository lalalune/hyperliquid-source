# RE-010 · LinkStakingUser wrapper

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT. Static ELF reads
and independent Rust compilation. The captured node and the byte
comparison probe were never run.

## Question and observations

Does an independent build reproduce the key ordering, two calls and
common return of the full admission wrapper? Tag 0x91 selects entry
11 at 0x609f00, reaching 0x2bdab6c and the call at 0x2bdab7c. The
complete FDE runs from 0x2c1d070 to 0x2c1d58a exclusive.

The comparison at 0x2c1d367 reads payload +0x3d. Nonzero selects
exchange +0x40a0 and passes the original caller followed by the 20-byte
payload key from +0x28 to slot 0x64e7a80, linked to 0x469fe90.
Zero reverses the two keys and passes the exchange to 0x2c78640.
Both 0x1a2 successes reach 0x2c1d540. Other results carry 112 error
bytes and set tag 15. See the [state transition evidence](../RE-010-node115-link-staking-source/README.md)
and [subsequent restriction](../RE-010-node115-disable-trader/README.md)
for separate behavior checks in `src/action-dispatch/src/{accounts,selection}.rs`
and `tests/handler_admission.rs`.

## Independent reproduction

link.patch adds branch hints to a temporary copy of the existing MIT
validator probe. The experiment also sets the machine sinking probability
threshold to 100. Without this option a scratch candidate produced
two separate moves of success tag 14, four extra bytes. The option
and hints are reproduction choices. Actual compiler flags and call
frequencies remain unknown.

The two builds agree on symbol, function section and relocations.
Raw equality is 1,251/1,306 bytes. All 1,246 bytes outside 15
four-byte ELF relocation operands agree, including local branches
and cleanup. Each operand is checked for kind, addend, target and
applicable dynamic binding. 15 operand mutations and 18 opcode
mutations are detected. rebuilt.hex contains Rust compiler output.
The two called state transitions and shared helpers remain opaque
in the wrapper build. records.json binds both callee extents and
hashes separately. No linked executable or component identity claim.

Replay from the root with Python 3.14, Capstone 5.0.7, GNU patch and
rustc 1.95.0. Both dependency directories are built offline. The
probe uses edition 2021, -O, overflow checks, 16 codegen units and
thin LTO. comparison.log and the filtered Cargo output in validation.log
record the checks.

```sh
e=research/work-items/RE-010-node115-link-staking-wrapper
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
cargo test --offline --locked --manifest-path src/node115-link-staking-state/Cargo.toml
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission link
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
