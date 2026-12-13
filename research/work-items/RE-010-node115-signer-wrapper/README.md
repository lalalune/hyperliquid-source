# RE-010 · CSigner admission and clocked dispatch

Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Independent MIT probe.
The captured node and the comparison probe were never run.

## Question and observations

Can Rust reproduce the full handler wrapper including both address
copies and both sources of failure? The signed table entry for arm 60,
tag 0xc2 at table 0x609f00 selects 0x2bdabee. The call at 0x2bdabfe
reaches FDE [0x2c172e0, 0x2c17816).

After admission, 0x2c175df reads exchange +0xb9a. A 20-byte copy of
the original caller is saved at rsp. A second copy at rsp +0x60 goes
to membership slot 0x64e7738, linked to 0x3c3b2b0, along with mode
and staking state from exchange +0xd88. A false result gives 0x99.
Otherwise the three exchange time words from +0x60 move to rsp +0xe0.
They join the original caller, payload, mode and staking state in the
call through 0x64e7740 to 0x3c3c260. Success word 0x1a2 becomes tag
14. Both error sources share the instruction at 0x2c177cc that loads
tag 15, then all three outcomes join at 0x2c177ce.

Behavior and the nested calls are covered separately in the
[CSigner tracker packet](../RE-010-node115-signer-handler/README.md),
`src/action-dispatch/src/{selection,signer}.rs` and the admission
integration tests. paths.log is a replay of that packet.

## Comparison scope

signer.patch applies to a temporary copy of the validator probe.
The copied caller spans the membership lookup and the operation.
The clock copy is scoped to the operation. A single expression
returns the reply from either source. Binding the operation result
to a separate temporary failed the full-extent check in the first
probe. The verifier uses the LLVM machine sinking threshold of 100.
The local lifetimes and compiler option are reproduction choices.

Two independent builds produced the same Rust symbol, body and
relocations. Raw equality is 1,280/1,334 bytes. Every one of the
1,274 bytes outside 15 four-byte relocation operands agrees. The
verifier binds each operand to kind, addend and destination, including
applicable dynamic bindings. All local branches and cleanup remain
unmasked. 15 operand mutations and 20 opcode mutations are detected.
rebuilt.hex contains the Rust object body. Opaque calls, linked
addresses and whole-executable identity remain outside the comparison.
The callee FDE digests are recorded separately.

## Replay

Use Python 3.14, Capstone 5.0.7, GNU patch and Rust 1.95.0. The
independent object uses edition 2021, -O, overflow checks, 16
codegen units and thin LTO. comparison.log contains the duplicate
build comparison. validation.log extracts the offline Rust tests.

```sh
e=research/work-items/RE-010-node115-signer-wrapper
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
python3 -B research/work-items/RE-010-node115-signer-handler/verify.py
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission signer_
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
