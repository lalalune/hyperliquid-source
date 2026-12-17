# RE-010 #3924 • Freeze dispatch at both B-tree exits

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 7453b0b39b790a052f7769609325b919c98ba6fa. Static ELF VAs.
The 92 callers in ../calls.tsv share the FDE [0x2c202b0,0x2c206ab).
The previous native.rs comparison retained 953 bytes and no switch.
The live checks.rs now uses checks/freeze.rs with a separate owned
pair call and copied outer key dispatch. The same source builds in
root.rs against the native layout and the 112-byte result projection.

## Reproduce from the root

~~~sh
q=research/work-items/RE-010-node115-dispatch-admission/freeze-switch
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/replay.py" > "$q/offline.log"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Python 3, Capstone 5, rustc 1.95.0 59807616e, edition 2021 -O
-Coverflow-checks=yes. Two independent offline builds. Only synthetic
Rust runs. The layout crate exposes the existing inline token lookup,
leaves pair across the crate boundary and uses Cell for the opaque
prefix so LLVM cannot assume immutable exchange storage. That aliasing
model is a codegen hypothesis. No original type or crate boundary claim.
The separate accepted caller permits internal result lowering.

## Evidence

Both Rust PC32 references use the same table, just as the target fields
at +0x211 and +0x255 reference 0x60a730. Compiler stores in offline.log
give words 0,1,2,4,5,6 for perp, spot, dex, token, outcome and explicit.
Both subtract two and substitute one on borrow. Word 3 is unused.
The five target offsets resolve to loop, market, token, loop, loop.
Only market reaches the comparison at +0x268. The compiled low-bit
test agrees there for valid words 0 and 1. The next 32 bytes match
through the pair call opcode. Both token paths compare against +0xb8.
The pair call slot is 0x64e7a88, previously resolved to 0x3c48920.

admission.log records 107 passing tests. Per build two tests exercise
empty to 2048 keys, mode 0/1/2, last-byte mismatch, second-token hit,
early exit before invalid indices and invalid-token panic. Twenty
mutations cover the table, RIP operands, branch and argument bytes.

## Limits and handoff

comparison.json and compiler.hex retain one first-party extent mismatch
at offset zero. 1017 versus 1019 bytes, raw unequal, no padding, masks,
aligned credit or gate. Controller may retain this alternate candidate
alongside the historical negative. Iterator block order, register choices,
branch displacements and panic data remain open. Next compare both
iterator paths through the return and resolve the two panic locations.
