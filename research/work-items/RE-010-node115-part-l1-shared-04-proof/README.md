# RE-010 #3914 — Identifier collection inputs in l1-shared

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b7afab26968638c5f50e58fd5f8796fe725a398a plus the accompanying
independent MIT Rust change. Worker part-l1-shared-04.

## Evidence

Change types: non-ui

Proof of change: The prior RE-001-node115-slice20-equal/tag95-identifiers
probe supplied an opaque answer for IdentifierOps::check. The new
identifier_check::check exposes which collection inputs reach evaluation
and when. The no_std crate has no external dependencies. Its local equality
arms, tag 95 dispatch, record comparison, drain and ordering units precede
the tracker and queue lookup. This change starts at the selected 64-byte
value and leaves lookup and identifier insertion unchanged.

Observed at the two direct calls in tracker FDE 0x5378220, RDI receives
RBP before and after the conditional identifier update. In 0x5373ab0,
R14 saves the pair. The first iterator at RSP+8 goes to 0x5b7d220.
After 0x36c7f70 and cleanup, zero BL jumps to an EAX zero return.
Otherwise the second header at R14+32 supplies another iterator to
0x5348cf0. The indirect call through 0x64e0160 supplies the saved result.
The log includes both actual readelf ranges and section-derived file offsets.
The 900-byte callee decodes to 233 instructions. All 26 direct jumps land
on decoded instructions. The final call goes to the unwind path.

Inference from tracker storage and instruction arithmetic gives two forms.
NEG overflow and the later explicit comparison select word 2^63.
Project tree iterator words 0,1,2,3,8 as presence, zero, root, opaque
height word and count (zero when root is null). Otherwise words 0..4
are 2 and four bounds. The first header scales indices by 32 and the
second by 20. Empty spans start at base. A nonempty head loses capacity
once if needed. Only excess length beyond the first span wraps.

Runtime logs: offline.log contains the raw static excerpts and differential
results. tests.log contains the Rust checks. Replay from root on Boat with
Python assertions enabled.

```sh
d=research/work-items/RE-010-node115-part-l1-shared-04-proof
s=src/node115-slice20-equal
make doctor
make verify
python3 "$d/verify.py" >work/replay04
cmp work/replay04 "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
export CARGO_TARGET_DIR=$PWD/work/l1-shared-04 CARGO_BUILD_JOBS=2
cargo +1.95.0 test --locked --offline --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --locked --offline --manifest-path "$s/Cargo.toml" --release
cargo +1.95.0 clippy --locked --offline --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" --check
```

Test results: Both probe optimization levels against the release library
match all 980 traces. Each trace contains one or two projected five-word
inputs and a result byte. Cases cover null and populated trees, zero
capacity, all heads and lengths for capacities 1–8, two synthetic heads
and four callback combinations. 490 reach the second stage. Changing
the first shift, short circuit and second split in separate in-memory
copies changes 676, 980 and 340 traces. The initial verifier lacked JBE
for the third mutation. Adding unsigned below-or-equal allowed that
control to run. Unicorn was unavailable and is not required.

The static evaluator skips collection, sorting, allocation, evaluation
and cleanup internals and inserts boolean results at the two return sites.
No captured execution, pointer validity, inferred type identity, arbitrary
malformed storage support or compiler match is claimed. The helper is
available to IdentifierOps implementers. The policy itself remains open.
Report 0x5373ab0 as partial semantic evidence only. No registration or
gate credit requested.
