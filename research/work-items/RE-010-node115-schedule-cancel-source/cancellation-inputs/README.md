# RE-010 #3924 — cancellation ID inputs

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 71dfdb7fe27dffab5772a55c85444b4c8e505130. MIT. Offline static analysis
and independent Rust tests. No captured execution.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0, default Cargo test profile and checked-in lockfile.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-schedule-cancel-source/cancellation-inputs
mkdir -p work
for x in a b; do
    rustc --edition 2021 -A dead_code --crate-type lib -O --emit=obj "$p/layout.rs" -o work/inputs-$x.o
done
python3 "$p/replay.py" work/inputs-{a,b}.o | diff -u "$p/trace.txt" -
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_users --test market_visitors --test scheduled_expiry
sha256sum -c "$p/MANIFEST.sha256"
```

## Evidence

Before this change market_users stopped at opaque 88-byte values. The new
accounts/cancellation_inputs.rs models the decoded inputs up to emission,
including duplicates. No dereference or conversion of raw pointers.

trace.txt records ELF VAs, full .eh_frame bounds and the selected bytes.
See sibling market-visitors and market-user-lookup for caller prefixes.
EDX=1 at 0x22f20ab and 0x22f20fb reaches R12D at 0x23e33cb and is
zero-extended into ECX for 0x23e3521. RDX now points at market+0x80.
The complete 433-byte constructor at 0x23f64c0 always uses the tree at
value+0x40. Zero selects 0x22bb2f0. Both its initial and subsequent paths
skip indices outside the slot vector, tag 2 and byte +0xc0 equal to 1.
The reduce-only name follows RE-010-node115-exchange-spot-preprocess.

Nonzero selects 0x22ba390. It skips stale indices and tag 2, reads +0xf0
at stride 272 and continues to the additional collection after exhausting
the index tree. At value+32 signed negation overflow selects a tree.
0x2389d20 returns the key pointer in RAX (node+8+8*i) and separate
216-byte payload pointer in RDX. Otherwise the constructor splits the
deque around capacity into two spans of 224-byte rows. 0x22ba69b and
0x22baac8 advance through them. The first word supplies the ID.
The Rust containers and opaque fields are inferred representations.
Tests cover offsets, both filters, split storage and stale indices. Byte
value 2 for the flag and modes above 255 probe comparisons only.

## Results and limitations

tests.log retains 11 passing tests. Twelve single-byte changes to call,
branch, stride and field operands were rejected. Two standalone optimized
builds of layout.rs using the new types produced identical probe bodies
and relocation tuples. An earlier exploratory map-only surrogate produced
430 bytes. The retained typed probe produces 434 versus 433 target bytes.
For example +0x11 reads +32 before +64. Both PLT32 fields refer to opaque
observers. No mask, linked comparison, collector identity or registration
credit. No gate requested. Next compare the spot and perpetual combined
collectors, establish set ordering and connect cancellation calls.

make doctor ran. make verify passed signatures and imports then failed
on an unrelated packet digest for src/node115-frame-stream/src/lib.rs.
Its working and HEAD SHA-256 were both
444848d7240b7484333095a113e53ca8ed2f3fdcf978c75c1bb87af6a72779be.
