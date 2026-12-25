# RE-005 #3917 bridge recursive layout storage and release

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at fcac47aa5a5c3b4436b3463aa6bffb41553374fe. Partial behavior.
Changed src/node115-bridge-request-abi/src/lib.rs (Token::layout).

## Reproduce

From root with assertions enabled. Baseline needs the above Git object.
Versions, hashes and full compiler options in logs and run.sh. Default linker.
Only rebuilt Rust runs natively. Synthetic interpreter and allocation hooks
as in encoder-collector-return. MIT parser adapted from encoder-token-normalization.

~~~sh
a=research/work-items/RE-005-node115-bridge-request-abi-layout
p=$a/encoder-layout-release
bash $p/run.sh --baseline >work/layout-old
cmp work/layout-old $p/before.log
bash $p/run.sh >work/layout-new
cmp work/layout-new $p/offline.log
sha256sum -c $p/MANIFEST.sha256
for x in encoder-{token-normalization,leaf-words,nested-sequences,collector-return}; do
  bash $a/$x/run.sh >work/mbnew$x
done
for opt in '' --release; do
  cargo +1.95.0 test --locked --offline --manifest-path src/node115-bridge-request-abi/Cargo.toml $opt
done
~~~

## Evidence

Change types: non-ui
Runtime logs: [Before](before.log), [after](offline.log), [regression](regression.txt).
Test results: 61/72 mismatches before, zero after at both opt levels.
Two identical after runs. Three target mutations distinguished.
Proof of change: Case 1 freed two 128-byte child vectors in Rust.
The same two child groups each release 64 bytes on #115. Fallible
iterator collection grew small groups to four slots. Reserve the known
child count before conversion and preserve first-error propagation.

Original ELF VAs. FDE bytes retained for encoder and recursive helper.
At 0x169e4a2 index nonempty normalized vectors from RBX/R14 in preorder.
Group classes 1/3/4 carry pointer and count at +16/+24. Trace recursive
calls at 0x169c7c0 from 0x169e4c6 and 0x169c804 and free requests through
encoder return. The mask 5 selects owning classes. Children release before
parents with capacity shifted by five at 0x169c813 and 0x169e4d7.
Zeroing either selection mask or reducing the recursive shift changes the
observed release sequence. Include empty input, empty groups, static,
dynamic and nested arrays, plus four producer-derived inputs.

Each row records root count and preorder (tag, leaf length, child count),
synthetic backing addresses, helper arguments and ordered id/byte pairs.
Rust monitors System deallocations only during drop of normalized layouts.
Replace addresses independently by preorder IDs to distinguish equal-sized
siblings. No size or order masks. No claim about allocator internals,
allocation timing, errors, unwind, compiled identity or ELF closure.
Catalogue node115-w20-unattributed-a-169c7c0 already covers the helper.
No registration or gate change.
