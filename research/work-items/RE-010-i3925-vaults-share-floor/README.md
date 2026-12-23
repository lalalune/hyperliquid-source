# RE-010 #3925 | Share floor at 0x44ae009

Vaults, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Inputs on 309c0192a00ec4a1de6b2477c09c381bc314df70 agree with the
lane build at 28aab18dad. All addresses are ELF VAs. MIT research.
Can the existing Rust checked ratio recover the loop from both iterator
arms through the share store, including the exact threshold branch?

## Evidence

The callers at 0x44aee4c and 0x44afcdd reach the same .text FDE
[0x44ad9e0, 0x44ae31f). See the [redistribution packet](../RE-001-node115-vault-redistribution/)
and the [snapshot caller](../RE-010-i3925-vaults-deposit-snapshot/).
The tree arm enters at 0x44adf20, calls 0x3905690 and loads its double
at 0x44adf62. The ring arm enters at 0x44adf70 and loads at 0x44adfd0.
Both reach the key copy at 0x44adfd6. The output slot starts at +0.0.

* The load at 0x44adffd addresses 0x459920, bits 3e7ad7f29abcaf48.
  UCOMISD at 0x44ae005 compares this floor against the numerator.
  JA (77 40) at 0x44ae009 skips to 0x44ae04b for ordered values below
  the floor. Equality falls through. Unordered also falls through,
  then fails the exponent check. The jump at 0x44ae02f includes
  the denominator guard computed before the loop.
* After division, 0x44ae037 compares the result against positive
  infinity at 0x459010. JNE retains the admitted finite quotient.
  Otherwise XORPD clears it. The scalar at stack +0x78 survives
  entry at 0x44ae056 and insert at 0x44ae097, and is written through
  the returned pointer at 0x44ae0a2. The loop retests the map tag
  and branches back to either storage arm.
* In the node the denominator goes to stack +0x70 at 0x44add2b.
  The follower map address (vault +0x50) goes to +8 at 0x44ade9c.
  The compiled uses at offsets +0x641 and +0x65e instead read +0x68
  and +0x70. The replay checks the producing instructions and the
  denominator precheck too. These are the only two residual bytes
  outside the five four-byte PC32/PLT32 fields in the 410-byte loop
  [0x44adf20, 0x44ae0ba), probe +0x530..+0x6ca. Both remain mismatches.

## Implementation and comparison

build.py composes the existing deposit harness with checked_ratio from
src/vaults/src/lib.rs, guarding its call with a strict numerator floor.
Inlining is a source hypothesis. The node has no call to 0x14ca350 here.
A second build of the same source changes only the guard to inclusive.
Within the entire 2,357-byte compiled body that changes exactly one
byte at +0x619, from 77 to 73 (JAE). The control would zero equality.

| Full body | Bytes | Instructions | Equal at common offsets | Aligned instructions |
|---|---:|---:|---:|---:|
| Node | 2367 | 543 | | |
| Prior combined guard | 2373 | 543 | 310 | 471 |
| Strict plus checked_ratio | 2357 | 539 | 137 | 480 |

Raw offset agreement declines even as the loop converges. The old
[caller.json](../RE-010-i3925-vaults-deposit-snapshot/caller.json)
is regenerated in memory and compared in full. Alignment uses its
Capstone tokenization and SequenceMatcher without autojunk, omitting
branch destinations and RIP displacements. No whole-body masking.
[records.json](records.json) retains both new comparison bodies,
the control delta, alignment, unwind records and all 30 linked fields.
Of the 410 loop bytes, 388 agree raw and 388 of 390 agree outside
relocations. The replay checks all five destinations separately.
It rejects the inclusive loop, a one-bit change at every probe loop
byte, all five single field omissions and a one-byte truncation.

The same 13 direct and six GOT calls remain in order. Seven references
bind the four binary64 constants. Two navigate.rs locations agree,
while the two quantity diagnostic locations differ. All eight protected
calls have corresponding actions. The range covering the tree step,
entry and insert now measures 380 bytes in both images (previously
401 in the probe). Its start is +1344 versus +1328. The landing pads,
frame programs and overall exception tables still differ.

## Reproduce

From repository root with new output paths, cached locked crates,
Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. ThinLTO, four CGUs, opt-level 3,
checked overflow and retained link relocations. Harness Cargo.lock
SHA-256 d576643d26628841d3878297d85d174c8aa390bfcf11d58d4f7a689430597c43.
Only independently built tests run. All three linked comparison
images agree byte for byte across the two build directories.

~~~sh
set -eu
q=research/work-items/RE-010-i3925-vaults-share-floor
(cd "$q" && sha256sum -c MANIFEST.sha256)
mkdir -p work/v92
python3 -B "$q/build.py" work/v92/g work/v92/h >work/v92/build4 2>&1
grep 'inclusive=' work/v92/build4
python3 -B "$q/check.py" work/v92/g work/v92/h >work/v92/recheck4.json
cmp "$q/records.json" work/v92/recheck4.json
rustfmt +1.95.0 --edition 2024 --check "$q/rows.rs"
python3 -B research/work-items/RE-001-node115-vault-redistribution/verify.py
cargo +1.95.0 test -j4 --release --offline --locked --manifest-path src/node115-vault-redistribution/Cargo.toml --target-dir work/v92/scalar
cargo +1.95.0 test -j4 --release --offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/v92/vaults --test checked_ratio_115 --test deposit_move_core_115
python3 -m pytest -q tests/test_vaults_i3925_deposit_shares_narrow_115.py tests/test_vaults_i3925_deposit_output_drop_115.py
~~~

## Results and limitations

rows.rs replays src/node115-vault-redistribution/tests/rational-vectors.txt
(SHA-256 bad806026316562f78e37e330a367a06493a1b206765e2c53f40089884c44c69).
Each adjacent pair supplies two keys differing in their final byte.
Only the second gets the delta. The tests invoke the full modeled
update for a two-row deque, a 31-row tree that demotes, a wrapped
64-row deque and a 65-row tree. Each layout agrees on all 18,432
expected bit patterns and preserves both rows' metadata. The inclusive
variant misses 12 per layout, including the unit-denominator equality
case. Six absent-key checks include promotion on insertion into 64
rows and duplicate initialization of the 12-byte input. These are
model checks against a static arithmetic oracle. They assume returning
amount and diagnostic stubs and ordinary binary64 rounding.

No registry or gate change. Whole-function identity is open.
The constructor, default and insert callees still differ in length.
The final tree step uses a trampoline. No new helper credit, vtable
claim, or proof of allocator, diagnostic or whole-ELF equivalence.
Next isolate the high-bit map tag held in R12 across the first add
overflow path and materialized again at 0x44adcec in the node.

## Second host

On 2026-12-22 the builds and every check above were repeated on main
b2524c87ba on another Linux x86-64 host with the same toolchain. All
assertions pass. Its C runtime objects move the linked probe by 32 bytes in
code and 512 to 544 in data.
The regenerated JSON differs from the retained file only in those probe
addresses, the image digests and the raw values inside relocation fields.
So the final cmp holds only on the original host.
