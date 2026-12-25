# RE-005 #3917 Bridge recursive ABI sequence emission

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on e3edefce1c4c358558bbd57f8004fef67896fe69. Independent MIT Rust
src/node115-bridge-request-abi/src/words.rs. Previously only isolated
leaf writes and sizes. Value and encode join normalization, allocation
and ordered head and tail writes for nested sequences.

## Reproduce

Repository root, Python 3.12 assertions enabled, default linker.
Only rebuilt Rust runs natively. Synthetic memory, existing RE-011
interpreter and allocator and copy hooks via sibling encoder-leaf-words.

~~~sh
p=research/work-items/RE-005-node115-bridge-request-abi-layout
d=$p/encoder-nested-sequences
bash "$d/run.sh" >work/seq25
cmp work/seq25 "$d/offline.log"
sha256sum -c "$d/MANIFEST.sha256"
for opt in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/node115-bridge-request-abi/Cargo.toml $opt
done
for x in encoder-leaf-words encoder-token-normalization; do
  bash "$p/$x/run.sh" >"work/mb25b$x"
done
~~~

## Evidence

Change types: non-ui
Test results: Two identical runs at opt 0 and 3. [Regression results](regression.txt) include 21 tests in each profile, leaf and normalization replay and base make doctor, verify and catalogue-check status. The latter two failed on unrelated packet and catalogue drift.
Proof of change: 72/72 per build including 68 direct sequences and four producer calls. Four mutations distinguished.
Runtime logs: [Compiler, hashes, FDE bytes, table, inputs, capacity, full output and call traces](offline.log).

Original ELF VAs. Capture the 40-byte input descriptors at 0x169e350
via slot 0x64e0140. Probe framing is preorder tag, little-endian u16
byte or child count, then payload. Compare capacity in word slots
and every initialized word at 0x169e44a without masks. The withdrawal
producer 0x44e96a0 reaches h2@160 (class 2, offset 160) and capacity
224. Invalidation 0x44e6c40 reaches h2@96 and h4@160 with capacity
192, 224 or 480 for zero, one or nine IDs.

0x169e445 calls 0x169e1d0. Head sizes accumulate at 0x169e20a.
0x169e5a0 writes dynamic offsets big endian and recurses through
static groups with zero. Tail sizes advance the offset at 0x169e237.
Signed table 0x47b770 skips classes 0/1, calls the leaf writer for
2 and recurses for 3/4. Only 4 emits a count before recursion at
0x169e30d. Nested offsets therefore exclude the count. Moving either
offset or count one byte earlier and changing each running addition
to double EAX independently changes the comparison.

Inferred group names. Allocatable valid inputs only. No failure path,
native ownership, post-write flattening, compiled identity, registration
or gate claim. Next compare the 0x169e49d call into 0x169bf30 and
its returned byte vector with the existing flatten reconstruction.
