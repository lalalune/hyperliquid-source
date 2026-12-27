# RE-007 #3916 · ReferenceOracle reader split spills

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c, inputs unchanged at
8bf9867cbffe32a5f335b85e251438a00fc1a71a. ELF VAs, reader offsets
relative to 0x323a950. FDE 0x11d8c5c ends the reader at 0x323cf32.

## Evidence

Which Rust visitor layout accounts for the extra saves and reloads?
Compare the compiled [guard-drop reader](../RE-007-risk-reference-oracle-guard-drop/offline.log)
with the [MessagePack reader](../RE-007-risk-reference-oracle-messagepack/decoder.bin)
previously compared at 0x1b258c0. Both are existing Rust builds of the
same field model. Their retained iterator sets and ThinLTO import limits
differ (65 vs 75). The dependency cache for a full rebuild was absent.
Only layout.rs is freshly compiled here.

| Reader | Body | Stack | Restore groups | Bytes in paired groups | Exact groups vs #115 |
|---|---:|---:|---:|---:|---:|
| Guard-drop | 9507 | 0x418 | 24 | 674 | 0 |
| MessagePack | 9885 | 0x428 | 25 | 818 | 24 |
| Target | 9698 | 0x428 | 24 | 818 | 24 |

[Baseline](baseline.log) and [second comparison](offline.log) list every
six-instruction restore ending in the second byte store, in address order.
The second reader has one extra restore at +0x24ee before its final pad.
It is reported separately. No relocation or operand masks. These are
disjoint local instruction runs, many repeated, without a claim of CFG
identity. Each pair of stores to +0x70/+0x71 moves to +0x80/+0x81,
requiring two disp32 fields instead of disp8. That accounts for 144
of the 191 bytes of net length difference, leaving 47 net elsewhere.
The second reader overshoots by 187. Its seed at +0x172 also matches
24 bytes at target +0x173, and the success reload and store slices
match 11 and 24 bytes. Neither body qualifies.

## Field interpretation

At +0xa83 the call to 0x3319ce0 returns into rsp+0x110. On the
non-sentinel path the first word goes to +0x10 and bytes 8 and 9 go
to both +7/+8 and +0x1e/+0x1f. The overlapping vector moves already
place bytes 10 through 55 at +0x82 through +0xaf. The restore at
+0x2526 completes the copy at +0x78 for 0x3032e70. The success path
instead reloads +0x1f/+0x1e at +0x1b21, stores them at +0x339/+0x338
and assembles the same 56 bytes at +0x330, offset 64 in the 152-byte
result at +0x2f0. The baseline shares its byte slots across both uses.
The checker propagates individual byte indices through the listed
slices, assuming the live slots and r15 survive between slices. This
does not establish all intervening paths or initialization of padding.

[layout.rs](layout.rs) uses the MIT [foundation types](../RE-001-node115-foundation-bytes-visit-seq-cgu/harness/l/src/)
from lib.rs, oracle_hip3.rs, votes.rs, trackers.rs and exch.rs with
derives omitted and Perp expanded. The two bytes belong to the low
end of the map word at +8. In the deque case the target helper
loads that word into rdi and scales capacity by 56, the compiled
key/change stride. The Rust discard probe passes that word to
rust_dealloc. The tree path tests the same word for null. This supports
a pointer interpretation. The model places d.k and d.c at 49 and 50.
The target clears edx where the probe passes alignment 8. Allocator
linkage, private types, helper identity, call/data closure, unwind
equivalence and whole-image identity remain open. No registry or gate
change. Next isolate the retention and import settings that keep these
spills while omitting the +0x24ee restore.

## Reproduce

From repository root, Python 3.12.14, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e), macOS arm64 cross-build. Only static inspection.
The controls swap the success loads, redirect the second cleanup save
and shift a restore load after input authentication.

```sh
p=research/work-items/RE-007-i3916-compiled-323a950-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
mkdir -p work
t=$(mktemp -d work/i3916.XXXXXX)
for i in 1 2; do
  rustup run 1.95.0 rustc --edition=2021 --crate-type=lib --target x86_64-unknown-linux-gnu -O -Ccodegen-units=1 -Coverflow-checks=yes --emit=obj -o "$t/$i.o" "$p/layout.rs"
done
cmp "$t/1.o" "$t/2.o"
python3 -B "$p/check.py" . "$t/1.o" baseline >"$t/base"
python3 -B "$p/check.py" . "$t/2.o" new >"$t/new"
cmp "$p/baseline.log" "$t/base"
cmp "$p/offline.log" "$t/new"
```
