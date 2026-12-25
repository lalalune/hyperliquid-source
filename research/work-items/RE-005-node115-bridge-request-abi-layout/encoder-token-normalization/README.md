# RE-005 #3917 Bridge request token normalization

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on e611b2debc41d1a0cd69b1e1e7b2742c3d20792a. Independent MIT Rust
src/node115-bridge-request-abi/src/lib.rs, normalization::Token::layout.
Previously encoder_word_capacity required already normalized WordLayout
values. This projection supplies them from internal token trees.

## Reproduce

Repository root, Python 3.12 assertions enabled, default linker, rustc
1.95.0. Only rebuilt Rust runs natively. Sibling encoder-aggregate-capacity
provides the RE-011 harness setup. All memory inputs are synthetic.

~~~sh
p=research/work-items/RE-005-node115-bridge-request-abi-layout
d=$p/encoder-token-normalization
bash "$d/run.sh" >work/mbraw
cmp work/mbraw "$d/offline.log"
sha256sum -c "$d/MANIFEST.sha256"
for opt in '' --release; do
  cargo +1.95.0 test --locked --offline --manifest-path src/node115-bridge-request-abi/Cargo.toml $opt
done
for x in encoder-aggregate-capacity invalidation-normalizer-prefix invalidation-layout-unwind; do
  bash "$p/$x/run.sh" >"work/mbnew$x"
done
~~~

## Evidence

Change types: non-ui
Test results: Two identical runs. [21 crate tests per profile and three prior comparisons](regression.txt). Base make doctor and make verify passed. Base make catalogue-check reported stale research/catalogue/components.json.
Proof of change: 187/187 at opt 0 and 3 including 176 direct token trees and 11 producer descriptors. Five mutations changed the comparison.
Runtime logs: [Input hashes, complete FDE bytes, signed tables, calls, class trees and failure sites](offline.log).

ELF VA 0x44e96a0 constructs [6,0,0,4,4] and 0x44e6c40 constructs
[6,8,4] with zero or seven tag-1 children. Follow into 0x169e350
(slot 0x64e0140), through 0x169c190 and 0x169dcc0. Stop at 0x169e376
or the overflow call. Inputs are preorder triples of tag, byte length,
child count. Output is preorder class/count. Check leaf pointers and
group capacities in the interpreter. Compare classes and counts exactly.

Table 0x47b72c directs 0/3/4/5 to one static word. Tag 1 rounds up
at 0x169ddb9. Tags 2/6 round at 0x169dd62 and increment EAX after
testing it against -1. The +31 check uses 64 bits. At 137438953440
bytes tag 2 reaches 0x6408da0, one byte later it yields count 1.
0x6408d70 and 0x6408d88 identify fixed and dynamic padding failures.
These names describe observed diagnostic addresses. Large metadata
cases never allocate the implied payload.

Tags 7/9 convert children before classification. Tables 0x47b6b8
and 0x47b6d8 both mark 2/6/8 dynamic, recurse through 7/9 and
otherwise return false. Rust infers the same predicate from completed
child classes. Empty groups are static. Tag 8 always becomes class 4.
Mutating rounding bias, shift, count guard, empty class and array class
distinguishes all five controls.

## Limits

UnsupportedTag is a local guard. No out-of-table target dispatch.
No native pointer representation in Rust, allocator failure equivalence,
panic payload, byte identity, registry or gate claim. The recursive
classification is semantic, with no matching call-count claim. Next
compare writing of head offsets and nested tails after sizing.
