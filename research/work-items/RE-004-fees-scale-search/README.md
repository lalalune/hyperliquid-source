# RE-004 #3913 · Why does the fee scale search form the same address twice?

Static comparison of fees on Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 9a8b13e0d1. All ranges use virtual addresses with exclusive ends.
Six Rayon dependency comparisons. No gate change.

## Observations

0x36a5cb2 in the [fee solvency calculation](../RE-004-node115-solvency-byte-match/)
calls 0x457cbf0. The latter copies six f64-sized words at input+48 to
rsp+80 and rsp+128. At 0x457cc1f it computes rsp+128 in RAX and stores
it at rsp+24 at 0x457cc54. At 0x457cc8e it computes rsp+128 again
in RDX. Treating the pointers as one array reference gave a
[180-byte candidate](../RE-004-i3913-fees-rebuild-scale-bridge/).

The sole call at 0x457cc9b goes to 0x3ddba40. Its last call at 0x3ddbaa8
reaches 0x3ebec70. The latter checks the shared unsigned bound against
the endpoint selected by the direction byte at consumer+48. It returns
tag 2 on the pruned path. Below the minimum half-length or with no
remaining splits and no migration it calls 0x41c8750 at 0x3ebed68.
The migration branch reads worker state and chooses the maximum of the
available count and half the previous split count. The split branch
divides the endpoint interval at left + ((right - left) >> 1), dispatches
via 0x3b91f30 and selects a child according to direction and tag 2.
The [failure selection model](../RE-004-node115-fee-failure-selection/)
covers a related inner traversal.

0x41c88b3, 0x41c88bc and 0x41c88c5 set start 1, end 10,000,000 and a
zero byte. The call at 0x41c8938 reaches the
[inclusive range adapter](../RE-004-i3913-fees-rebuild-inclusive-range/).

## Interpretation and controls

In probe.rs a capture-free FlatMap closure constructs a parallel range for
each scale. The closure is zero-sized. Its address at the end of the first
48-byte array can coincide with the start of the producer array. The
FilterMap operation instead refers to the six captures. This explains the
two address calculations using actual Rayon 1.10.0 and rayon-core 1.12.1.
Pointer equality alone cannot establish those source types.

With the default ThinLTO import limit the actual find_first specialization and the address-taken search wrapper
emit identical bytes and call relocations. The direct-call control shortens
the wrapper to 180 bytes while find_first still measures 188. Only the
search specialization is recorded. At import limit 200 the wrapper
retains these same bytes and relocation, while the separate find_first
body grows to 243 bytes. The first five selected bodies come from the same
static archive build at limit 200. The callback gives exactly the same compiler and
placed bytes as the [prior ABI reconstruction](../RE-004-i3913-fees-rebuild-traversal-abi/),
now with the actual Rayon callees. That earlier packet had no registry
entry. This comparison records its first window only once.

| Complete FDE range | FDE | Raw equal | RELA fields | Build |
|---|---|---:|---:|---|
| 0x457cbf0..0x457ccac | 0xed59f0 | 184/188 | 1 | import limit 200 |
| 0x3ddba40..0x3ddbabe | 0xe637ec | 115/126 | 3 | import limit 200 |
| 0x3ebec70..0x3ebf00f | 0xe6d0b4 | 880/927 | 12 | import limit 200 |
| 0x41c8750..0x41c8ab0 | 0x12963e0 | 834/864 | 8 | import limit 200 |
| 0x41cac80..0x41cad7e | 0xe7db24 | 239/254 | 4 | import limit 200 |
| 0x44ec410..0x44ec59f | 0xec511c | 375/399 | 6 | 8 units |

Zero raw-identical functions. 2627/2758 raw bytes agree. All six bodies
place with S + A - P on real PC32, PLT32 and GOTPCREL fields. Every
addend is -4. The target-derived bindings are hypotheses. Each full shape
occurs once in .text outside its fields. No other instruction masking.
census.json records raw target bytes, symbols, callers, object offsets,
CIE and FDE data. Only 0x41c8750 has an LSDA. Its 24 bytes at
0x331e38 agree, as does the personality binding. All six CFI programs agree exactly.
The mid > len panic literal agrees. Three source positions in vec.rs and
find_first_last/mod.rs match by path suffix, line and column, with two
further copies in the leaf. Full path prefixes and lengths differ.

The same builds also place 0x5bbd780, 0x5bbc210 and 0x3b91f30 against
the recorded bindings. The first and last require GOTTPOFF relaxation
for WORKER_THREAD_STATE with a target displacement of -1160. The middle
is the global_registry destination of slot 0x64e4e70. These auxiliary
checks cover code placement only. Their own callees, data and unwind
closure remain open. All three have earlier registry entries.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, GNU binutils and Rust 1.95.0. The existing
node115-risk-deficit-collect lockfile supplies vendored dependencies.
Only static archives and object evidence are consumed. The external
classification operation is unresolved. No target or probe execution.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-scale-search
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.log gives the toolchain, input hashes and nm output in the order
a, b, direct, short, leaf_a, leaf_b, range_a, range_b, max_a, max_b. Both range
builds agree on the first five functions. Both max builds agree on the sixth. The repeated default and leaf builds
retain the search and folder controls respectively. Use census.py --write to regenerate
bodies.bin and census.json. Replay rejects every single-bit mutation,
both extent shifts and each destination shifted by eight.

## Limits

The default 32-unit ThinLTO build emits a 930-byte consume_iter.
With import limit 40 its 864 bytes place, but the splitter grows to 949.
The 16-unit control emits an 849-byte splitter. The range adapter measures 189 vs 254
with limit 40. At limit 200 the ordinary endpoint path at 0x41cad4c
calls the inner splitter at 0x3ebfdb0. The maximum endpoint branch
calls 0x44ec410 at 0x41cad77. These callees measure 926 vs 1185 and
386 vs 399 respectively in that build. An eight-unit build with the
default import limit places the latter as a chain of a half-open range and
a final singleton. This extends the [maximum split proof](../RE-004-i3913-fees-rebuild-maximal-split/).
The dispatch at 0x3b917f0 agrees in size and is already registered by
foundation. No credit for its body or full linkage between builds.
Next isolate the inner
splitter's serial fold. Capture and failure types, numerical classification,
scheduling, complete helper identity, the component denominator and
whole-image linking remain open.
