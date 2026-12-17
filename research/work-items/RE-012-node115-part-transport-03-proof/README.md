# RE-012 #3911 · transport · #115 grouped LZ4 length updates

Base `affe9dfab1deb8d3313c8b40e9cd434c47d757b7`, Linux AMD64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust and static analysis. No captured code executed.

## Question and result

Can the scalar encoder's output tests distinguish an incorrect batch length
at the transition back to individual extension writes? At 1290 literals,
four free bytes after the token and five full 255s due, #115 commits four
together then refuses the fifth. A separately compiled model that reserves
one extra sink slot commits zero together, writes four individually and
refuses the same fifth byte. It survives **all 7410** final comparisons.
The new intermediate test rejects this mutant at that first witness.

The dependency-free no_std library in `src/node115-lz4-literal-encoder/src/lib.rs`
implements scalar encode, while src/probe.rs formats final states with std.
tests/contract.rs and tests/node115.rs cover the public API. The earlier
RE-012-lz4-literal-encoder-115 oracle also checks final states. Its manifest
pins the production files. An initial local grouped library edit passed the
crate tests but failed make verify at the pinned README digest. Both edits
were reverted. New tests/grouped.rs implements the grouped path as a test
oracle and compares the existing library. Production behavior stays unchanged.

## Observations in ELF virtual addresses

offline.txt records raw bytes, instructions and four full body hashes.
Checked the zR CIE and PC-relative FDE records from work/index/node-115-fde.tsv,
decoded the four exact spans and checked local direct branch boundaries.
The drivers at 0x477e950 and 0x477f040 have four direct calls into 0x477f750
and two into 0x477e5c0. The seventh edge is the emitter's tail jump at
0x477f86f with equal copy and advance lengths. Append checks addition and
capacity before copying at 0x477e5d5..0x477e5e5.

At 0x477f7b1 the dividend is count minus 270. MUL and SHR compute the
high product shifted seven more bits. For C = 0x8080808080808081,
255*C = 2^71 + 127. For u64 x, 127*x < 2^71, so reciprocal error is
less than 1/255 and cannot push x/255 over the next integer. This leaves
one full 255 for the scalar loop. NOT plus ADD yields capacity minus
pre-token length minus one. CMOVB selects the lesser bound b. For b >= 4,
the code takes b+1 and subtracts its low two bits, substituting four for
zero. Thus it takes the largest multiple of four <= b, including b itself
when aligned. The low 32-bit move preserves the two required bits.

The store at 0x477f810 loops in fours. Only after leaving that loop does
0x477f822 publish the updated length. The remaining excess decreases by
255 times that batch. The scalar capacity branches target 0x477f874
(full 255) and 0x477f8a7 (terminal byte). The safe API merges both.

## Comparison and replay

From repo root with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
Rust 1.95.0 on Linux x86-64, run

```sh
p=research/work-items/RE-012-node115-part-transport-03-proof
make doctor
make verify
python3 -B "$p/verify.py" >work/transport03.log
diff -u "$p/offline.txt" work/transport03.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier runs cargo +1.95.0 test --offline --locked -j2 for the crate
in debug and release using a temporary target under work, then rustc
+1.95.0 --edition=2024 -O --test against the release rlib for the mutant.
It also flips the real rounding immediate from 03 to 02 in memory below
the digest check. Both controls must be rejected.

Per build, 17466 arithmetic rows compare the simplified batch calculation
against the multiply-high and conditional rounding expression, including
large arithmetic-only counts near 2^63. For 0..64 full bytes and remainders
0, 1, 254, the grouped model predicts 6240 full-byte refusals, 195 terminal
refusals, 585 copy refusals and 390 successes. Status, length, entire sink
and canaries agree in 7410/7410 rows. Counts by native PC are inferred from
static branches. The scalar API exposes only the merged stage.

No new registerable bytes or gates. Both helpers already have relocation-
qualified published-crate rows in byte-coverage.json. No masks or compiler
identity comparison here. No claim about panic payloads, fault visibility,
indirect callee behavior, external memcpy implementation or global xrefs.
Next question is whether callers expose any intermediate sink state during
unwinding. No unwind behavior is inferred from the FDE ranges alone.
