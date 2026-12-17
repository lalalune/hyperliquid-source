# RE-002 · Decimal arithmetic and the binary64 scale clamp

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild 18 complete functions with rust_decimal 1.36.0, overflow
checks enabled, on Rust 1.95.0. The compiler section digests agree
with the earlier census on all 18. The initial agreement is
13,186 of 13,733 bytes. Applying 170 independently placed operands
reproduces all 13,733 bytes. The 48 switch bytes are checked separately.
The [report](linked-comparison.json) retains section indices, offsets
and per-field controls. None of these functions were previously complete.

## The small-value branch

The [earlier conversion analysis](../RE-008-node115-factor-f64-decimal-source/)
identified the coefficient conversion. The complete compiler body at
0x5c43c60 now matches through the last panic call ending at 0x5c4420d.
The three source coordinates from decimal.rs are 2190:13, 2150:13
and 2173:17. Each has a single descriptor. The three calls reach
subtraction, addition and addition overflow handlers, respectively.

At 0x5c43ed3 through 0x5c43ee2 the routine checks the high, intermediate
and low division inputs. If all quotient limbs are zero, execution
branches to 0x5c43f24 and clears the exponent before reaching the
remainder comparison at 0x5c43ef4. This includes the last reduction to
scale 28. A coefficient of 5 through 9 at scale 29 still underflows.
The proposed final-step rounding in #8433 contradicts that branch.

## Placement

* Use the [earlier registry](../../../research/byte-windows.json)
  from the commit in the replay below to bind full unlinked section
  digests and FDE extents. A unique method in the compiler objects
  is required for each. The two previously identified destinations
  outside this set at 0x5c43970 and 0x5c46ee0 receive no new credit.
* Read the source file, line and column from the compiler's location
  objects. Compare the suffix after the crate root to the vendor path
  in the executable. For the iterator in unit 6, enumerate.rs 82:9
  has 23 candidates. It follows two unique enumerate descriptors
  and precedes ops/add.rs 164:9 in a contiguous sequence of 24-byte
  records. No reference from the measured function chooses that copy.
* Use [independently compiled panic helpers](../RE-002-node115-zmij-source-link/)
  and the complete registered standard library functions to find
  unique GOT slots. The 62 GOT references and 62 source locations
  are distinct from the 23 direct branches.
* Five units use the same ten powers of ten. The matched text order
  is 1, 2, 5, 6, 7. The first three tables abut a unique subtraction
  message, an invalid-decimal message and two larger constant arrays.
  The last two sit together after the joined divide-by-zero and capacity
  messages. Capacity overflow alone occurs more than once. Assign the
  two remaining tables in unit order. This is a layout inference tested
  against all 17 references. The rounding switch immediately before
  the subtraction message must match all 12 signed case offsets.
* Generate every placement before scoring the caller bytes. Shifting
  each destination by eight fails all 170 checks, changing 176 positions.
  No whole-library or unique production release conclusion follows.
  The two local Rust library containers differ in their full archive
  digests. Only the measured sections and resulting archives agree.

The Wave 20 checker originally rejected the concurrent registration of
11 IndexMap insertions and one Tokio drop. Its reconstruction plan now
checks both hashes for each of the three added archives, excludes
non-Wave 20 entries and checks the specific abort-handle ID.

## Offline replay

Use Python 3.14 with pyelftools 0.33, Rust 1.95.0, GNU ar and the
locked crates in the Cargo cache. Repeat with a second fresh output
directory. Both roots reproduced the [recorded hashes](offline.log).
No captured executable ran.

```sh
set -e
packet=research/work-items/RE-002-node115-rust-decimal-arithmetic-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
git show e8fba7168dcb004575c2aed553214b9ecfda1c14:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C overflow-checks=yes' cargo +1.95.0 build --target-dir "$tmp" \
  --manifest-path research/work-items/RE-002-node115-vendor-census/build1/Cargo.toml \
  --offline --locked --release -j 2 -p rust_decimal:1.36.0
python3 -B "$packet/rebuild.py" "$tmp"/release/deps/librust_decimal-*.rlib "$tmp/registry.json"
```
