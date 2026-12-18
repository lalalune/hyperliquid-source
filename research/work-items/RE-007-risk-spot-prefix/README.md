# RE-007 #3916 · Spot pro rata allocation and failure prefix

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 25197b1045 with RE-007-risk-settled-rmp. Static analysis only.
Can an in-place Rust iterator reproduce the conversion, selection and
early exit of the spot holder allocation loop?

## Evidence

ELF VA 0x3d5e540..0x3d5e817 is a complete 727-byte .eh_frame FDE.
In the caller 0x3bfd3c0..0x3bfdb3c, stores at 0x3bfd45b..0x3bfd4be
initialize the error slot to 0x1a2, four iterator words and five
pointers. The direct call at 0x3bfd4d6 returns a Vec descriptor.
The caller tests the slot before reading the success length. The
ordering and carry boundary agree with RE-001-node115-spot-prefix-filter.

* At 0x3d5e600 the final qword of each 32-byte row converts as unsigned
  to binary64. Divide by the unsigned value through input +0x28. Both
  unordered or below zero at 0x3d5e645 and above 1.01 at 0x3d5e650
  branch to 0x3d5e7bd. That exit takes Location 0x6479c20
  (spot_clearinghouse.rs:959:98) through GOT 0x64df830 to 0x1680c10,
  the Option unwrap failure with message at 0x46e992. In particular
  a positive numerator divided by zero fails the upper comparison,
  and zero divided by zero fails the first comparison. Reachability
  of a zero denominator through the ordinary caller is unproven.
* Multiply the accepted ratio by the unsigned value through +0x20.
  The infinity comparison at 0x3d5e678 branches to zero on equal or
  unordered. Finite output above 2^64 is clamped. Conversion at
  0x3d5e695..0x3d5e6cd uses two truncations and the predecessor of
  2^64 as a saturation boundary. At 0x3d5e6d5 a value strictly below
  the threshold through +0x30 skips the row. Equality is retained.
* At 0x3d5e6e1 carry precedes the store through +0x38. The error
  block formats the old aggregate and current amount (0x444ed0),
  conditionally drops the prior error via 0x3d57b80 and stores tag
  0x109. The candidate word is stored at error +32. Its semantic
  status as an active field is unknown. The prior prefix survives.
  The returned length at 0x3d5e796 is the output displacement divided
  by 32. No fresh output allocation appears on the normal path.

## Implementation and comparison

row.rs uses filter_map followed by map_while to keep the distinction
between skipping and stopping. The Rust Input models the observed
descriptor. The 20-byte user ID, wei units and names follow
RE-007-node115-spot-clearinghouse-accounting. There are 24 copied
bytes before the amount. The FDE alone does not prove the ID width.
The error layout uses MIT stand-ins adapted from
src/node115-risk-question-template, with the wide arm sized for the
112 bytes consumed at 0x3bfd6f5..0x3bfd760. Unobserved variants are
not recovered error semantics. The existing compute_pro_rata_allocations
in src/clearinghouse returns RatioOutOfBounds on the invalid ratio.
Here the unwrap edge is modeled explicitly. No behavior gate change.

Two builds produce identical compiler bodies and RELA. The target has
166 instructions, the rebuilt public collect_rows has 162. Both have
the same selected comparison and branch order and eight matching
constant loads (first eight bytes checked per load). The target keeps
the input address for unwind cleanup and puts the failed unwrap after
the normal return. The candidate keeps the base and capacity in
registers and places the unwrap before overflow handling. Both have
a 0x88-byte frame. An earlier internal generic collector measured
715 bytes and omitted the return pointer move. Neither matches.
The registered comparison is an extent mismatch, 718 versus 727.
No aligned-byte score, masks, raw-equal window or new helper credit.
The original exceptional exits, allocation and drop bodies, CFI,
LSDA, full data and vtable identity and a whole-component denominator
remain open. Next test the standard Result iterator's in-place
collection specialization with the same 112-byte error layout.

## Reproduce

Linux x86-64, Rust 1.95.0, Python 3.12, Capstone 5.0.7 and pyelftools
0.33. Use the two release builds from RE-007-risk-settled-rmp for
their locked tikv-jemallocator 0.6.0 dependency. The application
harness uses only std and that allocator. The comparison uses the
complete post-ThinLTO STT_FUNC. The separate test binary runs synthetic
rows only. Reproduce from the repository root.

```sh
p=research/work-items/RE-007-risk-spot-prefix
rustc +1.95.0 -Vv
for i in a b; do
  bash "$p/build.sh" "work/sr8c-$i" "work/prefix12/final-$i"
done
python3 -B "$p/check.py" work/prefix12/final-a work/prefix12/final-b
sha256sum -c "$p/MANIFEST.sha256"
objdump -d -Mintel --start-address=0x3d5e540 --stop-address=0x3d5e817 artifacts/node/115/hl-node
python3 -B "$p/register.py"
make catalogue
```

Append --write to check.py to regenerate records.json and bodies.bin.
offline.log preserves both hex strings, the real object relocations,
selected instruction offsets, constant words and tests. Each side
rejects truncation, extension and four reversed branch conditions.
The five tests cover empty and filtered input, stable storage,
truncation, saturation, threshold equality, prior-error replacement,
carry before a later invalid row, and two ratio failures. They test the
candidate and supply no captured execution evidence.
