# RE-002 #3929 — funty constants at the warm-address bit read

Linux x86-64 node #115, `artifacts/node/115/hl-node`
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
Repository revision `5cf3a2fdd3549e75e72e6eb04f23200f0abf33c7`. Non-UI evidence only.

## Finding

The failure call at 0x5bdf9f2 carries **a pointer to the saved index in RDI
and the original packed length in RSI**. The successful lookup uses a
64-bit Lsb0 selector. A fresh build separates the evidence for these two
claims. The same cold closure serves 32-bit, 64-bit and reversed-order
reads. Changing only funty's integral ONE in a control build changes both
the single-word selector and the successful bitvec read while preserving
the closure's instruction bytes. The bounds closure alone cannot identify
the numeric implementation.

RE-021-precompile-preflight-115 already describes the account loader,
compact branch and bit arithmetic. RE-002-node115-dep-vendored-crates-bitvec-proof
already identifies the location and compares domain constructors. This
packet follows the read edge through the callee's two formatting arguments
and tests sensitivity to the numeric constant. WarmAddresses::is_warm is
the vendor census attribution shared by several revm-context candidates.

## Static and source evidence

* In the 279-byte FDE at 0x5bdf8e0 the compact arm loads P+0x50 and
  P+0x58, spills the index at RSP and compares it with RSI shifted right
  three in a separate register. JBE reaches 0x5bdf9ef, preserving RSI.
  On success, the packed head plus index selects an eight-byte element.
  SHR by CL then AND AL,1 returns its low-indexed bit. The earlier
  unsigned index bound of 300 keeps the 32-bit word calculation in range.
* The 67-byte FDE at 0x5bdfa00 independently shifts RSI by three. With
  S the callee stack pointer after subtracting 40, [S] holds the logical
  length. The argument pairs at S+8 and S+24 contain (RDI, formatter)
  and (S, formatter). Both use slot 0x64df6c8. The call through
  0x64df6b8 receives the 27-byte format at 0x434ef0, S+8, and location
  0x64bf1a8. The target RELATIVE entries and probe symbol roles are
  checked separately. The immutable probe matches slice/api.rs line
  2594 column 4. The mutable control uses line 2602 column 23.
* Under src/node115-db/vendor, bitvec-1.1.1 requests funty ^2.0
  without defaults. BitSliceIndex::index reaches BitRef::from_bitptr,
  BitPtr::read and BitStore::get_bit. In src/store.rs the masked value
  is compared with Integral::ZERO. Lsb0::select in src/order.rs shifts
  R::ONE. BitRegister extends funty::Unsigned, which extends Integral.
  The MIT funty-2.0.0/src/lib.rs implementation supplies zero and one.
  The probe's direct Integral expression and the bitvec read both lower
  to BT/SETB. For 64-bit registers this selects the same bit as the
  target shift and mask. The read and wide symbols alias. The u32
  control shifts by five and Msb0 shifts left before extracting bit 63.

## Comparison and controls

The verifier decodes the two PC-relative FDE starts and ranges, verifies
both hashes per prior window and recomputes raw differences. Nine caller
bytes differ within three rel32 fields. Three prior helper bytes differ
within the location field. The fresh object differs in 13 bytes within
four disp32 fields. Binding GOTPCREL at offsets 20 and 63 and PC32 at
45 and 52 to observed target addresses yields 67/67 identical bytes
without a residual mask. Build path prefixes and vendor version suffixes
differ. The format, location coordinates and source suffix are compared
separately. This is conditional placement, not a prediction of link layout.

The verifier flips one bit at 0x5bdf9bd (word shift) and 0x5bdf9f3
(call displacement) separately in memory. Both fail the instruction
checks independently of hashing. The second build passes a temporary
ONE=2 substitution to rustc on stdin. Both successful paths then shift
right, mask with two and shift once more. For word 1 and index 0 that
returns false where the target returns true. The 4096 one-hot comparisons
check the decoded expressions offline. No target or probe code runs.

## Replay

From the repository root with Python 3, Capstone 5 (tested 5.0.7),
pyelftools (tested 0.33), rustc +1.95.0 and its installed Linux x86-64
target, retain the vendor-census and thinlto-constant-references packets.

```sh
P=research/work-items/RE-002-node115-local23-funty-proof
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

Sequential direct rustc builds use opt-level 3, checked overflow, no
optional crate features, and radium's x86-64 atomic cfgs. Only scratch
rlibs and an unlinked object are produced under work. These choices
describe the probe. The target's feature graph, exact versions, source
edits, usize versus u64, downstream formatter and panic implementations,
other map calls and whole-node equivalence remain open. No unique funty
ownership, additional byte coverage or milestone credit is claimed.
