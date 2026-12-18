# RE-004 #3913 · Fee bucket pretty JSON

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f4f914116a. Does the six-word shape from
[the owned MessagePack writer](../RE-004-node115-fee-bucket-owned-rmp/)
also reproduce the pretty JSON writer? One new first-party comparison.
No gate request.

## Evidence

ELF virtual addresses. The .eh_frame FDE at 0xf84284 covers
[0x549ac10, 0x549b05f). The .text E8 scan finds one enclosing caller,
0x5055890. Linear Capstone decoding confirms the call at 0x5055c8d
and covers the entire writer. No indirect caller census.

* At 0x549ac1e the depth is checked against usize::MAX. Six words
  at +0 through +40 in steps of eight determine the nonempty test at
  0x549acb5. The empty path restores depth and writes the closing brace.
* The key addresses in [offline.log](offline.log) resolve to V, U, C,
  r, F and T in order. Each call receives length one in edx. The first
  call at 0x549ad02 targets 0x507a940. The five remaining calls starting
  at 0x549ad7e target 0x507d0f0. Each helper writes the two bytes 3a 20
  and loads a word for decimal conversion through 0x50fc010 or 0x4dfe400.
* The nonempty completion path checks depth again at 0x549ae97.
  The memcpy address is loaded through the slot at 0x64df508 for
  indentation. The two overflow locations agree on serde_json/src/ser.rs
  and line/column 2022:9 and 2032:9. Absolute source paths differ.

The field order, key bytes, strides and two call targets support the
UserFeeBucket attribution. A u64 newtype for V and plain u64 for the
other fields reproduce the split. The name Volume is provisional.
The comparison does not establish the source names or accounting units.

## Implementation and comparison

[bucket.rs](bucket.rs) uses the locked TokenInfo harness dependencies
(serde 1.0.229, serde_json 1.0.154, tikv-jemallocator 0.6.0).
Two release directories, rustc 1.95.0, LLVM 22.1.2, 16 CGUs, ThinLTO,
checked overflow. Lowering the inline threshold to 100 alone produced
1,046 bytes with a separate extend_from_slice call. With cold callsite
threshold 80 and cold import multiplier zero both builds give identical
1,103-byte objects for this function. These are probe parameters.

[Unplaced bytes](bodies.bin) and [target, symbols and bindings](census.json)
give 1,016 raw-equal bytes. Only 23 emitted four-byte fields with addend
-4 are placed. Eight PC32 references bind the six keys and two Locations,
eleven PLT32 calls bind the two map entries and five reserve calls, and
four GOTPCREL references bind memcpy, Error::syntax and the two overflow
panics. The verifier checks dynamic symbol or RELATIVE target and compares
all bytes after placement. CIE and FDE programs agree excluding the
FDE CIE pointer and initial PC. No separate LSDA comparison.

* A low-bit change at each byte fails equality after fixed placement.
  Changing F to f produces identical unplaced code and fails the key
  check at +0x20c. This control exercises the one-byte data binding.
* [Offline Rust tests](build.log) cover all 64 zero/nonzero subsets
  including empty, 9/10, 9999/10000 and u64::MAX. They exercise the
  projection against the observed key order. No target execution.
* 0x28b9440 and 0x3c1df50 agree outside those fields but all eleven
  direct call destinations differ. Both copies are excluded.

## Reproduce

From repository root on Linux x86-64 with Python 3.12 and Capstone 5.
Only the independently authored subset test runs. The build needs
the locked dependencies available offline.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-bucket-pretty
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

No callee credit. The map entry bodies are 151 and 275 bytes against
251 and 252. Next isolate the two unsigned itoa calls using the
locked 1.0.11 dependency and check their return ABI. Binding the
observed destinations leaves linker placement, deeper calls, data
identity, vtables and whole-component ownership open.
