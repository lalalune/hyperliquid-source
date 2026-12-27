# RE-012 #3921 · Which error does the coin reader unwrap?

Info API, Linux x86-64 node #115, ELF VA 0x2b7ca30..0x2b7cdad.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. Only this packet changes.
Static MIT probe. No node, harness or network execution.

## Result

The missing row after successful asset parsing constructs **Invalid perp DEX**
(tag 0x156). Its unwrap uses a Debug method that formats the error via
Display. The [r4a harness](../RE-015-i3921-functions-r4a-115/harness/src/defaults.rs)
calls the tag NoAnnotationStore and uses a placeholder formatter.
This is the bounds failure at 0x2b7cd5b, distinct from returning a
lookup failure to the caller. Reachability in valid state remains open.

| Compiled object | Target bytes | Raw equal | Equal outside RELA |
| --- | ---: | ---: | ---: |
| Reader in all three builds | 893 | 785 | 784/801 |
| Original or signed-only Debug | 58 | 50-byte build | length mismatch |
| New Debug at 0x46ef6d0 | 58 | 46 | 46/46 |
| New reference formatter at 0x46dd810 | 9 | 5 | 5/5 |

The gain is a compiled path from the reader's own vtable through both
methods. The individual helper windows already exist under bridge and
serialization. The bridge label suggests Display forwarding to Debug.
Here the object symbols, vtable and target dispatch support the reverse
direction for this use. The [existing message table](../action-wire-error-display-115/README.md)
independently covers the terminal arm. No extra registry bytes claimed.

## Evidence

* Reader displacement +0x33f selects 0x648c5f8. The compiled table has
  size 112, alignment 16 and the same drop symbol as reader calls at
  fields +0x131 and +0x36b. All three target edges select 0x44e0810.
  The location at 0x648b990 names l1/src/dex_registry/clearinghouses.rs
  line 11 column 29. The call via 0x64df6a0 goes to 0x1680c30.
* The table's +24 object relocation names ActionError Debug. The target
  RELATIVE addend is 0x46ef6d0. Its +19 operand selects the reference
  formatter, +38 selects the identical two-byte format descriptor, and
  +49 selects core::fmt::write via 0x64df6f0. The reference tail operand
  +5 names ActionError Display and selects 0x46ef710 via 0x64e28a0.
  Signed table entry 0x7d8c1c + 4 × 342 selects 0x46f0d64, which passes
  16 bytes from 0x4558a0. [format.rs](format.rs) supports that arm only.
* The signed control models Some(i64) after 0x2c65980. Target r8d=1
  and r9=rax flow through 0x2ed5b30's two saved words, its +0x28
  capture and 0x2ef3f00's stack copy to 0x447fe90. The bit test,
  conditional select and signed overflow handling support this model.
  Both signed and unsigned builds leave the same 17 fixed offsets
  unequal. Register allocation exchanges rbp/r13 and the output lea
  precedes the tag move. This ABI cannot establish source signedness.

[Baseline](baseline.log), [signed only](signed.log) and [new](new.log)
retain target and object hex, RELA, fixed differences and selected
instructions. The two differing instruction lists are target then build.
Only four bytes per emitted PC32, PLT32 or GOTPCREL are excluded from
fixed counts. No placement or register normalization. Six in-memory
corruptions exercise tag, size, opcode, reference displacement, arm
offset and text checks. Negative controls test the comparator only.

## Reproduce

Run at repository root with rustup 1.95.0 and x86_64-unknown-linux-gnu
installed, GNU ar, Python 3.12, pyelftools 0.33 and Capstone 5.0.7.
Tested on macOS arm64. [replay.py](replay.py) extracts the relevant MIT
r4a declarations from harness/sampler/src/{lib,user}.rs and
harness/src/{defaults,user}.rs. It ends Ledger after dexes and retains
the extra callers. Two sequential rustc invocations build each variant
in temporary storage. This is a focused rebuild, separate from r4a's
full Cargo profile. Symbol hashes may vary by toolchain.

```sh
p=research/work-items/RE-012-i3921-compiled-2b7ca30-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
for mode in baseline signed new; do
  python3 -I -B "$p/replay.py" "$PWD" "$mode" || exit 1
done
```

The reader still has five instruction runs open. Exploratory scheduler
and CPU changes gave no improvement. The complete Display dispatcher,
drop body, lookup, default initializer, builder, location equality,
remaining referents, unwind and whole ELF are outside this comparison.
The r4a helper stubs remain. No full reply or identity claim. No gate
changes. A next comparison could isolate live ranges across the eager
error drop before the lookup.
