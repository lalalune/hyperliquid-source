# RE-008 #3926 · Which transactions reach the mempool weight loop?

Consensus, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99dbb52ccc. Static inspection and MIT Rust object comparison.
Addresses are ELF virtual addresses with exclusive ends.

## Evidence

The [inventory](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
listed 0x2e215f0 as caller-only. The [trace](../RE-008-node115-consensus-multistep-trace/README.md)
covered decode failure in I06 with a stub and left the oversize path untraced.
This comparison covers both branches and the success loop in the same function.

Both calls are E8 instructions on decoded boundaries. At 0x2e0d7c1 in
0x2e098e0..0x2e11140 and 0x2e1aaac in 0x2e1a120..0x2e1b59f they
resolve to 0x2e215f0..0x2e2183d. The second caller references Location
0x6451c00 at 0x2e1b3ce. Its RELATIVE resolves to
`node/src/consensus/mempool.rs` at 0x44f69a, line 338 column 32.
These callers and the consensus error tags support attribution to mempool
admission. The target FDE at 0x11b259c covers 124 instructions.

* RDI receives the output pointer, RSI the address of a 32-byte key and
  RDX the reference-counted byte buffer. At 0x2e21610 the length at
  +0x20 is compared with 5,000,000. JBE admits the boundary. One byte
  over it skips decoding and returns outer 1, tag 43, length at +16 and
  the key at +24. The common error exit decrements the strong count.
* The call at 0x2e21653 takes a slice. A first word other than 418
  selects the 112-byte error move and the call at 0x2e21781. The result
  is outer 1, tag 37, key at +9. The names TxTooLarge and
  AddTxNotSignedAction come from the [error model](../RE-001-node115-consensus-error-fields/diag.rs).
* Word 418 selects a 56-byte batch at +8. Empty input to the loop
  produces zero. Otherwise R13 receives the weight function from
  0x64e4f20. The call at 0x2e216d3 takes the element address plus 16,
  advancing 360 bytes per element. ADD and the two carry moves clamp
  the running unsigned sum to u64::MAX. Success writes outer 0, the
  batch at +8, the original handle at +64 and the sum at +72.
* On unwind from the weight call, 0x2e2180c releases the batch before
  releasing the handle. The other landing pad at 0x2e21807 skips the
  batch. The slow Arc paths share a slot. See [offline.log](offline.log)
  for the relocation sites, slot values, frame programs and LSDA bytes.

### Handoff to the two callers

Both callers move the 72 bytes after the outer tag before testing that tag.
The last qword is the weight only on success. In 0x2e098e0 it moves via
rsp+0x260 to rsp+0x770. After the entry call to 0x2db2090, result 1
selects replacement. For nonzero RDX the value address is RDX + 0x168
+ 72 times the index. Otherwise the wrapped ring index selects a 104-byte
row and the value starts 32 bytes into it. At 0x2e0da83 the old weight
is saved. At 0x2e0dac6 the new weight goes to value +64. The preceding
64 bytes of the value are replaced at 0x2e0daed..0x2e0daff.
The [generic entry comparison](../RE-008-node115-l1map-entry-layouts/README.md)
leaves the 72-byte value type ambiguous. This caller supplies a concrete
use of that layout with a decoded batch, Arc and weight. It gives no
type guarantee for other instantiations.

In 0x2e1a120 the qword at rsp+0x1f8 moves through rsp+0x110 to
rsp+0x2d0. The path reaching 0x2e1ad7e passes the value at rsp+0x290
in RCX to 0x57bbfd0 via slot 0x64e8688. If its result byte is 46, the
qword at +64 is forwarded to rsp+0x120. The log includes decoded
instructions along these paths. The branch meanings beyond these
observations remain open.

## Implementation and comparison

[admit.rs](admit.rs) uses the standard Arc, Vec, Result and an external
Rust decoder. [storage.rs](storage.rs) makes Arc release available from
an upstream rlib. The declared error variants, alignment, unused fields
and named-field construction order are layout and code generation
hypotheses. The external functions and drop wrapper are boundaries.
The error layout is a witness for the observed niche and copy size.
This probe is built for static comparison only.

Two independent builds agree on the complete STT_FUNC, relocations and
unwind records. One relocation-qualified window, zero raw-equal. Of 589
bytes, 558 agree raw and all 557 outside RELA agree. The only excluded
fields are five GOTPCREL and three PLT32 signed four-byte operands with
addend -4. [census.json](census.json) records the symbols, destinations,
raw differences and hashes. Applying S + A - P with the slot or direct
endpoint reproduces 589/589 bytes. The CIE omits the personality pointer
from comparison. CFI excludes frame links, PC, LSDA pointer and trailing
padding. The exception table bytes agree.

The verifier rejects truncation, extension and one low-bit change at each
of 589 positions. Lowering the limit by one changes offset 34. Moving the
failure tag changes 426. Increasing the stride by eight changes 191, 247
and 254. Plain saturating_add produces 582 bytes. Replacing map_or_else
with map_err gives 564 bytes. Source spelling remains unknown.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0
and LLVM 22.1.2. Run from the repository root. No Cargo dependencies.
The script emits an O3 rlib and a single-CGU PIE object with overflow
checks enabled. Only the object code is read.

```sh
p=research/work-items/RE-008-node115-mempool-admission
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" >work/admission.log
cmp "$p/offline.log" work/admission.log
objdump -d -Mintel --start-address=0x2e215f0 --stop-address=0x2e2183d artifacts/node/115/hl-node
```

## Results and limitations

The target of the decoder slot is 0x36abb10 and the weight slot points
to 0x36c5a80. Neither implementation is measured here. The error release
0x2df6730, batch cleanup 0x2dff490, Arc slow release, panic, unwinder and
personality linkage remain separate obligations. No helper credit, new
vtable claim or gate change. Next trace the non-replacement branch at 0x2e0d983
through its insertion and unwind exits.
