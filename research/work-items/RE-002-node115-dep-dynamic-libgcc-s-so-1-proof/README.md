# RE-002 #3929 · libgcc_s and the #115 backtrace formatter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed base `f9da05f51bbdb6ffc24375b003743eac78660f8a`. All addresses are
ELF virtual addresses before load bias. Only this packet changes. The verifier
replays the installed Rust 1.95.0 std/core relocatable objects offline, the
log preserves inputs and comparisons, and the manifest pins those files and
this note. No new compilation or captured execution.

## Coordinator candidate

Upgrade existing foundation/rust-std row `node115-std-5c806c0`
(`RE-002-node115-std-census`, 0x5c806c0..0x5c80920 exclusive).
The byte catalogue credits 560/608 raw, 548/548 outside relocation fields.
All 48 differing bytes fall within 15 four-byte fields. Replaying all 15
produces 608/608 without a final mask. This is an overlapping upgrade with
zero new code extent. The shared CIE and exception data are supporting
evidence only. No gate or registry changes.

## Observations

* `RE-002-build-provenance/provenance-115.json` lists libgcc_s.so.1.
  `RE-002-node115-vendor-inventory` provides no matching provider source pin.
  The ELF confirms DT_NEEDED and the 14 undefined names counted in
  `RE-002-i3929-release-relro-vtable-unwind-audit`. Joining version needs
  to dynamic relocations gives 13 GLOB_DAT and three JUMP_SLOT entries.
  GetIP and Backtrace each use both forms. The log records each ABI and slot.
* At 0x5c807a2 a zero tag selects the call at 0x5c807aa through 0x64ec638
  (_Unwind_GetIP@GCC_3.0). Otherwise the code keeps the value from +8.
  Only the first Symbol::name call (0x5c807bd) and print_raw_with_column
  (0x5c808d3) have cleanup edges. The second name call at 0x5c807ee has none.
  The two protected ranges [243,259) and [510,540) are relative to entry.
  At +592 the landing pad increments the same saved object's +0x18 word
  as the normal path at 0x5c808e6, forwards RAX in RDI and calls
  _Unwind_Resume@GCC_3.0 via PLT 0x63f0a50 and slot 0x64ee178.
  The CFG walk treats Resume as terminal. It reaches 150 ordinary and four
  cleanup instructions. The counter's interpretation as formatting progress
  is inferred from the matched std closure.
* The actual .eh_frame_hdr entry selects FDE 0x13cc654. The object FDE
  identifies the closure and its LSDA via PC32 relocations. Its 32-byte
  LSDA is unique at 0x3fee8c. The CIE shape alone was ambiguous. Requiring
  its indirect personality reference to use the unique RELATIVE pointer
  to registered rust_eh_personality selects 0x103d604. Recomputing that
  reference, the FDE backward CIE distance and both PC32 fields removes
  4/32 CIE and 11/80 FDE raw differences. The index TSV agrees.

## Placement assumptions and controls

The full caller is withheld from helper matching. The preceding hard_link
closure and object alignment predict entry. Peer searches ignore only the
logged four-byte RELA fields. Three helper objects have no fixed-byte hit.
For those, the verifier checks disjoint linked record names and target
hashes from thinlto-external-slots-link, thin-sysroot-neighbor-link and
std-vtable-link. Literal .97 needs the preceding two literals as context.
For type 2/4/9 the verifier computes symbol, local or PLT destination, or
GOT slot respectively, minus four minus field VA. No caller operand is an
input to placement. The usize formatter shares code with another slot.
The same symbol at 0x5ca46a0+190 selects 0x64df6c8. Substitution of
0x64e0a98 fails at offsets 127–129. A copied LSDA with the first landing
moved one byte is rejected by the decoded range check.

The string Display thunk has 24 masked alternatives elsewhere. Its
predicted address 0x5ca7380 follows the unique Location formatter with
alignment. The actual register moves differ from the object. Both the
caller comparison and tail binding to Formatter::pad support this placement,
but the thunk itself remains unmatched by this object. Other helper bodies
are anchors only. The Rust sysroot archives (MIT or Apache-2.0) and compiler
commit are pinned in the log. The match does not establish private changes,
original flags, a full build graph, runtime symbol resolution or the loaded
libgcc build, fork or source revision. Provider identity would require
independent deployment artifact provenance. Next compare the thunk against
a licensed rebuild with different optimization settings.

## Replay from repository root

```sh
p=research/work-items/RE-002-node115-dep-dynamic-libgcc-s-so-1-proof
make doctor
make verify
python3 "$p/verify.py" >work/libgcc-replay.log
cmp "$p/offline.log" work/libgcc-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

On the reviewed base doctor passed. Verify passed artifact signatures and
import checks then stopped in verify_packets.py with a packet digest mismatch
for src/node115-agent-erase-state/nonce.rs outside this change. Run the
remaining commands independently. The log gives tool versions, raw object
and replay hex, ELF field types, addends, placements, differences and CFG.
Use the same x86_64-unknown-linux-gnu rustc +1.95.0 sysroot and logged tool
versions for byte-identical log output.
