# RE-001 #3906 · Can a Reserve sequence omit its last element?

Foundation, Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison from repository revision 16a103c42a. All addresses
are ELF VAs. No executable under study was run. No window or gate change.

## Evidence

In [0x3733060,0x37333a2), the call at 0x3733194 (e8 77 a0 b3 ff)
reaches [0x326d210,0x326ecb8), FDE 0x11d9958. The invalid length
descriptor at 0x64628d0 says “struct Reserve with 10 elements”.
The sequence path rejects a short input at +0x124c, +0x12ed and
+0x1313 with lengths 7, 8 and 9. The last branch compares the
word at rsp+0x28 against 2 after the +0x1300 call.

The 270-byte helper [0x3045540,0x304564e) distinguishes three cases.
An exhausted sequence branches to 0x304558a and returns tag 2 in the
payload with success byte 9. Marker 0xc0 takes the zero path at
0x30455d1. A successful numeric read via 0x64e2580 → 0x348e980 sets
the payload tag to 1 at 0x30455ff. The Rust next_element model for
Option<Ltv> agrees at 262/270 raw bytes and 262/262 outside two fields.
Hence an explicit nil supplies the last element while exhaustion
fails the enclosing length check. Ltv is an inferred u64 newtype.
This previously registered helper receives no second credit.

The map path has a different rule. The three missing-key messages
reference l, y and o. The eleven entries at 0x703554 include index 4
at +0x6e5 and index 6 at +0x93a. Their duplicate branches name M and l.
The latter reads LegMap via 0x2f793e0, independently compared in
[leg-map-pair](../RE-001-node115-foundation-leg-map-pair/README.md).
The sequence reaches that reader through 0x3045220. Both forms of
Time call 0x3d4f3c0. Names, generics and the original derive strategy
remain inferences.

## Implementation and comparison

Two fresh builds use the existing locked RE-008 state model with
a second newtype around the two-element LegMap array, UsdcPx options,
and no sequence defaults for yearly_rate_curve or ltv. build.sh and
map.py adapt a scratch copy of the licensed derive to select a named
TimeSeed for this record in both representations. No vendor edits.
A separate binary-config consumer retains the relevant specialization.
The default configuration emits 6,826 bytes. Restoring the ltv default
alone emits 6,817 bytes and conditionally zeroes the absent tag.

Both binary-config builds emit the same complete 6,824-byte STT_FUNC.
The result is **unmatched** at 6,361/6,824 raw and 6,348/6,356 outside
the object's 53 PC32, 45 PLT32 and 19 GOTPCREL four-byte fields.
comparison.json records both hashes, each field and addend, raw offsets,
GOT and direct destinations, children, CFI and the matching 76-byte LSDA
at 0x2a76f4. bodies.bin retains the unlinked object bytes. All 479
dispatch entries at 0x702e04, 0x703188, 0x7031d0 and 0x703554 agree
with the compiled labels. The placement check derives symbol bases
from target operands and tests their consistency.

The eight remaining differences are one-byte stack displacements.
For M the target uses rsp+0x70 and the build uses rsp+0x68. For l
the order reverses. Each flag has initialization, duplicate test, set
and final presence test. The normal control-flow walk follows both arms
and all dispatch entries, stopping at returns, traps and the checked
panic calls. It reaches 1,374 of 1,411 instructions and accounts for
every direct access to these slots. All eleven sequence accesses remain
identical. A global slot swap would corrupt them. No stack mask is used.
The walk does not model aliases through pointers or exceptional edges.

Of 31 local helper comparisons, 25 qualify. The error drop at 0x30273d0
differs at equal length and 0x2f90a40 gives 1,365/1,340 source/target
bytes. Four runtime helpers have no local candidate. Recursive binding,
full vtables, panic paths, personality, CIE and final ELF layout remain
open. Next isolate why the allocator orders the M and l spills differently.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3 with assertions,
Capstone 5.0.7 and pyelftools 0.33. From the repository root with
fresh output paths, release ThinLTO, overflow checks, four consumer
codegen units, v0 mangling and the existing locked jemalloc build.

~~~bash
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
p=research/work-items/RE-001-node115-foundation-reserve-sequence
bash "$base/build.sh" work/deps89a
for d in req89a req89b; do bash "$p/build.sh" "$d" work/deps89a; done
bash "$p/build.sh" rmap85 work/deps89a default
python3 -B "$p/rebuild.py" work/req89{a,b} work/rmap85 >work/replay89.log
cmp "$p/offline.log" work/replay89.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Initial capture adds --write. Only crate and LLVM symbol disambiguators
are ignored across builds. The checks flip each displacement and test
the changed destination or residual. A shifted start, truncated body,
opcode flip and dropped fields fail against the qualifying tenth-field
helper. offline.log includes both positive and negative results.
