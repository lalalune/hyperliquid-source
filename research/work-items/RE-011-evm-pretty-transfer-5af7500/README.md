# RE-011 #3918 | Pretty JSON transfer and send writers

Component evm. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e8398345f8 plus RE-011-evm-hashes-2232a20 for the comparison helpers.
Four relocation-qualified first-party bodies and six vendored dependency
instances. No gate request.

## Observations

ELF virtual addresses with exclusive ends. census.json records the unique
.eh_frame entries, original text, direct edges, enclosing FDEs, every
relocation, symbol bindings, helper extents and decoded data references.
The scan looks for E8/E9 across .text and checks instruction boundaries
from each caller's start. Indirect references remain open.

| Inferred writer | Direct calls | FDE | Raw equal | Outside relocations |
|---|---|---|---|---|
| Native transfer | 0x5089a6f | 0x5af7500..0x5af76c2 | 395/450 | 390/390 |
| ERC20 transfer | 0x5069134, 0x50692d3, 0x509f40f | 0x5af6bb0..0x5af6e97 | 650/743 | 643/643 |
| SendToEvmData | 0x259818a | 0x22f2810..0x22f2a17 | 448/519 | 439/439 |
| SendToEvmData | 0x5087aaa | 0x5b04fe0..0x5b051e4 | 442/516 | 436/436 |

The two SendToEvmData bodies address recipient, chain, gas, nonce and data
at +32, +80, +64, +72 and +0 in that order. Each literal matches, including
destination_recipient and destination_chain_id. Compare the independent
field analysis in tools/send_to_evm_data_json_115.py for 0x22f2810.
There the opening brace store is followed by inc rax and a length store.
At 0x5b04fe0 the compiler emits a memory increment instead. The same
three-byte length difference distinguishes the two transfer bodies here
from the 0x22eab20 and 0x22ea830 instances in
RE-011-node115-evm-json-pretty-22eab20. Those earlier bodies receive no
additional credit.

Native directly references wei and user. ERC20 also references token,
system_address and contract, with its final field delegated to 0x5b67a50.
The three shorter instances share key writer 0x510d230, end_object
0x5b56530 and reserve 0x5963a10. The longer send instance calls 0x26077c0,
0x232b070 and 0x231e050 instead. At serializer offset +24 an indent of
u64::MAX takes the overflow edge before the opening byte. Both panic
Locations resolve through R_X86_64_RELATIVE entries to the same 59-byte
serde_json path at 0x449ad3, lines 664 and 2022, columns 42 and 9.

## Implementation and comparison

census.py reuses the MIT pretty JSON harness above, including its locked
serde 1.0.229, serde_json 1.0.154, prims and auxiliary monomorphizations.
Both profiles instantiate the same derived send.rs record and additional
users of its fields to keep the adapters outlined. A nonzero first word
and a slice at +8 model the observation that the byte payload pointer and
length are at +8 and +16. The zero first word is available for None.
The recipient uses const-hex 1.14.0. The data writer is a stand-in.
Ownership and allocation strategy remain open.

The cross_checks in census.json follow exact relocation symbols through
each ERC20 serializer, field adapter and map entry to the matching send
serializer. The plain path is 0x22ea830 → 0x2339440 → 0x2598140 → 0x22f2810.
The buffer path is 0x5af6bb0 → 0x5b67a50 → 0x5087a60 → 0x5b04fe0.
The two 55-byte field adapters reference send_to_evm_data at 0x453740.
The 228-byte map entries check the first qword at 0x259817e and 0x5087a9e.
On zero they store null at 0x25981b1 and 0x5087ad1. Otherwise they call
the send body with the same address. This supports Option<SendToEvmData>
occupying 88 bytes. An earlier model with Vec plus an extra word yielded
746 bytes for the shorter ERC20 target of 743. The nonzero first word
closes the gap. All five already registered comparisons in cross_checks
are excluded from the new totals.

The ordinary Vec writer gave 453 and 746 bytes for the transfer pair.
writer.rs implements std::io::Write for a borrowed Vec with a single-byte
append path and a bulk copy. Using it in the buffer profile reproduces
the shorter updates. This is a code generation hypothesis. The original
writer implementation and compiler partitioning are unknown. An object-only
probe without final ThinLTO linking gave 677 bytes for ERC20 and 524 for
the shorter send probe. The final build retains post-ThinLTO objects.

All four first-party STT_FUNC bodies were identical across two builds. Zero
raw-equal bodies, four relocation-qualified and zero unmatched among these
four. 1935/2228 bytes raw equal, 1908/1908 outside 80 four-byte PC32,
PLT32 and GOTPCREL operands, all with addend -4. No other text masks.
The symbol map is bijective within each body. All 29 literal references
match, including eight source Locations checked through their pointers.
CIE bytes match. FDE programs match outside the CIE link and initial PC.
None has an LSDA. No vtable operand was observed. The replay permits
bijective renaming of anonymous symbols, Rust hashes and ThinLTO suffixes
and movement of the object CIE link after checking its referent.

## Shared data adapters

The same two builds also reproduce the SerializeMap::serialize_entry
instances selected by the send serializers' actual object relocations.
These are shared serde instances, allocated to vendored-crates. Neither
counts toward first-party coverage.

| Send call | Full FDE | Byte writer | Raw equal | Outside relocations |
|---|---|---|---|---|
| 0x22f294e | 0x2591f70..0x2592003 | 0x25ce7e0 | 125/147 | 123/123 |
| 0x5b0511b | 0x506aac0..0x506ab53 | 0x50b45f0 | 126/147 | 123/123 |

Four direct edges enter the first adapter and three enter the second.
The non-send callers are outside this attribution. Each adapter writes
the colon and space, loads the payload pointer and length at +8 and +16,
calls the byte writer and marks has_value. The destinations agree with
the independently registered writers in RE-005-i3912-action-evm-json.
Both bodies have six relocations and two matching literal references,
including the Location at line 664. Their identical object text is
compared separately to disjoint FDEs. The entry totals are 251/294 raw
and 246/246 outside relocations. No further credit for the byte writers.

The model uses a Cell in the last word to allow interior mutability.
With an ordinary usize the compiler moved two loads ahead of the reserve
branch and produced a 170-byte entry. Propagating a generic serializer
error also retained an extra return check in a 172-byte probe. The
prefixed helper assumes infallible in-memory output and unwraps its
result. Its allocation and formatting strategy are outside the claim.
The precise last word type and whether it is atomic remain unknown.

## Shared recipient serializers

The plain send body's recipient relocation selects the 324-byte serializer
of 32 fixed bytes. That object matches two disjoint vendor instances.
One compiled source body is shared. The buffer profile's own recipient
is shorter because of two quote writes and gets no comparison credit.
This leaves a cross-profile call-target gap at 0x5b05081.

| Send call | FDE | SSSE3 | Escape | Raw equal | Outside relocations |
|---|---|---|---|---|---|
| 0x22f28b4 | 0x298c400..0x298c544 | 0x2a31790 | 0x25bf330 | 297/324 | 296/296 |
| 0x5b05081 | 0x4e2f650..0x4e2f794 | 0x4ef75a0 | 0x50a3510 | 300/324 | 296/296 |

Nine and ten direct edges respectively. Each references the lowercase
alphabet at 0x455d40. The feature cache at 0x6500098 and detector at
0x5cadd50 resolve through slots 0x64dfa60 and 0x64dfa68. A second width
(20 bytes) keeps the SSSE3 length argument live. A single-width plain
probe was 319 bytes with that argument specialized away. The shared
recipient totals are 597/648 raw and 592/592 outside relocations.
The plain native writer at 0x22eab20 selects the 20-byte address serializer
in address.rs. That serializer keeps the length argument live in both
widths and gives two further vendored comparisons. Each has 13 direct
edges. The plain native and ERC20 call sites include 0x22eac22, 0x22ea902
and 0x22ea96b. The other family calls at 0x5af75ff, 0x5af6c7f and 0x5af6ce8.
Both sets use the same alphabet, cache, detector, SSSE3, escape and reserve
destinations as the respective 32-byte recipient instances.

| Address writer FDE | Raw equal | Outside relocations |
|---|---|---|
| 0x298b150..0x298b47e | 787/814 | 786/786 |
| 0x4e2dcf0..0x4e2e01e | 790/814 | 786/786 |

One plain profile object per width is used at both corresponding addresses.
This leaves the same cross-profile gap as for the recipients. Additional
20-byte users can outline format_inner, yielding a 187-byte negative
probe. The six vendor comparisons total 2425/2570 raw and 2410/2410
outside relocations. The full sample covers ten disjoint FDEs, 4360/4798
raw bytes and 4318/4318 outside 120 compiler relocation fields. No
whole-body raw match and no unmatched body among those ten.

## Reproduce

From repository root on x86_64-unknown-linux-gnu with Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0 (59807616e), LLVM 22.1.2
and the repository's vendored dependencies, run

~~~sh
D=research/work-items/RE-011-evm-pretty-transfer-5af7500
python3 -B "$D/census.py" >work/pretty-transfer.log
cmp "$D/offline.log" work/pretty-transfer.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_evm_json_pretty_22eab20_115
~~~

Exact cargo and rustc arguments are in build(). The additional locked
evm_ser build under RE-011-node115-evm-block-writers/harness supplies
const-hex 1.14.0. Cargo builds offline,
locked, release, five jobs, with the serde_json path remapped to
/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json. Rust 2021, optimization
level 3, checked overflow, two codegen units, ThinLTO, import limit 100.
Only the independent tests run. They cover empty, single and bulk appends,
growth, extreme integers, field offsets and pretty output. offline.log
includes rejection of shifted calls, shorter and longer bodies, changed
opcodes, missing and duplicate relocations and altered literals.

## Remaining gaps

The five cross-checks leave further callees open. No final placement,
private type, runtime behavior or whole-ELF equivalence claim. The complete
component denominator remains open. Next compare the
SSSE3 helpers at 0x2a31790 and 0x4ef75a0 against the actual code generated
for these widths, without recounting their existing registrations.
