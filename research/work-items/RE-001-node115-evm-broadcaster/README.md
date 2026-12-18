# RE-001 #3929 · Delayed broadcaster ownership in the EVM inventory

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline catalogue at af2f3f58c4ee186d19ea6955964a594a557280db.
The question is whether three provisional EVM members identified by the
string EvmTxHash actually implement the delayed action wire format.
All addresses are ELF virtual addresses with exclusive ends.

## Observations

| DelayedAction | Enum reader | Map call PC | Visitor FDE | EvmTxHash reader |
| --- | --- | --- | --- | --- |
| 0x18edd30 | 0x17b3f50 | 0x17b4027 | 0x22dee70..0x22def7f | 0x17f7c60 |
| 0x31ed0f0 | 0x2f39250 | 0x2f394cd | 0x3bd2c00..0x3bd2d0f | 0x2f71f60 |
| 0x4acfff0 | 0x478fcd0 | 0x478fda7 | 0x5472380..0x547248f | 0x47aaa80 |

Each outer FDE spans 9,824 bytes, has two direct calls to the indicated
enum reader and references both broadcaster and the 36-byte text
“struct DelayedAction with 6 elements”. The latter is reached via
0x641d3c0, 0x6462a50 and 0x6497df8. Each visitor has just one referrer
in the decoded graph. The call bytes, relocated strings and full
caller paths are in [census.json](census.json). Static data and decoded
transfers cannot rule out additional dynamic callers.

The visitor calls the discriminator reader at field +22. Its +47 and
+163 references name Broadcaster and EvmTxHash, with lengths 11 and 9.
The +63 and +179 calls read their respective payloads. For selector 1
the success path copies 20 bytes to result +2. The other success path
copies 32 there. The independent enum uses these two newtypes. The
[earlier high-band model](../RE-005-i3912-action-wire-ownership-rmp-broadcaster/README.md)
established the routing and key behavior. This packet adds compiled
whole-visitor comparisons for all three regions. These are action-wire
specializations. Remove all three EvmTxHash-only assignments from EVM.

## Compiled evidence and controls

[reader.rs](reader.rs) uses the locked
[RE-005 probe](../RE-005-i3912-action-wire-ownership-evm-newtype/probe),
its RE-011 FixedBytes and the RE-008 H160 and Address definitions.
[build.sh](build.sh) selects the latter from the state harness. The
manifest is a probe, with the original dependency path adjusted for work/.
The original private crate graph is unknown.

[compare.py](compare.py) requires two builds to agree on [object
bodies](bodies.bin), comparisons, relocated destinations and interpreted
CFA rows. FDE extents from .eh_frame agree with the indexed lengths.
Each visitor gives 251/271 raw and 251/251 unmasked. Screening every
271-byte FDE yields exactly these three starts. The 608-byte rmp-serde
newtype reader at 0x2f71f60..0x2f721c0 gives 590/608 raw and 588/588
unmasked. Across four new candidates 1,343/1,421 bytes agree raw and
1,341/1,341 outside compiler fields. Each comparison excludes exactly
five four-byte PC32 or PLT32 fields with addend -4. Every unmasked
first-byte flip and one-byte extent shift fails. A low-bit change to
each displacement passes masking but changes its resolved destination.
The two Rust build tests check one-entry maps, both payload widths from
0 to 33, all truncations of the valid inputs, map counts and key case.
Only the independently built tests execute.

All three 1,769-byte discriminator readers and all three 989-byte
Broadcaster readers qualify from this build. The latter use a nested
Address wrapper. A preliminary plain FixedBytes<20> probe emitted 562
bytes instead. The normal hash helper at 0x3350c00 and its high sibling
0x4a683a0 both qualify at 2,058 bytes. All five qualifying payload
adapters have 18 checked switch offsets each, and two references each
to a 24-byte EOF descriptor with a relocated 27-byte string. The
[previous 0x47aaa80 comparison](../RE-005-i3912-action-wire-ownership-evm-newtype/README.md)
and the other supporting matches earn no additional windows here.

## Revised seven-component inventory

[recount.py](recount.py) takes the [prior proposals](../RE-001-node115-staking-validator-set-json/inventory.tsv),
applies full-FDE catalogue assignments and overlays verified comparisons
for the peer sets, NodeIp readers and this packet. The overlays model
the candidate registrations. The resulting [inventory](inventory.tsv)
and [counts](counts.json) are reproducible without a moving registry.
The two info-api rows now assigned to dependencies are detailed in
counts.json along with the three action-wire corrections.

| Component | Proposed | Raw | Relocation only | Open members | Near | Extended |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| bridge | 348 | 144 | 192 | 12 | 57 | 94 |
| evm | 578 | 170 | 335 | 73 | 472 | 705 |
| staking | 756 | 345 | 383 | 28 | 79 | 142 |
| dex-registry | 616 | 180 | 426 | 10 | 324 | 441 |
| l1-shared | 607 | 49 | 509 | 49 | 927 | 1,246 |
| info-api | 537 | 99 | 430 | 8 | 123 | 299 |
| evm-rpc | 165 | 10 | 136 | 19 | 273 | 575 |
| Distinct union | 3,607 | 997 | 2,411 | 199 | 2,054 | 3,059 |

Each VA appears once. Equal physical copies have separate extents and
share the lowest raw_group VA. Alternative builds do not create extra
rows. Open members lack a qualifying registered comparison in this
snapshot. Separate experimental results in the earlier inventory still
apply. Join by start to the [original evidence](../RE-001-node115-seven-component-closure/members.tsv)
and [operand sites](../RE-001-node115-seven-component-closure/xrefs.tsv).
The evidence column identifies the compared window. The three excluded
visitors have a dash under proposal.

Both walks start at every proposed member and follow static transfers,
GOT references and relocated data objects to a fixed point using the
[seven-component graph](../RE-001-node115-seven-component-closure/closure.py).
Near stops at registered non-seeds. Extended continues through registered
dependencies and stops at other registered first-party functions.
Both columns count unassigned FDEs outside **all** proposals. Extended
adds 1,005 distinct ranges and has 402 ranges reached from multiple
components. One checked predecessor path per outside VA starts at a
member of witness_owner, preferring a near path. Each f or d is followed
by the hex VA of a function or data object. Data-object cuts can overjoin
adjacent slots. Paths alone do not establish ownership.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, binutils 2.42, rustc 1.95.0, offline Cargo cache and
the baseline git object. The release profile uses ThinLTO and overflow
checks. Use fresh build labels a and b. The scan runs four workers.
No captured execution.

~~~sh
p=research/work-items/RE-001-node115-evm-broadcaster
for label in a b; do bash "$p/build.sh" "$label"; done
python3 -B "$p/compare.py"
python3 -B "$p/recount.py" --cache
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Both Python entry points accept --write to regenerate records. Use
--cache only with a previous scan of the same target. Registration uses
the existing census command with --register, then make catalogue.

## Remaining gaps

The low hash adapter has 681 bytes versus 608 built. The three parent
enum readers have 636, 684 and 636 versus 599 built. The 20-byte normal
readers have 2,078 versus 2,083. The 32-byte extension readers at
0x3d41050 and 0x4e2f7a0 have 354 and 419 versus 561. Next isolate
their sequence helper inlining. Recursive call and vtable identity, raw
unwind placement, non-FDE code, indirect calls, layout and behavior remain
open. The seven counts are provisional. No gate change requested.
