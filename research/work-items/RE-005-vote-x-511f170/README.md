# RE-005 #3912 · The pretty JSON x vote at 0x511f170

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire caller, one foundation / vendored-crates window. Source base
09c885f002. No new caller, collector, first-party or gate credit.

## Evidence

Which of six identical fixed-byte candidates for the x writer actually
uses the observed element format? The [replay](census.py) follows both
full VoteGlobalAction objects matching the full 11,776-byte FDE at
0x53bf840 outside relocations. It separately checks the jump table and
literals. At 0x53c14af the target advances
the payload pointer by eight. It loads VoteGlobalAction and x, supplies
variant index 22 in ECX at 0x53c14d6, and calls 0x511f170 at 0x53c14db.
One object calls a 572-byte sibling. The other calls the 872-byte
TaggedSerializer::serialize_newtype_variant examined here.

At +337 the four-byte PLT32 field selects collect_seq at 0x505e3d0.
Only one of the six candidates in each build reaches a matching 848-byte
collector through its own compiled symbol. That symbol is also the
one selected through the vote arm. The other five are Hip3 lookalikes.
The collector steps by eight at 0x505e4a1 and its +441 call field selects
0x4dfe400. The compiled itoa u64 writer matches all fixed bytes of this
322-byte function. The [census](census.json) records the complete set
of twelve collector fields, including nine reserves, the memcpy slot
and the arithmetic panic. This supports a sequence of unsigned 64-bit
integers. The business meaning of x and the original type name remain
unknown.

## Implementation and comparison

The [build](build.sh) uses the locked RE-010 Action harness and stages
unaltered serde_json 1.0.154 in a scratch tree. Compact JSON is instantiated
beside pretty JSON as in [the earlier variant study](../RE-005-i3912-pretty-vote-variants/).
The [MessagePack collection study](../RE-005-i3912-vote-collections/)
suggested wrapping l and x with UnvalidatedCollection. Both clean builds
use that model with BTreeSet of u32 and Vec of Index respectively.
The bare control retains both original fields. Its two callers qualify,
but its child sizes are 1,012 and 1,744 bytes. Inlining depends on build
context. The wrapper model is sufficient here, without establishing a
unique source declaration.

The whole .text FDE [0x511f170, 0x511f4d8) matches the shared [object
body](bodies.bin) in 801 of 872 bytes raw and 792 of 792 outside
relocations. One relocation-qualified window, zero raw-equal windows.
Linked symbol extent, CIE and CFI agree. Neither frame carries an LSDA.
All twenty fields have width four and addend -4.

* Twelve PLT32 fields reach the two key calls at 0x510d230, string
  escaping at 0x50a3510, the sequence and eight reserves at 0x5963a10.
  Every referenced compiled callee matches outside its own relocations.
* Four GOTPCREL operands resolve through memcpy at 0x64df508 and
  three RELATIVE slots for panic and overflow. The three Rust pointees
  also match outside their own fields. No vtable dispatch was identified.
* Four PC32 operands select the unreachable-code message at 0x91c251
  and three serde_json/src/ser.rs locations. Line and column pairs
  (664,42), (2022,9), (2032,9) agree. Absolute source prefixes differ.

The [log](offline.log) covers both builds and the control. Checks reject
both length boundaries and one XOR-1 mutation at every byte, including
fields through their expected destinations. The common validator and
shard adapter come from the earlier variant and AssetWire studies.

## Reproduce

From the repository root, use fresh directories with these names.
Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, checked overflow,
ThinLTO, 13 dependency and three final units, GNU nm, Python 3.12.3,
pyelftools 0.33. Only the compiler and static analysis tools run.

```sh
p=research/work-items/RE-005-vote-x-511f170
bash "$p/build.sh" vxa28a
bash "$p/build.sh" vxa28b
bash "$p/build.sh" vxa28c control
python3 -B "$p/census.py" work/vxa28{a,b,c} > work/vxa28a/replay
diff -u "$p/offline.log" work/vxa28a/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The other vote arms, deeper callee relocations, external memcpy
implementation, panic paths and final layout remain outside the claim.
The next comparison should distinguish the two vote callers at the
unresolved pretty tuple and struct variant sites.
