# RE-005 #3912 · VoteEthDeposit in pretty JSON

Action-wire, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 6c7e8e3fb0. This examines the indented JSON arm and the
boundary between its address, amount and event ID. One relocation-qualified
writer. No helper credit or gate change. Static only.

## Evidence

ELF VAs. FDE 0xef57c8 covers [0x46cc1a0, 0x46cc57e). In the dispatch
at 0x36aef70, the call at 0x36b0aa6 follows an eight-byte payload
advance. Both dispatch blocks in census.json reference Action,
VoteEthDeposit, type and VoteEthDepositAction with lengths 6, 14, 4
and 20. The small build's enum layout and dispatch are outside the claim.

The writer passes count 3 at the tagged struct call +40. The key calls
at +116, +254 and +406 use user, usd and ethId. Instruction offsets
in this section are relative to the writer.

* At +131 the input pointer advances by 72 for user. The +217 call
  to 0x3ee7590 takes a 42-byte output buffer and 20 input bytes.
  A nonzero result at +222 takes the error exit.
* At +236 the writer copies the first word before writing the usd key.
  It calls the 64-bit decimal converter 0x46ef580 at +328 and copies
  the text at +373.
* At +421 the map serializer loads before the payload pointer advances
  by eight. The call at +477 passes that address to 0x44d3100. A
  nonzero result at +482 takes the error exit. The success path marks
  a value present, checks the map state and handles closing indentation.
  The subtraction overflow edge at +984 goes through slot 0x64df848.

The 498-byte writer at 0x44d3100 and its longer compiled counterpart
reference the same five one-byte keys in order. The event_fields
checks in census.py compare literal edges and instructions projecting
each field. Offsets below are relative to the event ID.

| Key | Offset | Target instruction VA |
| --- | ---: | --- |
| b | 0 | 0x44d3160 |
| t | 8 | 0x44d317b |
| e | 56 | 0x44d31c4 |
| i | 16 | 0x44d3208 |
| h | 24 | 0x44d322b |

## Implementation and comparison

The Rust model infers a copied u64 amount, 64-byte event ID and fixed
address. It reuses the repository's event kind and hex writer. Its
buffer check preserves a fallible boundary for fixed encodings, with
sufficient space in both concrete uses. This does not establish error
semantics for arbitrary slices. Other variants supply compile context.

The build adapts RE-005-i3912-pretty-spot-send with three codegen units,
a payload module and ordinary inline on serialize_value. The temporary
serde_json 1.0.154 profile uses a borrowed writer, outlined key and
decimal helpers, and inlined entry. No vendor files change. build.sh
uses the RE-010 rmp0814 lockfile, rustc 1.95.0, optimization level 3,
checked overflow and ThinLTO.

Two clean builds reproduce the same object bytes and census. The object
matches 891/990 raw. Both object and linked comparisons match 886/886
outside 26 four-byte ELF PC32, PLT32 and GOTPCREL operands with addend
-4. CIE and unwind programs agree after excluding the CIE distance and
initial PC. Neither side has an LSDA. The forced inline control has
the same length but reverses the load and pointer adjustment, changing
+421 through +428. Replay rejects truncation and flips one bit in each
byte, checking that masked changes redirect the operand.

## Limitations

The reserve, syntax and two panic bodies match outside their own
relocations. Syntax unwind remains open. Panic locations move by eight
lines. Both decimal tables contain the same 200 bytes. The converter
differs at +277 and +278, branching above 20 versus at least 21.
The tagged struct, key, address and nested event helpers differ in
length. The build inlines numeric formatting in the event writer where
the node calls 0x4648c20. Both copy operands resolve to memcpy GLOB_DAT,
including the loaded pointer called at +616. No vtable edge identified.
External code, deeper calls and data, final placement and whole-ELF
identity remain open. Next test the outlined numeric entry in the event
writer against 0x4648c20.

## Reproduce

From the repository root on Linux x86-64 with the locked dependencies
cached, pyelftools and binutils, use fresh output paths. The retained
log used the same sources under work/lane24/packet. census.py imports
the ELF and comparison routines from RE-005-i3912-tagged-order-arms.

```sh
d=research/work-items/RE-005-i3912-pretty-vote-deposit
bash "$d/build.sh" work/lane24/depa
bash "$d/build.sh" work/lane24/depb
python3 -B "$d/census.py" --builds work/lane24/depa work/lane24/depb
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add `--write` to the two-build command to regenerate the records.
Initial registration uses `python3 -B "$d/register.py"` and `make catalogue`.
