# RE-005 #3912 · VoteGlobalAction indented JSON at 0x53bda70

The sole target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All observations are static. This packet resolves one action-wire writer
left open by RE-002-i3929-p12-vote-action-pretty-json. It adapts that
MIT harness and the verifier and type experiments from
RE-001-node115-vote-global-json. Its inputs and outputs are local to
this packet. The other writers receive no credit here.

## Identification

At 0x50069bd in the FDE beginning at 0x50066a0 and at 0x5365392 in
the one beginning at 0x53651e0, a direct call selects 0x53bda70.
The verifier disassembles from each parent start. The target FDE at
0xf76128 gives the extent [0x53bda70, 0x53bf838), consistent with
the S3 residual ledger. The compiled VoteGlobalAction serializer
fills a complete 7,624-byte function section. The dispatch table at
0x9233d4 has 114 signed relative offsets. Every entry names the same
within-function offset as the compiled table. All 125 literal operands
agree with the referenced bytes.

Three changes relative to the 0x28f20d0 model explain the different
code. The LL arm at 0x53bdacd passes the payload without a name argument
when the probe drops its second OutcomeDeployOperation caller. The five
text arms d, f, z, OO and ZZ pass the string pointer and length. For
example 0x53be090 loads from +16 and +24. Text reproduces that pattern.
The calls at 0x53beb83 and 0x53bec30 pass values for a and u without
a dynamic key when the harness lets the compiler specialize the Address
and User field serializers. Both destination bodies still differ.
The retained numeric and mode wrappers are model choices. The evidence
does not identify original Rust types or the original optimization settings.

## Comparison and limits

Two builds give the same unmodified section in [bodies.bin](bodies.bin).
6,528 bytes agree raw. All 6,428 bytes outside the 299 recorded RELA
fields agree. Only zero four-byte fields with addend -4 are excluded.
There are 126 PC32 operands for the table and literals, 172 PLT32
operands for 135 direct calls and 37 tail jumps, and one GOTPCREL
operand for the indirect tail at 0x53be2e8. The RELATIVE entry at
0x64e13c8 points to 0x5c54780. The 120-byte Error::io body agrees
outside five fields. FDE instruction streams agree excluding header
pointers and trailing zero padding. The writer has no LSDA.

[The comparison](census.json) records each site, destination, mask,
helper size and hash. Resolve ThinLTO copies within their own object
first. All 77 direct helper symbols bind consistently to 77 distinct
destinations. The same build qualifies 23 of those bodies at 80 of
172 sites, including 25 transfers to 0x5438fc0. For these 23 bodies
the replay also checks 143 operands. It verifies 31 strings, 26 source
location references to six line and column pairs in serde_json ser.rs,
36 GOT references to three slots and 50 direct transfers to 18 nested
destinations. Six transfers are conditional tails. The path prefixes
and versioned directory names differ. Locations agree on file, line
and column. No helper is newly registered. The remaining 54 helper
bodies at 92 sites, recursive destination identities, CIE identity,
final placement and integrated behavior remain open.

## Replay and controls

Use Linux x86-64, the locked RE-010-alt-action-serializers dependencies,
Cargo and rustc 1.95.0, Python 3.12, pyelftools, Capstone, GNU patch
and binutils. The verifier builds dependencies offline with 16 codegen
units. build.sh patches temporary copies of the P12 source. It uses
eight probe units, ThinLTO, overflow checks and both inlining thresholds
at 320. The linker is disabled for the probe. No captured code runs.

```bash
p=research/work-items/RE-005-i3912-vote-pretty
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" --target-dir work/vote-pretty-53bda70 >work/vote-pretty.log
diff -u "$p/offline.log" work/vote-pretty.log
objdump -d -Mintel --start-address=0x53bda70 --stop-address=0x53bf838 artifacts/node/115/hl-node
```

Initial capture used --record and a separate --register run through
the repository shard helper. Replay rejects a truncated or extended
writer, an opcode mutation, all 299 single-operand redirects and both
other writer extents (7,646 bytes at 0x28f20d0 and 6,937 at 0x46b9320).
At thresholds 280 and 360 the symbols span 7,619 and 7,632 bytes.
[Raw compact output](offline.log) includes both control digests.
