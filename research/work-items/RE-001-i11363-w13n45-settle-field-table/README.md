# RE-001 / #11363 / #3929: SettleOutcome field-table relocation closure

Component: action-wire. Node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this new packet is changed. No registry or milestone credit requested.
The reviewed coordinator snapshot is pinned in `base-commit.txt`. All source
and test dependencies were checked before writing: this new Rust file has no
external crate dependencies and modifies no source pinned by another manifest.

## Question and prior work

Can the complete field-dispatch leaf at ELF VA `[0x3b53ab0,0x3b53b97)`
and its read-only table `[0x7adba4,0x7adbd4)` be independently rebuilt and
compared after resolving every compiler-generated relocation?

The current snapshot already registers this function outside three relocation
fields. Its prior packet also validates the table's relative destinations and
constant bytes. This is **relocation closure**, not a new discovery of the
function, key names, or table semantics. `prior-record.json` and
`prior-source-record.json` preserve precisely those preexisting records, without
pinning a mutable whole catalogue. No existing source or evidence is modified.
The prior compiler symbol identifies `SettleOutcomeArgs::__FieldVisitor::visit_str`;
the current leaf's key constants and output bytes independently agree with that
attribution. This does not establish the original source's exact spelling.

## Observations

`observations.json` binds original bytes to the complete target digest.
`target.objdump.txt` is the bounded GNU disassembly. Disassembler/readelf text has trailing
whitespace removed; instruction bytes and operands are unchanged. The FDE record covers exactly
231 bytes; replay validates its pcrel start, extent and CIE pointer directly
against ELF bytes. The 24-byte FDE observation includes four bytes following the
20-byte record, only as context. There are no calls in the leaf.

The unsigned length guard subtracts 7, rejects values above 11, and selects one
of 12 signed 32-bit offsets relative to the common table base. Lengths 7, 9, 14,
and 18 select comparison blocks; the other eight slots select the default.
Length 7 checks both `outcome` and `details`. The observed output is tag byte 9
at offset 0 and field byte at offset 1:

| Key | Field byte |
| --- | --- |
| outcome | 0 |
| settleFraction | 1 |
| details | 2 |
| nameAndDescription | 3 |
| sideNames | 4 |
| other strings | 5 |

The vector comparison loads constants at `0x452d00` and `0x4515c0`, each 16
bytes. `offline.log` lists every table slot, signed offset, destination and real
object relocation, including repeated default destinations. Each destination
is checked against a decoded instruction boundary within the complete leaf.

## Independent implementation and replay

New source and replay are MIT. `dispatch.rs` is authored from the observed
string comparisons and stores; it depends only on Rust's standard library.
No upstream code, target instruction bytes or encoded table entries are embedded
in the implementation. The compiler generates the switch and table. The replay
applies the actual ELF `R_X86_64_PC32` relocations as `S + A - P`, using three
observed RIP-relative referents and the dispatch start. No instructions are
patched other than those declared relocation operands. The table's 12 relocation
addends come from the compiled object, not the observed table. No masks apply.

From repository root, with installed rustc 1.95.0, Python, pyelftools and capstone:

```sh
python3 research/work-items/RE-001-i11363-w13n45-settle-field-table/replay.py
```

No required arguments, networking or captured execution. Temporary build files
are created under `work/` and removed. Only the freshly built independent Rust
test executable runs. Exact tool versions and compiler flags are in the replay
and log. A second run used an isolated `work/w45-settle/isolated-longer-path`
root containing only a packet copy and the authenticated target hardlink;
`isolated.log` has identical parsed comparison/control results. It used neither
shared crate sources nor historical Git objects.

## Results and negative controls

The entire 231-byte function, 48-byte table and both 16-byte constants match
exactly after placement. Two Rust tests exercise all keys, every ASCII byte
substitution at every key position, prefixes, suffixes, lengths 0 through 255,
case changes and Unicode defaults. These execute the independent implementation;
they are not a captured-target differential execution claim. Exact static
comparison grounds the supported leaf behavior in #115.

Replay rejects a one-bit change at each of the 311 compared bytes, eight
truncation/extension controls, a wrong value at each of 15 relocation fields,
and a compiled source with the wrong `details` result. Full target digest
verification rejects wrong artifacts before comparison.

Earlier candidate forms were negative results: a byte-slice pattern generated
549 bytes with bytewise comparisons; a single shared string-match result had
the correct extent but different conditional arithmetic and layout; an explicit
output enum emitted tag-before-payload stores. They were not accepted. Separate
match-arm payload-before-tag stores reproduce the observed leaf. This is an
ABI adapter for two observed bytes, not a reconstruction of the complete
MessagePack error/result type, caller ABI, unused output storage or serializer.
Unwind bytes are used for extent evidence, not claimed rebuilt. Other copies,
whole-node linking and whole-ELF equivalence remain outside this packet.

`make doctor verify` and `make reproduce` passed. Doctor reports missing full
rebuild provenance and Ghidra. Focused tests replace an unsharded full test run,
as directed. `make catalogue-check` failed because shared `research/catalogue/byte-coverage.json`
is stale; it was not regenerated under the packet-only restriction. Final
manifest and whitespace checks are recorded in
`validation.log`. No existing evidence or acceptance gates are altered.
Next question: validate the enclosing result layout and caller independently
before substituting this leaf adapter into an integrated serializer.
