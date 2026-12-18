# RE-001 #3906 foundation — JSON round and vault state maps

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 8dae3243fb. Static comparison. Which callers reach
these JSON object visitors, and how far do the row models reproduce
the callees? Addresses are ELF VAs, ends exclusive.

| FDE | Range | Raw equal | Outside fields | RELAs | LSDA bytes |
|---|---|---:|---:|---:|---:|
| 0x12022f8 | 0x3725250..0x3725577 | 729/807 | 719/719 | 22 | 80 |
| 0x1202c78 | 0x372b480..0x372b71c | 633/668 | 628/628 | 10 | 20 |

## Observations

At 0x4010f24 the reader at 0x4010a80 loads round_to_val and calls
0x3c7f760 at 0x4010f7d. The latter calls 0x3725250 at 0x3c7f992.
The visitor saves DL at 0x372526a. It calls the shared has_next_key
at 0x37252df and uses 0x3f4c9b0 for key decoding. Three fields refer
to the same destructor 0x392ea10. The collector at 0x3cb2240 agrees
440/492 raw and outside all its fields. The vector destructor at
0x36d38f0 also qualifies. The tree destructor differs outside fields
despite equal length. The panic Location at 0x647dd08 has a dynamic
pointer to a serde_json/src/read.rs path, line 570 column 9.
The object refers to the vendored read.rs at line 597 column 9.
This data discrepancy is retained.

The reader at 0x3feb630 loads user_states at 0x3fecc88 and calls
0x3c77a10 at 0x3fece91. Its call at 0x3c77c42 reaches 0x372b480.
The visitor saves DL at 0x372b49b. Both the User map key at 0x421a240
and the value seed at 0x3f49400 qualify outside their fields. The
seed calls 0x4010050 at 0x3f49490. The callee loads the descriptor
for UserState with four elements through 0x647b3a8, plus the bytes
n, l, o and v at 0x4010970 through 0x401098b.

## Model and comparison

main.rs adapts the MIT Rows visitor of RE-001-node115-foundation-stream-rows.
It retains two StrRead consumers and a MessagePack consumer. rows.rs
keeps append and collection in the library. Types come from the locked
RE-008-alt-oracle-hip3-template model. The first case uses Round and
BTreeSet<CSigner> as in the jailed_signers epoch tracker. The second
uses User and VaultUserState. These are layout and caller inferences.
The original element names, especially CSigner versus other address
wrappers, are unresolved. DL is consistent with the first-key flag.
Both visitors start with an empty vector, test for another key before
reading it and reference the 13-byte duplicate key message at 0x79dce8.

Two complete STT_FUNCs from two independent builds. Both qualify after
excluding only 32 disjoint four-byte PC32, PLT32 or GOTPCREL fields
with addend -4. Zero raw matches, 1362/1475 raw bytes and 1347/1347
outside fields. Each key, value and growth substitution from the
other map passes masking and fails binding. Shifts, single low-bit
flips at every offset, truncation and extension fail. census.json
and bodies.bin retain the compiler output, hashes, differences, fields,
destinations and unwind bytes. offline.log includes helper misses.
The JSON time packet checks CFI excluding the personality, CIE delta,
initial PC and LSDA pointer, and checks personality slot and LSDA
separately. Nested bindings, data, vtables, complete unwind and ELF
identity remain open. No helper, twin or gate credit. Next isolate
the 456 vs 450 byte conversion at 0x3cbf2b0.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, binutils 2.42 and rustc 1.95.0 (59807616e, LLVM
22.1.2). Use two empty directories. The stream build selects locked
offline dependencies. The binary crate uses opt-level 3, ThinLTO,
16 units, overflow checks and v0 names. Nothing built executes.

```sh
p=research/work-items/RE-001-foundation-epoch-vault-3725250
bash "$p/build.sh" work/epoch20a
bash "$p/build.sh" work/epoch20b
python3 -B "$p/check.py" work/epoch20a work/epoch20b >work/epoch20.log
cmp "$p/offline.log" work/epoch20.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Use --reuse on build.sh when reusing the two stream builds from the
MessagePack packet. Initial generation uses --write on check.py and
--register in place of --verify.
