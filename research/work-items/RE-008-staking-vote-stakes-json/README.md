# RE-008 #3928 · L1VoteStakes under the ActionTracker JSON reader

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bf7b68e049 plus the [buffered profile builds](../RE-008-staking-buffered-profile/).
All addresses are ELF VAs. Which fields and failure paths account
for the open 0x1f9ad20 member of the staking inventory?

## Evidence

The 6241-byte caller at 0x1f83eb0 agrees outside object fields with
the serde_json StrRead specialization for ActionTracker. Both E8 sites,
0x1f8430b and 0x1f849a9, enter [0x1f9ad20,0x1f9ba38), FDE 0x10c7e78.
The corresponding object references name L1VoteStakes. The descriptor
at 0x6422088 names “struct L1VoteStakes with 2 elements”. The
separate Expected table at 0x6427110 points to 0x2d4a1e0.

* The key length test at 0x1f9aeb3 requires three bytes. The XORs at
  0x1f9aebc and 0x1f9aec6 test vas. Those at 0x1f9aed5 and 0x1f9aedf
  test qsf. Diagnostic strings start at 0x5d3f42 and 0x5d3f45.
* The vas arm calls 0x2d6d570 at 0x1f9b088. The sequence path reaches
  the same reader at 0x1f9b180. The qsf and second positional reads
  at 0x1f9afd3 and 0x1f9b4db both call 0x1e24050, matching the
  compiled f64 reader outside its fields.
* Calls to 0x2cf1300 at 0x1f9b68d and 0x1f9b5b6 take lengths zero
  and one. Both use 0x6422088. The model requires both fields.
  The inferred map type is L1Map of CValidator to Wei. The call
  correspondence does not uniquely identify either inner type.

## Full extent comparison

The locked Rust model in RE-008-alt-state-type-decoders/harness/state/l/src/votes.rs
produces 3386 bytes twice against 3352 in #115. The registry records
one vendored-crates extent mismatch. No common mask, aligned-byte
credit, helper credit or gate change.

Both complete streams decode to 699 instructions. census.json retains
all 125 branch pairs, 79 compiler fields and observed destinations,
89 changed stack displacements, both frame adjustments and raw encodings
for all nine differing instruction lengths. Offsets in each diagnostic
pair are object then target. Branch destinations must correspond at
instruction boundaries. Each external reference retains the same prefix
before its four-byte field. The frame changes from 0x138 to 0x128.
Four accesses move from +0x68 to +0x30, others move by 8 or 16 bytes.
For changed stack accesses the verifier checks the mnemonic and operand
text after accounting for each displacement. Remaining instructions
agree byte for byte, except the padding NOP.

| Width change in #115 | Bytes saved |
|---|---:|
| Six accesses to +0x78 and one to +0x77 fit signed disp8 | 21 |
| The qsf branch at 0x1f9aee5 uses short JE | 4 |
| The NOP at 0x1f9af2f is one byte | 9 |

Stack slot reuse is an inference. The two 228-byte LSDAs differ.
All 36 ranges, landing pads and action indices agree under the same
instruction mapping, including the end boundary. The target LSDA is
at 0x1e20fc. The 63-byte CFI programs differ only in two CFA
offsets (368 vs 352, accounting for six pushes and a return address)
and the advance after the stack adjustment (to +0x7b7 vs +0x79b).
The verifier rejects changes to a branch condition,
destination, stack displacement, opcode and LSDA range.

Fourteen of 17 direct object-backed helpers agree outside their own
fields. The other three are peek_error at 0x1d75420 (207 vs 102),
the map reader at 0x2d6d570 (2499 vs 1735) and BTreeMap drop at
0x2474d20 (845 each, unequal outside fields). Personality linkage, vtable
contents, GOT destinations beyond the observed pointers, helper
closure and behavior remain open. Next isolate the temporary storage
shared by the two error paths at offsets 0x9ac and 0xb6e.

## Reproduce

Run at repository root on Linux x86-64 with rustc and cargo 1.95.0,
LLVM 22.1.2, Python 3.12, Capstone 5.0.7 and pyelftools 0.33.
Use two fresh output names or reuse the profile builds. The same
offline release profile uses ThinLTO import limit 70 and v0 symbols.
No program is linked or executed from the captured artifact.

~~~sh
p=research/work-items/RE-008-staking-vote-stakes-json
q=research/work-items/RE-008-staking-buffered-profile
bash "$q/build.sh" p28c
bash "$q/build.sh" p28d
python3 -B "$p/verify.py" work/json5/p28{c,d} >work/vote28.log
cmp "$p/offline.log" work/vote28.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1f9ad20 --stop-address=0x1f9ba38 artifacts/node/115/hl-node
~~~

Use --write on the verifier to regenerate census.json and bodies.bin,
then run `python3 -B "$p/register.py"` and `make catalogue`.
