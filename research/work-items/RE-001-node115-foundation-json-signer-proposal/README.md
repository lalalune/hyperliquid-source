# RE-001 #3906 · JSON multisig and proposal rows

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 2f79f55dce. Can the two multisig forms share the same
set cleanup, and does the proposal sequence use the 160-byte MessagePack row?

## Evidence

Complete half-open ELF VA ranges from .eh_frame. The visitors have distinct
STT_FUNC symbols and distinct object and target hashes. The owner-evidence
functions.tsv records the duplicate-key path for all three.

| Range | Caller / call site | Inferred L1Map visitor | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| 0x373a460..0x373a817 | 0x3c955e0 / 0x3c95812 | User, MultiSigSigners map | 887/951 | 879/879 |
| 0x376a720..0x376aa71 | 0x3ca8230 / 0x3ca8321 | L1TxHash, Proposal sequence | 787/849 | 781/781 |
| 0x376fd60..0x37700a6 | 0x3c955e0 / 0x3c956d1 | User, MultiSigSigners sequence | 780/838 | 774/774 |

0x3fe72a0 refers to user_to_multi_sig_signers and calls 0x3c955e0 twice.
The map value seed at 0x3f4c5c0 and sequence element seed at 0x3f712c0
both reach 0x4084aa0, which names MultiSigSigners, authorizedUsers and
threshold. The stride is 56 bytes in both insertion loops and at growth
0x43bbe90. Key availability and value errors branch to 0x373a611.
The last 14 destinations have identical order in both visitors, including
the set iterator step 0x39094e0, tree drop 0x3935f50 and Vec drop 0x36ce640.
The MessagePack visitor at 0x374c9f0 uses the same iterator, tree drop
and collector. The Rust model uses a BTreeSet of User and a usize threshold.

0x3ef45b0 calls 0x3ca8230 at 0x3ef5b59. The sequence calls 0x3f66eb0,
which calls 0x4009ad0. Its strings include Proposal, title and votes.
The 160-byte copy at 0x376a7a4 agrees with growth at 0x43bc8a0.
The shared collector at 0x3cba660 and row destructor at 0x3d95770
connect this to 0x3764c00, which loads L1TxHash at 0x3764cdb.
This supports the Hash32 wrapper used in foundation-rmp-row-cleanup.
The key's source spelling is inferred. The row and bare Proposal drops
are both 219 bytes with distinct targets. Each qualifies independently.

## Implementation and comparison

The MIT probe uses the types and unique-row constructor in
RE-008-alt-oracle-hip3-template. It retains both ends of the consuming
user set and ballot map iterators. A 16-unit exploratory User-keyed
probe produced 681/575 bytes for the two signer forms and missed both.
The retained probe uses seven codegen units and the hash-keyed proposal.
This establishes a sufficient build context only.

Two clean builds agree on all three bodies and comparison records.
Zero raw-equal bodies. 2,454/2,638 bytes agree raw and 2,434/2,434 outside
51 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
Replay checks duplicate-key branches to 0x373a77f, 0x376a9d5 and 0x3770004,
the literal at 0x79dce8, memcpy import and unwind PLT. Each displacement
mutation and six alternate drop destinations pass masking and fail binding.
A shifted start and changed opcode fail comparison. LSDA bytes agree.
CIE/FDE checks exclude the personality slot, CIE reference, initial PC
and LSDA pointer, checking their roles separately.

## Results and limitations

No helper credit. The map key and value seed and both forms' cleanup
helpers qualify. The 738-byte signer and 562-byte proposal collectors
fail outside fields. Sequence seeds measure 1,117/1,160 and 1,279/1,320
compiled/target bytes. Proposal growth measures 88/100. Recursive bindings,
allocator, data, vtables, final placement and whole-ELF identity stay open.
No gate change. Next isolate the two sequence seeds' tuple error paths.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12, Capstone 5,
pyelftools and GNU c++filt. Use fresh output directories at repository
root with assertions enabled. Cargo.lock and build.sh pin offline release
settings, ThinLTO, overflow checks, v0 symbols and seven codegen units.
Only objects and static target bytes are read. No candidate or capture runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-signer-proposal
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/multi20-$i"; done
python3 -B "$p/replay.py" work/multi20-1 work/multi20-2 >work/multi20-replay.log
cmp "$p/offline.log" work/multi20-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses the census.py
command with --register followed by make catalogue.
