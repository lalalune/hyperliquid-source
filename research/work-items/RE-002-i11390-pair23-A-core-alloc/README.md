# RE-002 · Issue #11390 · core drops and alloc bulk builders

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The registry snapshot and supporting source files were checked at
`e6b04c0624a464a157480899c1705ceb3c8857b5`. All addresses below are target ELF VAs.
This is static, offline evidence. No node, probe, network service or chain action
was run. The four core replacements and two alloc additions in candidates.json
are historical proposals only. This packet requests no milestone gate.

**Do not register these six windows again.** During verification, commit
`f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c` contained independently landed
registrations with all six identical object hashes. The three Hyper drops
and one Tokio drop now belong to vendored-crates. Both far copies belong
to rust-alloc. See reconciliation.log for IDs and source digests. The
additional coverage from this packet at that revision is zero. The
following before/after comparisons are relative to e6b04c0.

## Whole-function results

| Target VAs | Bytes per FDE | Previous raw, fixed equal | New raw | New fixed equal | RELAs |
|---|---:|---|---:|---:|---:|
| 0x15a9c50, 0x174d9c0, 0x2aa31b0 | 257 | 215, 207/209 | 217 | 209/209 | 12 each |
| 0x2c8dca0 | 227 | 205, 204/211 | 212 | 211/211 | 4 |
| 0x4cccd80, 0x4d12930 | 3539 | unregistered | 3399 | 3395/3395 | 36 each |

Six placements cover 8,076 bytes. Raw equality is 7,661/8,076, zero full
raw matches. Excluding 448 bytes from 112 compiler RELAs, 7,628/7,628
bytes agree. Four windows retain the original IDs and their previous
candidates. The two new members complete the screened 0x1cfc450 quartet.
Only those two would have added extent at e6b04c0. An isolated tools.byte_progress.load_coverage
run over the proposed six verified the counters and evidence pins.

Source bytes in bodies.bin are three independent Rust object bodies. The
archive stores shared bodies once. records.json includes object symbol,
offset, digest, CFI, LSDA, target hash, frame and all operand destinations.
For each, compare_bodies.py checks Linux ET_REL symbol size against its
entire executable section and the target FDE. It compares CFI instruction
bytes after removing trailing zero padding and compares the source LSDA
bytes at the target landing-table pointer. Four-byte PC32, PLT32 and
GOTPCREL fields have addend -4 and zero object operands. Each coincides
with a decoded instruction field and must resolve to its separately pinned
destination. The stronger check rejects all 8,076 single-byte low-bit
changes, including 112 operand redirects that pass a masked comparison,
plus shifts by one byte and shortened or extended windows.

## Source mapping and layout

* http.rs roots HttpConnector::call beside the DNS constructor from
  RE-002-hyper-dns-caller. http.sh pins Hyper 0.14.16, the project fork
  patch, late URI formatting, the modified http.rs digest and the locked
  dependency versions. The probe uses a library-only Hyper build without TLS,
  three codegen units and the same jemallocator as the channel probe.
  The drop state immediate at +10 changes from 0xd38 to 0xe98. RELATIVE
  vtables 0x63ff730, 0x640e908 and 0x6446298 carry the three drop pointers,
  size 3744, alignment 8 and poll entries at +24 of 0x159d600, 0x17457f0
  and 0x2a64e20. A setter-only root left helper sizes 165/367/627, then
  179/375/673 with jemallocator. Including the DNS root produced the
  observed 179/375/533 and qualified all nine local helpers.
* queue.sh instantiates the ArcInner destructor over Tokio 1.53.1 sync
  unbounded mpsc String channels via RE-001-node115-residual-stream-channels
  and RE-008-node115-consensus-identity-batch-17. One channel CGU, server
  cfg and ThinLTO import limit 500 reproduce the signed comparison
  against INT64_MIN + 1 and the 0x320-byte block with next pointer at
  0x308. The inferred slot stride is 24. The caller at 0x2cee240 calls
  at 0x2cee42f. The pop helper at 0x2cce7a0 qualifies. Dynamic dispatch
  through +24 remains unresolved.
* The positive loader uses RE-001-foundation-map-loaders/main.rs and the
  pinned L1Map sources in bulk.sh at four CGUs and import limit 120.
  It models a 32-byte key and 64-byte pair, with nested strides 104
  and 96. Direct calls to the two new placements occur at 0x516904f
  and 0x516b549, then 0x516a199 and 0x516d0cf respectively. The cleanup
  field at +0xdbf resolves to 0x4c329a0 or 0x4c31a90. Both 91-byte
  cleanups qualify. Four referenced location records name alloc's
  collections/btree/node.rs.

edges.json records immediate calls and candidate inbound E8 calls confirmed
by decoding from each caller FDE. Its 17 distinct local helper comparisons
qualify independently, with 5,957/6,491 raw and 5,883/5,883 fixed bytes.
These helpers get no extra coverage. Indirect calls, imports, recursive
callee closure, poll semantics, exact original application types, final
link layout and whole-node behavior remain outside this proof.

## What remains open

families.py decodes each lead, screens all same-length FDEs while ignoring
external direct branch and RIP-relative displacement fields, then compares
each placement's exact extent to the registry. This screen only finds
candidates. The separate object comparison above decides qualification.
families.json has 79 distinct placements, 65 registered before this proposal,
14 without exact registration. The new loaders leave 12 unresolved.

* The current 0x144dd50 allocation already has 126/134 raw and 126/126
  fixed. The named sorts at 0x42fedf0, 0x4256050, 0x42db960 and both
  0x4e6b610 group members have registrations. The 7+6+6 clone/collect,
  12 debug and 13 drop placements also have exact-extent rows.
* 0x1d07d00, 0x1d41540, 0x4cb8a60 and 0x4d140c0 remain unmatched.
  nested.json records duplicate-discard evidence for a 112-byte pair,
  224-byte inner pair and 216-byte item. A dword tag of 2 changes buffer
  offsets by eight bytes. The candidate bulk.rs has a 20-byte key and
  88-byte row with a vector at 0, nested map at 32 and set at 64. Its
  nested drain matches 0x244b6e0, 906/938 raw and 906/906 fixed, already
  registered. The three full loader objects have lengths 2754, 3368
  and 4156 against 3278. All are rejected without aligning subsequences.
* Four 3363-byte functions at 0x28aa370, 0x28ab0a0, 0x5373e40 and
  0x5374b70 have distinct instruction shapes and call staking has_quorum
  at 0x36c7f70. The RE-010-i3919-exchange-tracker-loop evidence points
  to application tracker logic around map traversal. The 14054-byte
  0x4e41510 has a call at 0x53788f9, 15 L1Map equality sites and three
  action-wire calls. Vote filtering is a hypothesis.
* 0x26707f0 and 0x364fda0 have 7036 bytes each and direct callers at
  0x1cf7452 and 0x356f382 inside the VoteGlobalAction loaders. Each
  contains 13 L1Map equality sites and four action-wire calls, suggesting
  duplicate processing. At 0x55ea030, 336 direct calls across mixed
  owners leave the 40220-byte function unassigned. None of these mixed
  functions earns blanket library coverage.
* quicksort.py follows RELATIVE source-location records and decoded
  RIP-relative references to stable/quicksort.rs. Of 759 referencing
  FDEs, 754 have qualified rows. The remaining 0x2e9e490, 0x2ef1b80,
  0x4279160, 0x4e86260 and 0x4e98260 require their own
  comparators. This path-based search cannot recover all inlined sorts.
* Historical alloc and core open ledgers now have 644/1101 and 216/416
  exact registrations respectively. The residual 457 and 200 leads
  may overlap and may include application owners. The full lists are
  in families.json and quicksort.json. At the extra partial 0x230c870,
  six tuple permutations yield 192/195 fixed. Reversing the branch
  yields 197/227 raw and 193/195 fixed. The XOR order at +81 and +83
  still differs. span.json preserves all seven failed comparisons.

## Reproduce

From the repository root with the packet installed and both cited revisions
available in the local Git object database, use Python 3.12.14, pyelftools 0.33, Capstone 5.0.7,
Rust 1.95.0 (59807616e), LLVM 22.1.2, the x86_64-unknown-linux-gnu target
and cached crates. The host was aarch64-apple-darwin. Exact options are in
the shell scripts. Rust produces optimized objects with overflow checks
and ThinLTO. The dummy linker prevents final native linking.

```sh
p=research/work-items/RE-002-i11390-pair23-A-core-alloc
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
for check in compare_bodies edges nested families quicksort span reconcile
do
  python3 -B "$p/$check.py" || exit 1
done
bash "$p/rebuild.sh" work/i11390-rebuild
python3 -B "$p/span.py" --build work/i11390-span
```

Use fresh build directories. The positive builds extract twice and
compare both object records. Hyper recompiles the final crate twice with
shared dependencies. A separate clean replay reproduced the archive and
results. offline.log and rebuild-comparison.log contain the offline checks.
The inventory and owner comparisons read the pinned registry with
Git cat-file to keep historical results stable when new rows land. No global catalogue is regenerated here.
The next concrete question is which caller-owned value type produces
the 3278-byte duplicate-discard loader, including its destructor order.
