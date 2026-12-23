# RE-010 #3914 — Ordinary global vote admission through the shared tracker

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reviewed main bf0aa906413e5f939677e90712503e713629347f, replayed after sync to
38e8d57f39b82ebf12b82f223dddc714f4fbc3de. Independent MIT probe.

Which inputs from dispatch survive the wrapper, and can rejection of the
first identity still allow an update through the second?

## Prior evidence and delta

The supplied lalalune #3914 checklist remains valid in part. The
[denominator](../RE-001-i3914-l1-shared-denominator/inventory.tsv) lists
0x5378220 as proved-uncompared and 0x5373ab0 as lead-uncompared. Neither
has a full window in docs/PROGRESS.md. 0x57fa7e0 already has an exchange
rust-alloc copy registration. The [preflight study](../RE-001-node115-global-action-preflight-routing/)
stopped at handler contracts. The registered 0x57c8f60 copy of
[0x2699750](../RE-010-i3919-exchange-margin-clone/) differs at the tracker
call. [Identifier projections](../RE-010-node115-part-l1-shared-04-proof/)
start after lookup. This packet joins those boundaries on the ordinary
route, checks the actual two-stage search, tracks both inputs across
rejection and observes which insertion and recheck run. No issue API
access or independent live issue status check.

## Observations

All addresses are ELF VAs. offline.log gives contiguous Capstone decode
counts over the indexed FDEs and selected raw instructions, without masks.

* In 0x54ccef0, the chain byte at context+0x170a selects the descriptor
  behind 0x64dfff8 for 3 and 0x64e0000 otherwise. On the initialized
  path, 0x54ccf8e searches by the supplied 20 bytes. In 0x149e4b0
  equality clears ECX at 0x149e573 and exhaustion sets it to one at
  0x149e59c. XOR 1 therefore means present. Null root gives false.
* 0x54ccfbc resolves via 0x64e6478 to 0x36ca5b0 with store=context+0x4a78,
  identity and epoch=[context+0x4ad0]. Word 0x1a2 supplies 32 bytes.
  With neither source, 0x54cd203 writes 0x95. Otherwise for raw action
  21 the calls at 0x54cd0fe and 0x57c8f77 preserve RSI=ctx+0x48b0,
  RDX=action copy, RCX=packed record, R8=store, R9=descriptor. The wrapper
  redirects RDI to its own 304-byte result slot. Record offsets 0/1
  give presence/payload32 and 33/34 give presence/payload20.
* 0x5378220 tries 32 first. 0x5378533 through 0x64e6ac0 reaches
  0x37141b0, which reads store+0x58 at 0x37141c7. Zero AL goes to
  0x5379d60, drops the action clone and loops to 0x5378360. The short
  identity can still enter. It searches the same descriptor again
  inline (20-byte memcmp at 0x53784a6, children +0xe8). With stable
  table contents the second search for an admitted short key succeeds.
* On the empty outer tree path, 0x53788f9 supplies 0x4e41510 an iterator
  with a pointer at +72 to tag 0/1 followed by the exact long/short key.
  Unsigned RAX > 2199 skips that identity. The lower path calls foundation
  entry/default 0x4dca560/0x4da5820 at tracker+24, then 0x4dcc0a0/0x4da6910
  on row+240 with the cloned action. The returned pair is passed at
  0x5378a81 and 0x5378b1a as (pair, store, tracker+56, descriptor).
  Row dword 134 enables the before check. Insertion still runs if that
  check succeeds or is bypassed. 0x4dd0ad0 receives pair and 32 bytes,
  0x4dd7410 pair+32 and 20 bytes. Only a false before result allows the
  after check. True after reaches clone preparation at 0x5378b27.
* Inside 0x5373ab0 the store and its +0x58 word feed 0x36c7f70.
  The second stage forwards saved RCX as RSI via 0x5373d7a to
  [0x14cf1d0](../RE-001-round-14cf1d0/), whose threshold is descriptor+24.
  Thus the preflight epoch address equals the store field used in both
  long-key tests, and the short-key threshold belongs to the very table
  searched in dispatch. The third argument tracker+56 is forwarded in
  RDI to the threshold helper. Its logical role remains unknown.

## Interpretation and limits

The [staking comparisons](../RE-009-i3928-staking-relocations-wave2-115/)
identify signer_key, snapshot membership and has_quorum. See also
src/node115-staking/src/snapshot.rs active_epoch_has_quorum. The model
uses supplied answers for these calls. It tests wiring and decision order.
The count meaning, table initialization, changes across calls, nonempty
candidate lookup, actual map mutations, duplicate effects, success tail,
unwind and special route are outside this probe. Nonzero count answers
and prepopulated row answers on the empty lookup path isolate branch
boundaries synthetically. They do not establish reachable states.
No full function comparison, registerable window, denominator or gate change.

## Evidence

Change types: non-ui

Test results: Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc
1.95.0 (59807616e), GNU binutils 2.42 for exploratory disassembly.
make doctor passed. make verify stopped at the existing tools/elf_index.py
packet digest mismatch. Full repository checks are centralized.

Proof of change: From repository root run

```sh
d=research/work-items/RE-010-node115-i3914-b
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" > work/i3914-b.log && cmp work/i3914-b.log "$d/offline.log"
```

Runtime logs: [offline.log](offline.log). replay.py compiles model.rs
with rustc +1.95.0 --edition=2021 -O into work/i3914-b-model.
Only that independent binary runs. Python applies decoded instructions
to synthetic memory up to rejection, exhaustion or the first update
decision. It follows calls to the table search, wrapper and tracker.
Clone/copy and comparison are modeled, drops ignored, other call results
supplied. The transfer rules cover only exercised operations and values
(no signed overflow, zero scratch, no general call clobber model).

960 cases cover two chains, absent root, equal and adjacent leaf keys,
both child directions, both resolution and membership outcomes, five
count pairs and four quorum states (false/false, false/true, true before,
bypass). All matched across 44 event sequences. Four isolated in-memory
instruction corruptions invert membership, lower the bound, invert the
before branch and substitute the root for the descriptor. Respectively
480, 264 and 384 traces differ and 288 calls fail the ABI assertion.
