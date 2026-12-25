# RE-009 #3910 · Can the three registered decoder bodies be placed without reading their operands?

Storage and snapshots, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. This is static analysis. No gate request.

## Result

With all three bodies hidden at once, the reconstructed Rust sections predict
310 four-byte fields and match all 18,814 bytes. The initial comparison had
1,156 unequal bytes. There are no residual masks in these three comparisons.

| Existing registration | Length | Equal before placement | PC32 / PLT32 / GOTPCREL | Equal after | Offset in placed.bin |
| --- | ---: | ---: | ---: | ---: | ---: |
| EvmArchiveBlock binary visitor `0x183e710..0x183eecf` | 1,983 | 1,812 | 11 / 20 / 16 | 1,983 | 0 |
| EvmArchiveBlock reader `0x1968f20..0x196beff` | 12,255 | 11,593 | 54 / 69 / 49 | 12,255 | 1,983 |
| FileSnapshotRequest L4 content `0x1fba100..0x1fbb2e0` | 4,576 | 4,253 | 31 / 42 / 18 | 4,576 | 14,238 |
| Total | 18,814 | 17,658 | 96 / 131 / 83 | 18,814 | |

The [previous decoder census](../RE-008-alt-state-type-decoders/) checked the
meaning of relocated operands and used their observed destinations.
[Archive-bin](../RE-009-i3910-archive-bin/) separately repaired the 1,988-byte
visitor and recorded its observed links. This replay uses their **unplaced**
`bodies.bin` excerpts and new object extraction. It never consumes those
observed link records. This is a retrospective test on a known image.
The address hypotheses were informed by earlier observations.

## Evidence

Change types: non-ui

Test results: Two clean, one-job Linux builds yielded the same 141,096-byte
[compiler extract](objects.json). Both Linux replays, one with Python
optimization, reproduced [placed.bin](placed.bin) and [comparison.json](comparison.json).

Proof of change: The three complete STT_FUNC sections go from zero exact,
three relocation-qualified, zero unmatched to three exact at the specified
addresses. [verify.py](verify.py) replaces the entire bodies with traps
or NOPs before resolving any destination. The alternative fills agree.
Only the final comparison sees those bytes. The explicit field offsets, kinds,
addends and symbols are in each extracted root's `refs`. Each binding in
`comparison.json` identifies its symbol by first offset. Repeated uses
share one binding. Every displacement is `S + A - P`, with `P` the field VA.

Runtime logs: [offline.log](offline.log) includes the two build summaries,
input hashes, compiler warnings by crate, commands and full comparison logs.
Only reconstructed code was compiled. The captured program was never run.

### Observations

* The storage caller `0x2698618` reaches the archive reader. The reader's
  predicted call at `0x196958f` reaches the separate binary visitor. On the
  latter's unsigned-byte path, only `0x22ebab0` fits the complete compiler
  template. Its conversion error at `0x22ebb1c` also agrees with the
  SystemTxWire error writer.
* The system and receipt vectors each start with 30 possible reader bodies.
  Their array arms reach `0x1be2370` and `0x1c49f40` respectively.
  Their binary arms report `struct SystemTxWire` and `struct ReceiptWire`.
  This selects `0x196d300` and `0x1a3cfa0`. Their other visitor methods
  use different Expected tables. Of 982 possible byte visitors per arm,
  only `0x264e250` uses `0x64357d0` and only `0x264e450` uses `0x6435050`.
  The switch between them is a falsifying control.
* The address-keyed map has two plausible readers after matching the key.
  Only `0x18c9bc0` also reaches the [inner map](../RE-009-node115-archive-block-payloads/)
  at `0x1bca080`. The read-precompile map cleanup at `0x1896930` releases
  the same nodes and rows as the two collection destructors called from
  `0x2a2cb70`.
* The [696-byte cleanup template](../RE-002-node115-harness-rematch-06/)
  fits both `0x18a49a0` and `0x2781840`. Only the former calls the
  independently identified block body, receipt, system vector, two vector
  wrappers and map destructors. This supports an EvmArchiveBlock drop at
  `0x18a49a0`. The Result wrapper `0x187f1b0` compares tag 2 and branches
  to that drop on inequality.
* The snapshot path runs from NodeInfoRequest `0x273ebc0` through
  `0x1fb58f0`, whose two calls at `0x1fb6054` and `0x1fb62f7` reach
  `0x1fba100`. The latter uses field visitor `0x21d3670` and Expected
  formatter `0x27731f0`. The parent's tag decoder follows
  `0x1fd6d40 → 0x21df6e0 → 0x2744c00`. The last two functions read
  `referrerStates` and `l4Snapshots` from the same table at `0x643ad50`.
  These are [Info API](../../../src/hl-node/src/info_request.rs) request
  semantics. The evidence supports reviewing the existing Storage assignments
  of `0x1fba100` and `0x27731f0` and the fees assignment of `0x2744c00`.
  There is no disk-snapshot implementation claim for this decoder.
* The optional coin takes a 257-byte Option path at `0x2009c20`.
  Four of eight compiler-compatible candidates use the parent's Content
  drop. Only that one invokes the 344-byte newtype conversion twice and
  reaches the string decoder at `0x200df20`. Its twin `0x2009f00` takes
  a different conversion and fails the comparison.

### Inferences and layout constraints

For three archive key-error methods, the option error, two numeric GOT
slots and the snapshot field vtable, there are 1,056 candidates after
type/diagnostic filters. Linear decoding from disjoint FDE starts confirms
1,048 other uses by direct transfer, RIP-relative LEA or GOT call/jump.
See `disjoint_filters` and the digest of the sorted use records in
`disjoint_uses`. The inference is that each specialization has its own
method or slot. The remaining numeric field choices are `0x64e2f90` and
`0x64e4878`. Two sibling decoders independently place the field slot
immediately after the struct slot, selecting `0x64e2f90` following
`0x64e2f88`. The nested diagnostic handlers also match.

The constant-pool rule picks the aligned instance within 64 KiB of both
unique cst16 anchors. This distinguishes equal slices of longer strings.
The other literal records are matched by bytes, dynamic pointers and
disjoint sibling LEAs where data is duplicated. The compiler path remaps
preserve line and column checks for serde, serde_core and rmp-serde.

[Two switch sections](comparison.json) are placed by searching for the
complete signed PC32 cell sequences, independently of caller LEAs.
At `0x4eb014` there are 496 cells and five subtable bases. The first
cell alone admits two addresses. At `0x5d9214` there are 47 cells and
four bases. All destinations are decoded instruction starts. The archive
switch also appears in [earlier data work](../RE-001-node115-decoder-switch-rodata/).

All three complete placed frame records match, with CIE `0x103d604`,
personality slot `0x64efa28` and body-specific instruction programs.
The exception tables independently locate 148 bytes at `0x1a4b38`,
380 at `0x1ae584` and 184 at `0x1e4734`. No exception bytes are masked.

## Reproduce

The Rust inputs and locks are the [evm and misc harnesses](../RE-008-alt-state-type-decoders/harness/)
and [archive-bin Item](../RE-009-i3910-archive-bin/item.rs). The build base
was `7f21f18d2f99514a8d8d5c84635931ecb883bada`. The comparison base
`b2b3c16216364e1ee9e94faa747090795201b5b4` adds the independent 696-byte
template. The probe sources and both lockfiles are unchanged between them.
Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, ThinLTO, 16 codegen
units, release optimization, overflow checks, linker disabled, Python
3.12.3, Capstone 5.0.7, pyelftools 0.33. Run from the repository root.

```bash
set -eu
p=research/work-items/RE-009-i3910-archive-decoders
d=$(mktemp -d)
for pass in c d; do
    bash "$p/build.sh" "$d/$pass"
    python3 -B "$p/extract.py" "$d/$pass" "$d/$pass.json"
    cmp "$d/$pass.json" "$p/objects.json"
done
python3 -B "$p/verify.py" --objects "$d/c.json"
python3 -O -B "$p/verify.py" --objects "$d/d.json" --nop-fill
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For the offline replay alone, `python3 -B "$p/verify.py"` uses the saved
extract. `--write` regenerates the two comparison outputs.

## Limitations and next step

Controls rejected 18,814 one-bit mutations, 310 destination shifts, six
boundary shifts, six truncations, ten real alternate destinations, and
sixteen malformed compiler, unwind or witness inputs. The bindings are
tested predictions at this layout. Neither the search for other uses nor
the constant-pool rule proves a general linker policy. Of 76 immediate
code bindings with extracted compiler templates, 61 match outside their
own fields and 15 have a different extent (12 distinct callees, some
covered separately). `same_outside_own_fields` records every case.
Runtime-selected indirect methods, remaining helper closure and broader
ELF layout remain open. Next compare the 218-byte conversion-error
writer `0x18bdbb0` in the same compilation as the checked block conversion.
