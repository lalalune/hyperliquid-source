# RE-008 #3926: compiled execution-row comparator

Component consensus. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference snapshot `d448906aa8ddf1433cf75a57e8d4757c278f0a54`, supplied
by the coordinator as `refs/remotes/coordinator/w11`. Static-only analysis;
only independently authored Rust tests execute. No target execution, emulation,
networking, registry edits or gate changes. All new files are in this packet.

## New question and overlap

The execution-order packet recovers logical comparison but has no compiled
comparison of the complete 64-byte row comparator. The map-projection and
signer-lookup packets establish different physical inputs. Full-members work
is queued separately and is not repeated. The seed catalogue has no inferred
address seeds. The question catalogue carries stale ownership context.

Checked the byte-window registry including its shards: 0x26a7880 has no
registered comparison in this snapshot. Both reverse history iterators and the
map comparison helpers already have comparisons, so those are not new recovery
claims. This packet supplies a complete compiler-produced comparator body and
explicitly measures its concrete compiler callee gaps. Existing logical
semantics and helper findings remain credited to their original packets.

Registered 2026-12-19 by the consensus lead as `node115-re008-row-comparator-26a7880`
(research/byte-windows/consensus-row-comparator.json): relocation-qualified, 324/324 bytes equal outside the
four relocation fields, which the registry masks; the bound targets were decoded from #115 (`FIELDS` in replay.py).

## Observations and comparison

Original coordinates are ELF virtual addresses. The actual FDE is
**0x26a7880..0x26a79d4**, exclusive end, 340 bytes. `original.tsv` retains its
complete compact disassembly. Replay validates the FDE, complete decode, all
local branch destinations, and the direct call at **0x2af74c6** within the
execution selector FDE **0x2af7150..0x2af77ee**. This is a focused xref, not
an exhaustive caller census. FDE/CIE coordinates and body hashes are retained.

`probe.rs` independently composes unsigned word comparison, the licensed
repository L1Map comparator, and lexicographic ordered-set iteration. Its
explicit early returns and Iterator adapter reproduce the selected closure's
body. The ignored first argument and two borrowed row references explain the
observed loads through RSI/RDX; this source shape is a compatible ABI inference,
not recovered original type names. A repr(C) row has size 64, map offset 8 and
set offset 40. Native allocation and lifetime identities are not established.

Two fresh Rust 1.95.0 builds produce identical object files. The whole-object digest is not retained:
it differed between the author's and a later 1.95.0 environment (2026-12-19) while the function bytes stayed equal. The **complete
340-byte function has 325/340 raw-equal bytes, 324/324 equal bytes outside the
four real relocation fields, and 340/340 equal bytes after S + A - P resolution**.
The extra raw-equal byte is an incidental zero within a relocation field.
`rebuilt.hex` is the unlinked compiler output, never code transplanted into Rust.
No opcode, padding, register, branch or arbitrary operand mask is used.

| Compiler offset | Relocation | Bound target |
| --- | --- | --- |
| +0x30 | R_X86_64_PLT32, addend -4 | map comparator 0x2e35350 |
| +0xf4 | R_X86_64_GOTPCREL, addend -4 | memcmp slot 0x64dfb50 |
| +0x104 | R_X86_64_PLT32, addend -4 | key iterator 0x2387b20 |
| +0x10f | R_X86_64_PLT32, addend -4 | same key iterator |

Replay requires actual ELF relocation records, source symbol/section identities
and zero unlinked displacement fields. It validates the target's R12 load at
0x26a7971, its indirect call at 0x26a79a8, and the slot's R_X86_64_GLOB_DAT
symbol `memcmp`. The three direct target calls are all decoded and checked.
All source call targets are bound explicitly, not silently treated as equal
implementations. There are no other data references in this comparator body.

## Concrete dependency gaps

The MIT map implementation is reused by path from
`RE-001-i3914-l1-map-eq-and-cmp-wave2/l1_map_eq_cmp.rs`; its full source hash
is pinned by observations.json. Its generic implementation is not copied or
changed. This build specializes actual 20-byte keys and u64 values.

The concrete compiled map comparator is **833 bytes versus 410** in the target;
the compiler has inlined more iteration. The concrete key adapter is **511
bytes versus 534**. Both are extent mismatches, and their complete source
relocations and body hashes are retained in observations.json. There is no
truncation, callee equality claim, allocation/drop closure, unwind/LSDA proof,
vtable claim or whole-node identity. The standalone comparator byte match is
conditional on the stated callee bindings. It does not turn these two concrete
callee mismatches into matches or add first-party credit for std dependencies.

## Replay and controls

From the repository root in the authorized Linux checkout:

```sh
python3 research/work-items/RE-008-i3926-consensus-rebuild-row-comparator/replay.py
python3 -O research/work-items/RE-008-i3926-consensus-rebuild-row-comparator/replay.py
(cd research/work-items/RE-008-i3926-consensus-rebuild-row-comparator && sha256sum -c MANIFEST.sha256)
git diff --check
```

No required arguments. `--record` is author-only and refuses to replace retained
records. Replay writes temporary objects/tests only below ignored work/.
Requires installed Python 3, pyelftools, Capstone 5.0.7 and pinned Rust 1.95.0.
No package installation or downloads. Exact compiler options are
`--edition=2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 --emit=obj`.
Tests compile with opt-level 0 and 3 and overflow checks enabled. Builds are
sequential; tests use two threads. No Cargo graph or new crate is introduced.

Controls reject each of 340 single-byte corruptions in the resolved body,
four wrong call/import destinations, and shortened/extended extents. An actual
signed-word Rust mutation is separately compiled and rejected outside relocation
fields. These are comparison controls, not native execution. Four new Rust tests
cover unsigned boundaries, word/map/set precedence, all twenty key positions,
prefixes, map ring versus tree, non-sorted flat visitation, and set/tree sizes
0,1,2,11,12,20,21,64,65,128,256. Two inherited map tests also run: **six tests
pass at each optimization level**. Safe standard collections provide initialized
fixtures; malformed native pointers and unsafe fabricated std layouts are not
used or assigned semantics.

An initial fixture inserted key 255 into an existing 256-key set and incorrectly
expected a change (`left: Equal, right: Equal`). The corrected control toggles
membership, removing a present key or inserting an absent one. The entire replay
then passed, including normal and optimized Python. An initial no_mangle attempt
was rejected by forbid(unsafe_code); ordinary Rust symbols are used instead.
The direct standard-set and explicit-loop candidates were not matches; the final
Iterator composition above is the measured candidate, with its helper mismatches
preserved rather than hidden.

## Verification and remaining work

`offline.log` retains focused replay output. `make doctor` and baseline
`make verify` passed; final repository verification is reported in tools.txt.
The coordinator owns full-suite/catalogue checks. No inventory/literal inputs
were changed or reinterpreted; make reproduce is not required for this code-body
comparison. No milestone change is requested.

Next: reproduce the concrete map and key-iterator specializations with their
actual compiler boundaries, panic data and unwind closure before claiming this
comparison's transitive implementation identity.
