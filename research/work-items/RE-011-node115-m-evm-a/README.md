# RE-011 #3918 · EVM account, code and slot stores on #115

Can one source build narrow all three extent mismatches while preserving
the slot search and the ordered state writes between batch put and dispatch?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Inspected bf0aa906413e5f939677e90712503e713629347f and rechecked main
fb70a31a1abb64d7b659372828a5ff54f225d06f. The catalogue and docs/PROGRESS.md
still show all three unmatched. The local RE-011-i3918-block-callback and
RE-011-i3918-evm-state-and-fork-boundaries-115 packets associate #3918
with evm. The technical gap is valid. Issue authorship and live status
are unavailable in this offline checkout.

## Evidence

Change types: non-ui

Test results: Run from root with Python 3.12.3, Capstone 5.0.7, pyelftools
0.32, GNU ar 2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2).

```sh
bash research/work-items/RE-011-node115-m-evm-a/replay.sh
```

The script builds in a fresh work directory with
`rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin --crate-type staticlib probe.rs -o libprobe.a`,
extracts the local CGUs with ar, runs check.py and compares the log and
manifest. No captured code runs. Initial make doctor reported the native
Rust toolchain. make verify verified the pinned binaries and imports then
stopped on the pre-existing tools/elf_index.py packet digest mismatch.

Proof of change: Complete .text ELF VA ranges from work/index/node-115-fde.tsv
and whole post-LTO STT_FUNC sizes. Direct caller instructions decode from
their enclosing FDE starts. The registered source is RE-009-i3923-abci-lthash-stores.
Optional is the separate RE-009-i3923-abci-lthash-write-link optional variant.

| Store | ELF VA range, exclusive end | #115 | Registered | Optional | This build | Absolute gap |
|---|---|---:|---:|---:|---:|---:|
| Account | 0x3d49a60..0x3d4a1e5 | 1925 | 1815 | 1847 | 1918 | 7 |
| Code | 0x3d48af0..0x3d4926c | 1916 | 1812 | 1891 | 1883 | 33 |
| Slot | 0x3d49270..0x3d49a55 | 2021 | 2165 | 1912 | 1948 | 73 |

Total absolute discrepancy falls from 358 registered bytes to 113.
The optional code store remains eight bytes closer. No aligned score,
normalization or registration for any of these three unequal bodies.

Runtime logs: [offline.log](offline.log) contains full body hashes, caller
bytes, sink and branch addresses, relocation counts and controls. Object
addresses are offsets from each function. Replay retains raw objects in work/.

## Source and findings

MIT repository reuse at the revision above. probe.rs adapts the independent
RE-009-i3923-abci-lthash-stores Rust ABI probe. allocator.rs is the allocator
prefix of RE-009-node115-abci-root-node-drop/probe.rs. Mode uses the 29
src/node115-db/src/db_hub.rs ordinals, following RE-009-i3910-vacant-scan.
The new implementation matches those variants explicitly, handles the
optional state inside each group and uses the optional serialization
fallback from the later write-link experiment.

The old registered slot probe derives limb-first order. Here the address
compares first. A new four-limb unsigned comparator propagates borrow
low to high and ORs the differences for equality. Encoding still places
the address ahead of the big-endian number. This avoids a dependency on
ruint, unavailable in the offline Cargo cache. Following the emitted
slot+192 PLT32 edge reproduces the previously registered RE-009-i3910-slot-tree
search at 0x35bfa90..0x35bfc15 from this build. Only its memcmp GOTPCREL
field [60,64) is excluded, resolving to slot 0x64dfb50. No added search credit.

The earlier store comparison classified decisions for a stable state.
Here the checker follows both decoded branch graphs from the second
mode load to the first write or destroy call. It compares the ordered
qword stores as well as the final pair and sink, with the saved delta
independent of the later tag. It checks the batch argument and owner
handle load. Each body covers 29 modes times four pointer/tag cases
(null, 0, 1, 2), four old counts (0, 1, MAX-1, MAX) and four deltas
(0, 1, 2, MAX). For each store 128 paths discard, 928 write without
updating, 464 write after a count store and 336 write after two stores.
Flipping bit 0 of the first mask, bit 26 of the second and inverting both
carry selections separately per image detects 18 corruptions in total.

## Inference and limits

For modes 26..28 an empty tracked cell discards the batch. A counting
cell adds the saved delta with saturation before write. With stable tag 2
the earlier increment normally vanishes. The overflow cases test the
later branch in isolation and imply no reachable state change across
calls. The input locations in check.py are assumptions at the reload.
The compiler retains a mode upper guard. Values above 28 and invalid tags
are outside the comparison. The native destroy slot and write address
use prior store bindings. Serializer, recording, lookup and database
contracts remain opaque. Error layout, unwind paths, helper linkage,
data and whole-ELF placement remain open. Next resolve the outlined
Result drop versus native inline error handling. No gate change.
