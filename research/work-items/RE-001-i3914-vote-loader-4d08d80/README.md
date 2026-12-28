# RE-001 #3914 · The second unit-key vote loader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 442ad716c2c. Static ELF and compiler objects only.

The [L1 inventory](../RE-001-node115-l1-shared-binary-inventory/undecided.tsv)
left 0x4d08d80 without an owner or window. [check.py](check.py) verifies
13 direct calls from the RawSignatureTracker reader 0x47cbfd0 and its
update at 0x5378220 through the two intermediate paths. Calls at
0x515fc22 and 0x516c6e8 reach the loader. These paths establish relevance.
The body is the library's BTreeMap bulk_push on a deduplicating sorted
iterator, with a zero-sized key, 272-byte values and no first-party
comparison or field logic. This is **foundation / rust-alloc** under
[R2](../RE-001-node115-ownership-rules/rules.md). The L1 identity gate
and first-party totals stay open.

Two fresh builds of the [first loader probe](../RE-001-i3914-vote-loader-115/)
yield the same Rust 1.95.0 symbol, unlinked body and 49 fields. The full
FDE at 0x4d08d80 is 2,273 bytes. Of these 2,091 agree raw and all 2,077
agree outside the four-byte PC32, PLT32 and GOTPCREL fields. The normalized
frames match both copies, including 24 LSDA call sites. The four-extra-tree
control has 2,249 bytes and a different LSDA. The [comparison](offline.log)
rejects a shift and every single low-bit flip outside the fields.

The 49 compiler fields refer to 27 distinct destinations in each copy.
Their correspondence is one-to-one. Seventeen destinations change.
The [records](records.json) distinguish 36 equal operands from 13 that
only point to separately registered windows. Helper identity is still
open for the latter. No linked address or whole-program claim follows.

## Nested queues

The [replay](replay.log) checks 16 more helper calls and interprets
both loaders on the same synthetic inputs. Each starts with an empty
leaf and an empty iterator lookahead. A discarded 272-byte record
owns a deque of 304-byte entries. Each entry has a 240-byte key, then
two 32-byte map descriptors. Each descriptor has an empty allocation
with a distinct synthetic pointer and capacity. For each live entry
the first release size is 32 times its capacity and the second is 20
times its capacity. Releases follow logical queue order across wrap,
then release the outer queue buffer. Only the last input survives.
The input vector is released last.

There are 615 trials per copy over 0, 1, 2, 3 and 6 input rows and every
head and length for capacities 0, 1, 2, 3, 5 and 8. Of these, 126 force
wrapped cleanup. Each loader produces 7,676 checked releases. Both
copies reject a change to the 304-byte stride. Tests alter the 32-byte
stride too. Only copy, move and sized deallocation are substituted.
The synthetic tags 130 through 134 exercise non-owning action paths.
They are layout tests. Valid action payloads, nested trees, allocation
growth and exception paths remain outside this check.

## Replay

Run offline from the root with the pinned ELF, Capstone and Rust 1.95.0.

```sh
d=research/work-items/RE-001-i3914-vote-loader-4d08d80
first=research/work-items/RE-001-i3914-vote-loader-115
tool=research/work-items/RE-002-node115-deque-pair-vec-collect/tools/packet.py
out=$(mktemp -d work/loader.XXXXXXXX)/build
bash "$first/build.sh" "$out"
python3 -B "$d/check.py" "$out" | cmp - "$d/replay.log"
python3 -B "$tool" "$d" --rebuild --objects "$out/second" --check | cmp - "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py tests --only tests/test_l1_shared_vote_loader_pair_115.py tests/test_l1_shared_vote_loader_115.py
```

Registration used the same packet tool with
`--write --objects "$out/first" --lib "$(rustc +1.95.0 --print target-libdir)"`.
