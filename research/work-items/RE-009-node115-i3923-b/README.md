# RE-009 #3923 · Who owns the daily archive result?

ABCI on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bf0aa906413e5f939677e90712503e713629347f`. Linked ELF VAs throughout.

The supplied lalalune checklist remains valid in part. The inventory identifies
0x38c40f0 as engine_tar_daily_evm_checkpoints, with no full comparison in
the base catalogue. The JSON pair 0x5481690 and 0x5482640 already has windows.
The [projection](../RE-009-node115-abci-archive-heights/README.md),
[marker loop](../RE-009-node115-evm-archive-completion/markers/README.md)
and [dispatcher](../RE-009-node115-abci-maintenance-identity/README.md)
were known separately. This packet connects the actual returned allocation
and two local failure drops to the dispatcher's success and failure ABI.
It narrows the opaque Archive associated type in
`src/node115-abci/src/engine/maintenance.rs` for this caller.

## Observations

The log gives the indexed FDE ranges, full body hashes, direct or
R_X86_64_RELATIVE call resolutions and selected instructions. The dispatcher
passes rsp+0x58 in rdi at 0x4d98ca1 before calling 0x38c40f0. The callee
saves that pointer at its own rsp+0x50. Its result has three words.

* The directory collector 0x15021d0 and DbHome scan 0x4468e30 have
  [different](../RE-009-i3910-storage-relocations-wave4/README.md)
  [return conventions](../RE-009-i3910-home-scan/README.md).
  A nonzero byte at +0x58 after the first, or signed negation overflow on
  the second's first word, forwards the second word with tag 1<<63
  (0x38c4217 and 0x38c42db). Word three is unspecified on error.
* Zero selected rows at 0x38c4379 and a regular final file at 0x38c44bd
  reach separate print paths. Normal continuations 0x38c4734 and
  0x38c4601 both write (0,8,0). They take the dispatcher's success hook.
* The selected pointer vector starts at +0x138. A second allocation of
  24 bytes per selected row is projected at 0x38c4819 by 0x37c0160.
  Its closure receives a length pointer, initial count and destination.
  The stores at 0x37c01b4..0x37c01bd bracket a pointer with two equal
  sizes and 0x37c0308 commits count. The caller saves this triple of
  vector words at +0xb0/+0xb8/+0xc0. The range passed to 0x3d71a60
  at +0x288/+0x290 borrows precisely those rows.
* On [join](../RE-012-node115-startup-join-15b0450/README.md) failure
  0x14cca10 supplies the error. A nonzero runner return from 0x1535fd0
  joins it at 0x38c4a44. Both store the error tag and handle and locally
  release the projected rows and outer allocation via 0x38c4a9d..0x38c4aec.
* A null runner return takes 0x38c4cac. After normal marker completion,
  0x38c4d94 releases the selected pointers using capacity times eight.
  0x38c4dab..0x38c4dc7 moves the saved projection into the result.
  Thus this return alone does not certify publication or marker success.
* The dispatcher's zero-minus-first-word overflow branch at 0x4d98cb8
  recognizes only 1<<63 as error. Otherwise it moves all three words,
  checks the lazy state, then walks length rows at stride 24 and releases
  capacity times 24 outer bytes before 0x4d98e7d. The error path reads
  only the handle before reporting and dropping it, then also reaches prune.

## Replay and limits

From repository root with the #115 FDE index present, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32 and rustc 1.95.0 (59807616e).
The script builds only independent MIT Rust with `rustc +1.95.0 --edition=2024
-O --target x86_64-unknown-linux-gnu` in a temporary directory under work/.

```sh
p=research/work-items/RE-009-node115-i3923-b
python3 "$p/replay.py" > work/i3923-b.log
diff -u "$p/offline.log" work/i3923-b.log
sha256sum -c "$p/MANIFEST.sha256"
```

Seven of seven selected outcomes agree. Columns give route, synthetic error
handle (zero on success), capacity and length (zero placeholders on error),
then phase:bytes for each release. Phase 1 is inside archive and 2 is in
the caller. Independent Rust uses real allocator observations for
`Result<Vec<String>, usize>`. The source type and error representation are
inferences. Static slices use synthetic addresses and decimal sizes for
heights 0, 10, u64::MAX and 999. A spare-capacity selection distinguishes
the two vectors. Both in-memory instruction substitutions are rejected
after authentication, one returning the selection and one stepping by 16.

This is a comparison of selected decoded instructions across explicit
cut points. Directory, scan, projection, quote and runner results are
supplied. Formatting, unrelated cleanup, normal marker traversal, lazy
initialization and error reporting are bridged, with no unwind modeling.
No captured code or command from it ran. No byte masks, identity windows,
candidate rows or gate request. Next check the cold success hook unwind
for the same allocation. make doctor ran, make verify stopped at the
preexisting tools/elf_index.py packet mismatch.
