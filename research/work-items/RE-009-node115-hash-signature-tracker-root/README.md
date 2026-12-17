# RE-009: #115 hash-signature tracker root subtree (capture slots 56 and 57)

- Component ID: abci (issue #3923), task RE-009. Question: which bytes of the two hash-signature trackers `lhvt` (exchange slot 56) and `advt` (slot 57) reach the ABCI state root, and in which tree shape? `research/work-items/RE-017-abci-block-root-115/jobs.tsv` lists only their top-level visitors.
- Target release and full SHA-256: node #115 `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `verify.py`).
- Source commit: `deced99b0d84b428922b462becbb12f25383f968` (origin/main when the packet was made).
- Claim status: the following are observations that `verify.py` re-derives from the ELF: FDE extents, descriptor words, relocations, thunks, constants, decoded runner group lists, ordered reference sequences and 57 exact instructions. The tree shape and the leaf byte formats are inferences from those observations. The Rust projection is an independent implementation. It matches an independent Python reference on synthetic inputs. No captured tracker state was used. The field names `tracker`, `qrs`, `highest_quorum_height`, `htm`, `adu` and `h` are labels taken from the wire-field list in `src/node115-abci/src/hash_signature_tracker.rs`. Their order equals the group order observed here. "Signature", "height record", "quorum record" and "time" are also inferred labels. The binary was not executed.
- Scope included: the root jobs of slots 56 and 57 and every visitor below them, down to the byte writers. Also included: the date conversion in `0x141b1e0`, a Rust projection with tests, and a reference oracle.
- Scope excluded: native map iteration (inputs are given in iteration order; see `RE-009-node115-ring-root-subtree` and `RE-001-node115-signature-tracker-wrapped-spans`). Also excluded: tracker update logic, drop functions, checkpoint decoding of these fields (`RE-009-node115-checkpoint-to-root-slots` binds `lhvt`/`advt` to compact `+0x3d98`/`+0x3e50`), the expanded-image capture `0x4e34320`, the other 57 slots, and the full root. No gate or progress change.

## Reproduce

From the repository root, with Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0 (`rust-toolchain.toml`):

```
python3 -B research/work-items/RE-009-node115-hash-signature-tracker-root/verify.py
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test signature_tracker_root
```

`verify.py` reads the ELF as data and imports only `tools/elf_index.py`, `tools/fde_extents.py`, Capstone and `reference.py`. It rebuilds `records.json` (FDE extent, body SHA-256 and decoded reference features per function; descriptor words; slots; thunks; constants; group lists) and `oracle.tsv`, and compares both with the committed files. `--write` regenerates them. `reference.py` is pure Python. Its BLAKE3 is written from the specification and checked against six published vectors. `offline-log.txt` holds the outputs of the runs.

## Evidence

**Slot binding.** `0x4e34ce0` stores `lea rax, [r15 + 0x3d98]` / `[r15 + 0x3e50]` to `[rsp + 0x360]` / `[rsp + 0x368]` (`0x4e35128`..`0x4e3513e`). It then passes `rsp + 0x128` to the job builder (`0x4e35317`, `0x4e35324 call 0x54423c0`), so the two pointers are capture words `0x238` and `0x240` (captures 71 and 72). The builder pairs `[rdi + 0x238]` with descriptor `0x64a87f0` and `[rdi + 0x240]` with `0x64a8818` (`0x54429c4`..`0x54429f1`). Both descriptors have size 0xb8, align 8 and create `0x5ad0630` (allocates 0x90 = six 24-byte children). They visit through `0x5ad0690` (slot 56) and `0x5ad07c0` (slot 57).

**Tree.** Children are `[index]`. `(n)` is a branch with n children, and each runner checks the count (`cmp qword ptr [rdi + 0x10], n`). Offsets are relative to the visited value. Every element of a collection is visited into the same child. As a result, one leaf holds a field's bytes from all elements, in iteration order.

```
tracker (6)            0x5ad0690 / 0x5ad07c0 -> six one-item groups, runner 0x4e1ab10
 [0] +0x00 (3)         0x57c0ec0 / 0x57c0e30 -> 0x4e1bea0
     [0] +0x00         string 0x141b610 -> 0x141a8c0: LE64 length, then the bytes
     [1] +0x38 (3)     0x5868d30: [0] +0 and [1] +8 eight raw bytes (0x1419900, movsd),
                       [2] +0x10 zero-width 0x586a160: no bytes, so an empty leaf
     [2] +0x18 map (3) 0x4da0520 / 0x4d9eea0, 0x50-byte entries:
                       [0] u64 keys, [1] record values (+8), [2] LE64 entry count
       record (2)      0x534b8a0 / 0x534ba80
        [0] +0x20 (2)  0x532e3b0 / 0x532e4f0: tag 1 -> [1] LE64 1;
                       other tag -> [0] 32 bytes at +0x21, [1] LE64 0
        [1] +0x00 map (3) 0x4d9f620 / 0x4d9f9e0, 0x60-byte entries:
                       [0] 32-byte keys, [1] set values (+0x20), [2] count
          set (2)      0x534b6f0: [0] +0x00 map 0x4d9dbc0 (0x68 entries: 32-byte key, signature +0x20)
                                  [1] +0x20 map 0x4da35e0 (0x60 entries: 20-byte key, signature +0x18)
            signature (3) 0x153e250 -> 0x14bbf10: [0] +0 32 bytes, [1] +0x20 32 bytes, [2] +0x40 1 byte
 [1] +0x48 vector (2)  0x5ab9e60 / 0x5aba900: len at +0x10, 0x68-byte elements -> [0]; [1] LE64 length
     element (2)       0x5abab20 / 0x5abac80: [0] +0 LE64; [1] (3) -> 0x4e1bea0:
                       [0] +0x48 32 bytes, [1] +0x08 address map 0x4da0160, [2] +0x28 address map 0x4da35e0
 [2] +0x80             LE64 (0x14199b0)
 [3] +0x60 map (3)     0x4da2320, 0x18-byte entries: [0] u64 keys,
                       [1] (1) 0x41d5bb0 -> [0] 12-byte time 0x141b1e0, [2] count
 [4] +0x88             eight raw bytes (0x1603ec0 -> 0x1419900)
 [5] +0x90 (2)         0x5ad09f0 / 0x5ad0940: [0] byte +0x90 (0x1419d40);
                       [1] (2) 0x4d3e770 / 0x4d3eac0: tag +0x91 == 1 -> [0] 32 bytes at +0x92,
                       [1] qword at .rodata 0x459280 (1); otherwise [1] qword at 0x459348 (0)
```

The slot 56 and slot 57 trees differ only in descriptor and visitor addresses. Their 32-byte key visitors (`0x150d9a0`, `0x41d4600`, `0x44eade0`) are thunks to the same writer `0x141bb50`, and the 20-byte key visitor `0x41f8050` jumps to `0x141b9b0`.

**Collector rules.** A runner creates a child through descriptor `+0x20` only while the child holds the sentinel `0x8000000000000001`. It then calls descriptor `+0x18` on that child for each item (`0x4e1ab10`, `0x4e1bea0`, `0x14bbf10`; the vector loop at `0x5ab9f90`..`0x5ab9fd2`). An empty collection therefore leaves its element child absent, and only the count leaf exists. The reducer `0x141a250` skips absent children and keeps the original indexes (the reducer rule used by `RE-008-abci-hash-slots-115` and `RE-009-node115-ring-root-subtree`; `verify.py` re-checks its leaf-hash and recursion calls). It hashes every leaf buffer with BLAKE3 through slots `0x64df510`/`0x64df518`.

**Time leaf.** `0x141b1e0` reads a packed date (+0), a second of the day (+4) and a fraction (+8); descriptor `0x649cb28` gives size 12, align 4. It computes `year = date >> 13` (`sar r8d, 0xd`) and `ordinal = (date >> 4) & 0x1ff`. The day count uses `* 0x5b5 >> 2`, a signed `/ 100` and a 400-year shift for years not above 0 (`imul eax, eax, 0xfffdc54f`, that is -146097). It then adds `0xfff506c5` (-719163) and multiplies by `0x15180` (86400) before adding the second. The writer stores that LE64 and then the LE32 fraction. The reference reproduces this arithmetic. It matches `calendar.timegm` (with a 400-year shift for years before 1) on nine dates, including years 0, -1, -400 and -401.

**Contradiction with an earlier packet.** `RE-009-node115-rmp-vtg-empty-root` treats the slot-32 `vtg` name leaf `[32,0]` as BLAKE3 of the UTF-8 name bytes alone. Its visitor `0x57c0c70` (group list re-derived here) uses the same name descriptor `0x64a61d8`. `0x141a8c0` copies the length into `rbx` (`0x141a8c9`) and stores it as a qword (`0x141a8e8 mov qword ptr [rcx + rax], rbx; add rax, 8`) before it copies the bytes. The leaf is therefore LE64(length) followed by the bytes. This agrees with `RE-009-node115-rmp-display-name-root`. This packet does not edit the earlier packet. `verify.py` shows that dropping the prefix changes the subtree, so the earlier `[32,0]` value should be re-derived.

## Implementation and comparison

- `src/node115-abci/src/abci_hash/signature_tracker.rs`: `SignatureTrackerRootInput` (fields in visit order, collections in iteration order), `reduce_signature_tracker` (builds the native collector tree with absent, leaf and branch children and reduces it to `ReductionNode`) and `PackedDateTime::leaf_bytes`.
- `src/node115-abci/tests/signature_tracker_root.rs` compares the encoded subtree preimage and its BLAKE3 with `oracle.tsv` for three trackers. The empty tracker exercises only the count leaves and the empty zero-width leaf. The populated tracker has both record tags, nested signature maps, empty and non-empty address maps, two quorum records, two times and a present option. The third is the populated tracker with an absent option. The test also checks the nine time leaves and that date bits 0..=3 are ignored. Controls require a changed root after a swap of entry order, a tag flip, a vote moved between records (same concatenated keys, different counts) and a one-byte name change.

## Results and limitations

- `verify.py` matched 57 indexed functions, 37 descriptors, 21 slots, 11 thunks, 9 group lists, 8 map visitors and 57 exact instructions. It reproduced `records.json` and all 12 oracle lines. All 3 new Rust tests pass, and the full `node115-abci` suite passes (100 tests, 0 failed).
- The inputs are synthetic. No captured `lhvt`/`advt` state was available, so no production digest is claimed. Equality is between two independent implementations of the observed rules, not with a captured root.
- Map iteration order is an input. The choice between tree and ring traversal and the per-container order are not re-derived here.
- The meaning of the tracker fields, the update rules and the values in a real checkpoint are not established. The expanded image path and the other slots are not covered, and no acceptance gate is changed.
