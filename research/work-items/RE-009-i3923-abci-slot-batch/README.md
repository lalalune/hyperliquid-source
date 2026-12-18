# RE-009 #3923 · Slot batch deletion from ABCI prefix removal

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8dae3243fb, integrated through c4e583b495. Static, offline.
The [ABCI caller](../RE-009-i3923-abci-lthash-erase/) owns the prefix
and LtHash operations. The [storage allocation](../RE-009-i3910-storage-owner-audit/audit.tsv)
assigns the table batch to storage. Only that 601-byte window is new.
No gate request or component denominator.

## Reproduce

At repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
libclang, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, use the
[arc-link packet's offline cache](../RE-009-i3923-abci-lthash-arc-link/README.md)
including the DB and scanner dependencies. Start with two fresh paths.

```sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
p=research/work-items/RE-009-i3923-abci-slot-batch
for n in a b; do
    python3 -B "$p/build.py" work/it22/$n-full
done
python3 -B "$p/census.py" work/it22/a-full work/it22/b-full > work/it22/replay
cmp "$p/offline.log" work/it22/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture appended `--write` to census.py. Registration appended
`--register` instead, followed by `make catalogue`. [build.py](build.py)
uses the MIT scan model with both row variants, three codegen units and
the default cold inlining threshold. It reuses the locked RocksDB 0.21.0
bindings-only build, probe allocator and REVM inputs. [census.json](census.json)
records argv, source digests, object and linked comparisons and exception
records. ThinLTO, opt-level 3, overflow checks and save-temps are enabled
for the final crate. Unresolved externals are allowed. No probe or node runs.

## Evidence

All addresses are ELF VAs. The call at 0x3c27d33 reaches the slot scan
0x3d4a1f0. The same 530-byte caller at 0x3c27d10 reaches 0x3d4c440
at 0x3c27ee9. Both edges also resolve in the linked Rust build.
FDE 0x125b680 covers [0x3d4c440, 0x3d4c699). CIE 0x103d604 and
56 bytes of LSDA at 0x3051fc agree with the build after resolving the
personality and FDE pointers and ignoring trailing CFI nop padding.

* At +0x40 the empty iterator goes to +0x1a9. At +0x70 the loop reads
  row+56. A qword of 2 branches to +0x19d. The cursor advances by 96.
  The model uses a mapped IntoIter of 56-byte keys and 40-byte results.
* At +0x123 and +0x150 it calls 0x3d47d20 and 0x3d9e820. The model
  concatenates the table key and an empty suffix. At +0x17d the indirect
  delete uses 0x64e96b0. After iterator teardown, +0x1c3 skips the write
  if the batch count is zero. The other path calls 0x3d5eba0.
* The concat landing pad at +0x21f releases the vector pair via
  0x3d54580 before joining the other failure path at +0x22f. Both
  advance and save the cursor once before calling 0x3d56240. The
  dynamic error destructor at +0xd1 still depends on runtime data.

## Implementation and comparison

The earlier [rows build](../RE-009-i3923-abci-lthash-arc-link/rows.json)
emitted 610 bytes with an extra cursor update before the pair release.
[parts.rs](parts.rs) moves key construction outside the loop's module
and gives the owned pair a single explicit Drop. This is a reconstruction
of the release order. Original Rust declarations remain unknown.

Both fresh builds agree. The unplaced object matches 541/601 bytes,
533/533 outside 17 disjoint four-byte RELA fields with addends -4.
[census.py](census.py) checks symbols and destinations in the linked ELF.
Thirteen destinations come from corresponding calls and slots in the
[account delete](../RE-009-i3910-account-batch/). The other four use
the slot key, the matched iterator twice and its panic slot. The checker
compares the five direct helper identities with the earlier joined build,
checks GOT targets and follows both resume calls through the PLT.
[bodies.bin](bodies.bin) is the compiler object with S+A-P applied only
to those fields. It matches 601/601. [offline.log](offline.log) records
the controls including one changed bit per byte, shifting each destination,
a shifted start and truncation.

Six of eight selected extents qualify outside relocation fields, including
the caller, scanner, key, concat and pair release. No repeated credit.
The current iterator measures 302 versus 288 and DB write 368 versus
365. Their previous matches were in a separate build. Both failures are
retained in full. The probe leaves allocator identity, runtime vtables,
other helper graphs, error types and whole-ELF layout open. Next recover
the iterator's 288-byte release in this same scanner and batch build.
