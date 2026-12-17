# RE-009 #3910 checkpoint stable partition and recovery of the sort call graph

Storage on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d20efd033e6cacc325244f8294246ad39fc0bd6b.

## Evidence

Change types: non-ui

Proof of change: The standalone build in ../large-sort-leaves has 18
differences outside operands in quicksort. Its direct recursive call at
offset 712 occupies five bytes. The node uses six bytes through slot
0x64e9d80, shifting instructions through the next alignment boundary.
It also took a separate experiment to reproduce drift sort. An exploratory
single-crate build with four codegen units and ThinLTO yielded 1597 bytes
including a sqrt_approx call against 1630 with inline bit scan at 0x3e3f76e.
The new build places the same Rust probe in an rlib consumed by a ThinLTO
binary. Only the compiler's pre-link sections are compared.

The Rust call chain starts at tail and reaches checkpoint_removal_paths,
driftsort_main and drift::sort. The count caller uses 0x38c565a via
0x64e9268 and the call at 0x36f2758 reaches 0x3e3f6f0. Four indirect
calls there and the recursion at 0x42edf78 resolve to 0x42edcb0.
The fallback at 0x42ee148 returns to drift. The pivot and small-sort
symbols regenerate both previous compiler digests and corresponding
operands. All coordinates are ELF VAs.

At 0x42eddff the pivot key at +24 compares below the current unsigned
key for selection by cmovb and carry accumulation. The second loop
at 0x42edfcf reverses the operands and uses cmovae, including equality.
Both scan forward by 32. This matches the stable Reverse(u64) Rust
specialization including the equal-key partition. The earlier identical
alias paths alone could not expose swapped ties. Distinguishable names
exercise this separately in checkpoint_large_sort.

The panic operands match the nine bytes of mid > len, both complete
24-byte Locations and their relocated path including the trailing NUL.
The 95-byte path names stable/quicksort.rs at 77:31 and 71:23.
The panic destinations match the registered core FDEs. The copy slot
resolves by dynamic symbol. No claim about the runtime memcpy provider.

## Reproduce

From the root with offline dependencies, using an immediate child of work.

```sh
q=research/work-items/RE-009-node115-retention-row-count/stable-partition
bash "$q/build.sh" work/partition3910 >work/partition-check.log
cmp "$q/offline.log" work/partition-check.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log includes versions, full target disassembly and
test output. records.json proposes two rust-core dependency windows with
decoded offsets in compiler.hex under the
[Rust license](../../RE-002-node115-std-census/rust-LICENSE-MIT).
Two builds agree. Drift matches 1606/1630 raw, quicksort 1247/1289.
All 2851 bytes outside 17 four-byte compiler fields agree. Every field
is checked separately. Each low-bit flip and both truncations fail.
No linked byte credit or first-party registration requested.

Test results: Four Rust tests pass in each profile. The new synthetic
filesystem fixture connects discovery, ordering, keep 100, retries and
directory rechecks from ../maintenance-recheck. Of 107 complete rows,
99 exceed height 3. One of two canonicalized threes survives in the
removal list. Four failures there do not prevent later visits. Renaming
2 suppresses two later attempts while zero remains eligible twice.
Only temporary test directories and reconstructed Rust are exercised.
No captured execution or gate change. Next isolate the checkpoint
scan result to Vec handoff before the count caller's sort dispatch.
