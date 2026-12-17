# RE-002 #3929 | Which BTreeMap comparisons can share a compiled instance?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At `3446ea2fd31b3d58db45c95aecc23e1bf479a179` the [map](../README.md)
and [cleanup](../../RE-002-node115-hashbrown-tree-drops-qualified/README.md)
packets append a compiler section to `bodies.bin` for each matching
address. Different offsets can therefore reuse the same `candidates.bin`
entry. The fixed scope excludes four map rows with earlier owners at
0x515d960, 0x5161180, 0x5167fd0 and 0x5168170.

## Static observations

[Replay](replay.py) verifies the pinned records, both archives, full
.text unwind extents against .eh_frame and its header, and the recorded
exception table bytes or absent LSDA. All 105 comparisons agree outside
714 unplaced four-byte compiler fields. Raw agreement is 21,663 of
24,267 bytes. The replay decodes each operand at its instruction boundary
and follows GOT slots through R_X86_64_RELATIVE. [The log](offline.log)
gives each packet's records, candidates and bodies SHA-256 in that order,
then the conflicting classes and selected raw call bytes and callee hashes.
Offsets below are decimal offsets of the rel32 operand within the caller.

* Map candidate 9 (403 bytes at archive offset 3560, SHA-256
  `09c1a905188d231d6d0416b5907c7afafa9db904fdcc4431634040a6dfb39484`)
  fits 0x23a8190 and 0x515b2d0. At +208 the calls reach 0x1ce5a90
  and 0x4cdade0, with extents of 2,282 and 2,977 bytes. At +312 the
  respective 272-byte callees are byte-identical.
* Cleanup candidate 12 (98 bytes at archive offset 1324, SHA-256
  `b63f56b92de58a3ae2b7a982b32f2eb52820abd08c8ae100b57e7720ee43e1fe`)
  fits 0x2431ed0 and 0x51bb160. At +66 the calls reach 0x2437be0
  and 0x51c3c40, with extents of 358 and 470 bytes.
* Cleanup candidates 2 and 17 both fit 0x24356c0 and 0x24357e0.
  At +17 the two 938-byte callees differ at byte 67. The word loads
  at 0x24469b0 and 0x2442f70 use RDI+0x2ca and RDI+0x42a. These
  offsets survive displacement masking. A positive control at +61
  in 0x24356c0 and 0x51bfd50 agrees only after masking.

## Conditional bound and limitations

The [RE-005 audit](../../RE-005-node115-reuse-callee-audit/README.md)
tested reuse in action serializers and deserializers. Here we apply its
one-level comparison to the ordered callee destinations in the two probes.
Inside each callee we zero only RIP-relative disp32 and five-byte E8/E9
rel32 operands. PLT entries compare by address. Equal vectors can still
hide different nested calls or data.

Group by each packet's exact list of eligible compiler indices. The lists
are disjoint across groups. If each compiled candidate explains at most
one class of callee vectors, a list of k candidates can cover at most
the k largest classes. In the 16 conflicting groups, 57 rows split
into more classes than available candidates. At least 9 map rows
(3,562 bytes) and 21 cleanup rows (2,207 bytes) lack support for such
reuse under this test. For example the 16 rows with indices 2 and 17
split into seven pairs and two singletons, leaving at least 12 outside
any two classes.

This bound concerns the recorded candidates under that condition.
Different Rust monomorphizations can share an outer loop and call
different helpers. The comparisons still provide layout evidence.
Concrete source identity, choice of canonical instance, placement and
whole-node equivalence remain open. No registry or credit changes.

## Reproduce

From the repository root with Python 3 and Capstone 5.0.7

```sh
p=research/work-items/RE-002-node115-hashbrown-map-layouts-qualified/callee-collisions
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
```

The replay rejects a first-byte compiler mutation per row and each
individual field omission. It reads the archived builds and target as
data. No compiler rebuild or captured execution is required.
