# RE-002 · #11387 · Which alloy-trie stack layout does node #115 use?

Foundation / vendored-crates, worker A. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c4db87ea0eec8e557ab3191dcd55b63777366089`. The local main snapshot
`912fd88bac43575d6e22ded85b8342789de5a8d7` has the same table, focal registry
shards and integrated lock. The newer #11387 packet there addresses Mio.

**Inference.** The four observed `HashBuilder` stacks fit the 0.9.5
`RlpNode` representation. All three tested 0.9.4 builds conflict on
element stride, alignment, length width and 32-byte word position.
This distinguishes two of the six candidates in the
[version table](../RE-002-i11387-crate-version-table/table.json).
All six fit 54 source positions. In particular, both tested releases
have byte-identical `src/hash_builder/mod.rs`. The earlier
[retainer comparison](../RE-002-trie-retainer-layout/README.md)
accepted both retainers and observed a parent size difference while
transitive dependencies changed. Here the stack's element type isolates
a concrete layout difference.

| Object input | Stride | Alignment | Length bytes | Word offset | Compatible root/update pairs |
|---|---:|---:|---:|---:|---:|
| 0.9.4 with arrayvec 0.7.4, 0.7.8 or 0.7.9, separately | 40 | 4 | 4 | 5 | 0/4 each |
| 0.9.5 | 34 | 1 | 1 | 2 | 4/4 |

## Observations

[Raw records](records.json) contain the FDE headers, body hashes, calls,
RELA entries, instruction runs and compiler sections. Addresses are ELF VAs
before load bias. Subtract 0x1000 for .text file offsets and 0x2000 for
.data.rel.ro. The referenced read-only, RELA and frame VAs equal file offsets.
The verifier follows .eh_frame_hdr to each actual FDE, checks the CIE's
PC-relative signed encoding, start and extent and linearly decodes 12/12
bodies. This is a focused xref check, without a whole-program CFG claim.

| Root | Update reached by direct call | Last element read | Push | Growth call |
|---|---|---|---|---|
| 0x430d830 | 0x430d990 | 0x430d89d | 0x430eb98 | 0x430eb8a |
| 0x141fdb0 | 0x141ff10 | 0x141fe1e | 0x14210b8 | 0x14210aa |
| 0x1441a60 | 0x1441bc0 | 0x1441ace | 0x1442d68 | 0x1442d5a |
| 0x5bc6ba0 | 0x5bc6d00 | 0x5bc6c0e | 0x5bc7ea8 | 0x5bc7e9a |

* Calls at 0x4314419 and 0x4315161 reach the first root. Its call at
  0x430d86b reaches update. At 0x430da7f a RIP-relative LEA selects
  0x6485530. R_X86_64_RELATIVE at 0xb3280 binds its file pointer to
  0x446886. The 72-byte path ends in `z_vendor/alloy-trie/src/hash_builder/mod.rs`,
  line 259 column 29. Each other update references that same source position.
* In each reader, shift by five and LEA with scale two give 34 times
  the count. At 0x430d8a8, `80 7c 08 de 21` compares one byte at the
  final element's start (end minus 34) with 33. Each writer indexes the
  next element at stride 34. At 0x430eba3, `66 c7 04 08 21 a0` writes
  the length and RLP prefix together. Two 16-byte writes follow at +2 and +18.
* All four capacity paths call through 0x64df7b8. RELA 0x1352a0 reaches
  [grow_one](../RE-002-node115-rawvec-layout-link/README.md) at 0x14554b0.
  At 0x14554d6 and 0x14554dc, r8d receives 1 and r9d receives 34.
  The call at 0x14554e5 enters [finish_grow](../RE-002-node115-alloc-vector-link/README.md)
  at 0x1455520, which multiplies r9 by the new capacity at 0x1455534.
  This independently checks the element size and supports the alignment inference.

## Implementation and comparison

[verify.py](verify.py) reads cached crates.io archives, checks the table's
SHA-256 and VCS pins and extracts into private temporary directories.
[probe.rs](probe.rs) uses the original declaration, `from_raw` and
`as_slice` from `src/nodes/rlp.rs` (inclusive lines 3–11, 49–58, 94–97
for 0.9.4 and 3–12, 74–90, 133–137 for 0.9.5, closing the impl).
The former wraps ArrayVec. The latter has a u8 length and 33 buffer bytes.
The probe supplies a full 33-byte encoded input and exposes size, alignment,
slice view and the last-element length test. It measures storage only.
The 0xa0 input is fixed by the probe and cannot select a version by itself.

Both upstream crates are MIT OR Apache-2.0. Their archive and revision
identities are under `probes.inputs`. New probe and verifier are MIT.
Direct rustc builds use x86_64-unknown-linux-gnu, -O, overflow checks,
one CGU, no feature cfg, edition 2018 for arrayvec and 2024 for the probe.
No Cargo graph, linker or executable is needed. Two clean builds per variant
agree on object SHA-256. All three 0.9.4 objects are identical. The four
probe sections have no text relocations. The comparison decodes operands
and sizes, with no mask or claim of probe-to-FDE byte equality.

The [root](../../byte-windows/dep-alloy-trie-root.json) and
[update and caller](../../byte-windows/dep-vendored-alloy-block-roots.json)
registry shards provide separate full-body attribution. Rechecking their
0.9.5 references gives 28,857/30,765 raw bytes and 28,773/28,773 outside
498 four-byte relocation fields. Exact offset lists are linked by each
`target.registered[].relocations` pointer. Of these four existing windows
zero are raw-equal, four agree outside relocations and zero have fixed
differences. No new window credit. The [prior callee differences](../RE-002-alloy-block-roots/README.md)
remain open. The other three pairs are checked at the layout sites only.

## Reproduce

From repository root with Python 3.12+ and Capstone 5.0.7, use
`--replay` to recheck the ELF and retained probe bytes without a compiler.
The default and `--emit` also require rustc 1.95.0 and the five cached archives
listed above. All builds are serial. Only scratch under `work/i11387-pair-a/`
is needed. The captured ELF and probe code are never run.

```sh
p=research/work-items/RE-002-node115-i11387-pair-a
w=work/i11387-pair-a
mkdir -p "$w"
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py" --replay
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --emit > "$w/rebuilt.json"
cmp "$p/records.json" "$w/rebuilt.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: [Offline validation](validation.log) covers the base above,
eight probe builds per full run, byte-identical regeneration and seven
rejections. Repository-wide make checks belong to the coordinator.

Proof of change: The same target tests reject the three 0.9.4 layouts and
accept the 0.9.5 layout. Controls perturb the FDE size, call target,
Location addend, index shift, length threshold, prefix and first word offset.

Runtime logs: [Validation log](validation.log) and [records](records.json).
Static comparison only. No public network, captured execution or chain activity.

## Remaining limits

No exact release, private patch exclusion, Cargo feature closure, integrated
link or acceptance gate is claimed. The integrated `src/hl-node/Cargo.lock`
has arrayvec 0.7.9 and lacks alloy-trie. The cache lacked alloy-trie 0.9.3
and 0.9.6–0.9.8 and arrayvec 0.7.6–0.7.7. These remain untested. Next check
the same stack layout in those archives, then compare the changed mask
iteration in the update callers for any layouts that remain indistinguishable.
