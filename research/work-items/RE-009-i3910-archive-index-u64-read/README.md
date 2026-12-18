# RE-009 (#3910): ArchiveIndex `block_number` / `Table::read<u64>` residual

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `c54ffc5c0231649c29e1910c274dda9778dc17d2` (`origin/main`).
Component: storage / archive index. Bounded question: can the independently
authored Rust read at ELF VA `0x2698b20` be brought closer to its complete FDE
without changing the already matched `EvmTxLookup` instantiation?

**Status: partial and explicitly unmatched. No byte-window registration and no
acceptance-gate change.** The u64 rebuild improves from 59 normalized diff lines
to 16, while the sibling transaction reader retains its previous exact
relocation-qualified comparison.

## Observation

The target FDE is `0x2698b20..0x2698f31` (ELF virtual addresses, 1,041 B). With
rustc 1.95.0 (59807616e 2026-04-14), ThinLTO and overflow checks, GNU objdump
2.42 reports:

| Rebuild | Bytes | Instructions | Matching runs | Normalized diff lines |
| --- | ---: | ---: | ---: | ---: |
| Previous generic `read` | 1,062 | 266 | 234 | 59 |
| New isolated `read_u64` | 1,032 | 257 | 255 | 16 |
| Target | 1,041 | 261 | — | — |

`matching runs` is the sum of `difflib.SequenceMatcher` matching blocks over
normalized instructions. Calls/jumps become `call X` / `j* X`, RIP displacements
become `rip+X`, and raw bytes, comments and symbol text are removed. This metric
is not byte equivalence. `comparison.json` also retains target/rebuilt SHA-256,
raw equal positions in the overlapping prefix and the complete measured counts.

The final 16 lines are confined to return-tag allocation and nearby block
placement: the target zeroes and returns through `ebx`/`rbx`; the rebuild uses
`eax`. The formatted-error free has the same allocator destination and the same
`xor edx,edx` argument. The bodies have different lengths, so no relocation
qualification or byte-window credit is claimed.

## Independently authored source shape

`src/node115-db/archive-block/index.rs` leaves the existing generic `lookup` and
`read` untouched for `EvmTxLookup`. A separate `lookup_u64` and `read_u64` are
used only by `ArchiveIndex::block_number`:

- storage failure becomes no pin with `.ok().flatten()`;
- the pin is moved into an inner scope;
- successful MessagePack decoding returns `Some(u64)`;
- a decoder error is formatted with the base64 input and discarded;
- inner-scope destruction drops the decoder error and pin before the outer
  formatted string.

This establishes a smaller source-built approximation, not the original source
text. Applying the same shape to both generic instantiations reduced the
`EvmTxLookup` body from 950 B to 933 B. The isolated helper avoids that
regression: its sibling remains byte-for-byte the previous 950 B rebuilt object,
with 815 raw-equal target bytes and every byte outside 140 relocation bytes
equal. Fresh `compare.py` checks bind 34/35 relocations. The sole unbound call
is still the unregistered `rmp_serde` decoder at `0x1a17fb0`, as in the previous
packet. Compiler metadata hashes in relocation symbols are normalized; offsets,
types, addends, symbol stems and anonymous-data bytes are not.

## Behavior and corruption controls

The archive-index tests now cover zero, `u64::MAX`, missing keys, reserved
MessagePack byte `0xc1`, a truncated `0xcf` integer, a wrong-type string, and
reopen persistence. Linux/RocksDB tests pass: 23 tests across the archive crate,
including both archive-index tests. No captured executable was run.

`tests/test_archive_index_u64_read_115.py` passes four controls:

1. static evidence reproduces the explicitly unmatched 16-line result;
2. only compiler metadata hashes are normalized;
3. a one-byte rebuilt-body corruption is rejected;
4. the record cannot claim equal bodies or registry credit.

Negative shape results from the same Linux harness include 59 lines for the
previous generic body, 43 for scoped automatic drops before storage flattening,
28 for `unwrap_or(None)` storage conversion, and 22 for a tuple-return shape.
These are not registered candidates.

## Reproduce

Static-only check, no build:

```sh
python3 research/work-items/RE-009-i3910-archive-index-u64-read/compare.py --static
python3 -m unittest tests/test_archive_index_u64_read_115.py
```

Full offline locked rebuild, fresh-object comparison and behavior tests:

```sh
bash research/work-items/RE-009-i3910-archive-index-u64-read/check.sh OUT
```

`build.sh` uses empty `librocksdb.a` and `libsnappy.a` archives only to emit
unexecuted Rust objects. `check.sh` separately builds the locked native RocksDB
sources for behavior tests. `compare.py` reads the authenticated target and the
fresh post-ThinLTO object; it does not run either one. `offline.log` records the
observed outputs and `MANIFEST.sha256` pins the packet.

## Limitations and next step

- The 1,032 B body does not match the 1,041 B target; there is no new coverage.
- The exact original helper organization and source-level reason for the `rbx`
  return tag remain unknown.
- The unregistered `rmp_serde` callee at `0x1a17fb0` remains outside this task.
- Tests use synthetic local RocksDB records, not authenticated chain fixtures.
- No storage data, option tables, vtables or whole-component identity are shown.

Next: change only the u64 return/control-flow shape to reproduce the target's
`rbx` tag and final block placement while keeping the sibling comparison and
behavior controls green. Do not register the window unless the complete extent
matches and every relocation is independently resolved.

## #3910 · Resolving the anonymous short-read descriptor

A fresh offline build reproduced all 1,032 reader bytes but the archived
comparison stopped at its PC32 relocation at offset 505. The external name
changed from `anon.fe5f697911eb6517dae7a3c418fc3aaa.4.llvm.18422586121246665268`
to `anon.97151d7ea4ad69533ba45326c9548540.4.llvm.13578275505105764793`.
The archive does not include this external object's definition.

On #115 the LEA at 0x2698d18 reaches 0x641ccb0. Its first qword has a
single R_X86_64_RELATIVE to 0x5c8728, the 27 bytes `failed to fill whole buffer`.
The next two qwords are 27 and 0x25. No source-level meaning is assumed
for 0x25. Static verification checks the instruction, descriptor, relocation
and literal on the pinned ELF.

For a fresh build the verifier requires a unique 24-byte definition in the
ThinLTO objects and one R_X86_64_64 relocation to the sibling literal.
The descriptor and literal must reproduce the #115 data. Only after those
checks does the comparison use the archived spelling at +505. The compiler
suffixes are not a site-independent equivalence rule. The ledger, the 36
field positions, the 16 normalized difference lines, the original length
mismatch and all sibling limitations stand.

`descriptor.log` records the failure, static and fresh results, corruption
controls and offline test summaries. The same reproduction commands above
apply. No node code was executed.
