# RE-005 #3907 · Complete exception tables in the current codec inventory

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry reference `d754ba4c22da933a5a466267530e067b251a4a3c`.
All addresses are ELF VAs. Code and protected ranges have exclusive
ends. Static comparison and independent Rust tests only.

## What was missing

The five earlier unwind reports cover 202 distinct starts. At the
reference commit 190 remain in the serialization allocation. The
[247-window snapshot](scope.tsv) has 57 additions. Many have
individual frame evidence in later packets. Counting all 202 against
the current list or treating all 57 as uncompared would both be wrong.

There is also a difference in what counts as an exception table.
[The earlier parser](../RE-005-node115-serialization-unwind-wave1/verify.py)
stops at the type-table base when a type encoding is present. In 22
records, the action is a signed filter of −1. Its zero-terminated list of
allowed exceptions starts precisely at that base. The list is empty,
so one more byte is needed. Omitting it leaves a valid-looking prefix.

For example, the heartbeat prefix at 0x2cf04a0 has a 36-byte earlier
record. Its new object and #115 both supply the 37th byte. The action
links the protected call to a cleanup landing pad. An empty exception
specification occupies one byte even when the object has further zero
alignment bytes. The replay retains the **entire** compiler input section
and parses it before looking at the older prefix. No byte is appended
to a short record to turn it into a match.

## Result

| Allocation | Functions | Code bytes | Tables | Table bytes | Ranges | With pad |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Serialization | 193 | 101,677 | 71 | 2,222 | 324 | 167 |
| rust-core | 23 | 4,693 | 1 | 14 | 2 | 1 |
| Vendored crates | 31 | 16,893 | 13 | 250 | 37 | 13 |
| Total | 247 | 123,263 | 85 | 2,486 | 363 | 181 |

Each of the 247 functions agrees on extent, indexed FDE, CIE, call-frame
instructions and exception routing. The FDEs occupy 15,236 bytes and
the linked call-frame programs occupy 10,697. There are 213 byte-equal
programs and 34 with precisely four extra terminal DW_CFA_nop bytes in
the relocatable object. These are reported separately in [frames.tsv](frames.tsv).
No other call-frame differences are accepted. All 85 tables agree
through the last semantic byte. Of 27 negative filters, 22 have the
shorter earlier record. [call-sites.tsv](call-sites.tsv) lists every
half-open range, landing pad, action and signed filter.

[verify.py](verify.py) decodes the signed search-table entries in
`.eh_frame_hdr` and requires each to name the corresponding FDE.
CIE personality references resolve through 0x64efa28 to the Rust
personality. LSDA pointers are compared via their tables. The
[repository's unwind reader](../../../tools/unwind_compare_115.py)
decodes call sites, action links and exception specifications. Capstone
checks the start and end of each range and every nonzero landing pad
against instruction boundaries. Ranges do not overlap.

## Compiler evidence

[owners.py](owners.py) uses 45 build recipes for the 57 additions
and seven older entries. The overlap covers shared code and earlier
exception-table prefixes. [compiler.jsonl](compiler.jsonl) keeps
one record per selected FDE with compiler text, fields in
`[offset, type, addend]` order, CIE, personality, complete CFA tail
and original exception section. Each body is bound to one full FDE.
Two independent builds produced identical records.

* 64 windows, 48,828 code bytes, 46,435 equal unplaced.
* 46,172/46,172 bytes equal outside 664 four-byte PC32, PLT32 or
  GOTPCREL fields. One field has addend −5 for a trailing immediate.
* The only sibling references in the scope mapping are 0x4f2f630
  from 0x2aa0ec0 and 0x2a95010 from 0x22faa70. Both copies are also
  compared directly against the newly compiled functions.
* Five Vec encoders, two encode-to-Vec wrappers and the octet wrapper
  at 0x58235d0 now have compiler frame records alongside the body
  comparisons. A target FDE address alone was insufficient.

For the remaining 183 functions the replay takes the earlier compiler
records. [inputs.sha256](inputs.sha256) pins all 33 input documents.
[earlier.py](earlier.py) replays the five dated reports against their
original build selections. Several active registry rows now point at
placement evidence, so selecting builds from today's evidence filenames
would silently omit some of their original functions. The adapter
supplies the original address, size, ID and packet from the saved
inputs, and limits concurrent compiler jobs to two. It requires every
earlier row, including the 12 outside today's allocation, to reproduce.

## Two blockers in the scalar replay

Rebuilding the first 65 records stopped in
[replay_limbs.py](../RE-008-node115-consensus-signature-limbs/replay_limbs.py)
with `RE-005 comparison types`. The enclosing Python verifier had changed
in [the cross-CGU update](https://github.com/lalalune/hyperliquid-source/commit/094e0b90e7a3da28f19cf78e58a1cb7175b6563c).
Its [original file](https://github.com/lalalune/hyperliquid-source/blob/043140db1f03cf49f10d462436a5f385ad28abb3/research/work-items/RE-005-node115-bincode-fork-cross-cgu-identity/verify.py)
matches the old whole-file pin. The only consumed value, the 14,818-byte
Rust literal `BINCODE_FORK_LIB_RS`, is identical in the two revisions.
The verifier now hashes that exact input before compiling it. It still
rejects changed bytes or an ambiguous definition.

The standalone replay also failed to find 0x2cd7830. Its reader only
loaded inline windows and required every body to carry an active mask.
The focused repair reads the registry shards and follows the preserved
unlinked candidates for the two PIC scalar comparisons. Placed rows
without a mask must match exactly. The old limb record and body file
reproduce with their original hashes. Only the verifier and its
manifest changed in that packet.

## Reproduce

Run at the repository root on Linux x86-64. Recorded under Ubuntu 24.04
with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0
(59807616e) and LLVM 22.1.2. The packet-specific compiler settings
are in the linked sources, including the original Cargo locks and
ThinLTO options. Cache the original harness dependencies before the
offline builds, including bincode 2.0.1. Its archive SHA-256 is
`36eaf5d7b090263e8150820482d5d93cd964a81e4019913c972f4edcc6edb740`.
The builds write temporary products and allocator caches below `work/`
or in temporary directories. Only independent Rust checks run.

```sh
p=research/work-items/RE-005-i3907-codec-unwind-replay
(cd "$p" && sha256sum -c MANIFEST.sha256 && sha256sum -c inputs.sha256)
python3 -B "$p/verify.py"
CARGO_NET_OFFLINE=true python3 -B "$p/verify.py" --build
CARGO_NET_OFFLINE=true python3 -B "$p/earlier.py"
python3 -B research/work-items/RE-008-node115-consensus-signature-limbs/replay_limbs.py
python3 -B tools/run_tests.py tests --only test_codec_unwind_replay_115.py
```

[The offline log](offline.log) records the results. `scope_rows.snapshot()`
at the reference commit yields the TSV input. `--build --write` on the
verifier regenerates the three comparison files. [Tests](../../../tests/test_codec_unwind_replay_115.py)
change every CFA-program and exception-table byte, truncate all short
specifications, exchange two actual encoded landing pads, change range
boundaries and rebuild both an untyped table and a filtered table.

No code, data window or gate change is requested. The comparison covers
this dated allocation, including dependencies, and does not establish
whole-section placement, a single node link or runtime equivalence.
A separate behavior question is how to check the writer failure vectors
under both the default and node-specific writer configurations.
