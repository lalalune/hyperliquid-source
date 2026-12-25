# RE-010 #3925 · Creation's forward map update

Worker b, vaults and subaccounts, Linux x86-64 hl-node #115 only.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original source base `847db11145576bce72a6d590773ac9ff9b2f2e98`.
New work is MIT. Dependencies retain their upstream terms.

Can the typed creation probe recover the missing entry return and the
shared 20-byte map operation, and does a vacant entry select the correct
destination even if the array of master buckets moves?

## Prior work and scope

The live vaults shard already credits the complete creation FDE
[0x366a620,0x366ac91) after placement. The
[creation build](../RE-010-i3925-vaults-create-row/) reports 154/157
and 355/363 **lengths** for its key and hash callees. Its rows wrapper
has no differences outside three fields. The
[ownership replay](../RE-001-i3925-subaccount-create-ownership/verify.py)
models both find_master and insert_master. Its nested insertion,
growth and readback packets address the other map at tracker+72.
Intervening commits c447e1302a1 (reverse-row-reserve) and 0441bc7e567
(reverse-reclaim) also target that map, with 48-byte rows. The forward
entry path studied here starts after their reverse insertion edge.
The rename and address packets already place validation and derivation.
There were no i3925-pair-* directories in this checkout. The concurrent
step2-a action 31 experiment is outside this investigation.

[prior.json](prior.json) pins the relevant live rows and independent
RE-002 comparisons for these helpers, including vector insertion aliases.
The replay verifies those archived bodies against the digest-bound ELF.
No new interval, dependency credit, registry edit, patch to existing code
or acceptance gate is proposed. The increment is a controlled fix of two
size mismatches in an isolated typed Rust build and a differential check of
how the actual forward-map callees compose with the caller.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0
(59807616e1fa2540724bfbac14d7976d7e4a3860, LLVM 22.1.2), Cargo
1.95.0, Python 3.14.10 and pyelftools 0.33. Host glibc 2.44 and GNU
binutils 2.47. Run Python with assertions enabled.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-i3925-step2-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -Bu "$p/verify.py" | cmp - "$p/offline.log"
```

The script checks the input digest, historical samples and call anchors,
builds serially in temporary directories under work/i3925-step2-b, and
runs only the independent Rust fixture program. It compares every retained
output. The optional `--write` regenerates records.json, traces.json and
rust.log. There is no dependency on a current HEAD or registration order.
ELF hashes and linked addresses are specific to this build environment.

[main.rs](main.rs) retains the User, Label, SubAccount, key and rows
operations and type witnesses from RE-010-i3925-vaults-create-row.
[cases.rs](cases.rs) exercises the update with synthetic owned labels.
This is a reduced comparison harness, with no claim to the original crate
graph. Cargo.lock uses vendored IndexMap 2.10.0, hashbrown 0.15.4 and
equivalent 1.0.2 from src/node115-risk-spot-hold-release. The earlier
creation lock used equivalent 1.0.3. Other creation dependencies are
unnecessary for this edge. The exact invocation in verify.py uses
`cargo +1.95.0 rustc --release --offline --locked -j 1`, target
x86_64-unknown-linux-gnu, opt-level 3, checked overflow, ThinLTO,
2 codegen units with 16 for forward, no incremental compilation,
saved object files, and a source root remapped to /node115.

## Evidence

All addresses are original ELF VAs with exclusive ends. [records.json](records.json)
includes FDE extents, file offsets, complete compiler sections, linked bytes,
RELA symbols, addends, source and target bindings, differing offsets and
placed bytes. The lengths below are complete STT_FUNC and FDE extents.

| Compiler experiment | key | hash |
| --- | ---: | ---: |
| Private creation wrappers | 154 | 355 |
| Also take the address of key (`expose`) | 157 | 355 |
| Also inline the 16-byte companion key's Hash implementation (`companion`), two builds | 157 | 363 |

The call at 0x366aa94 passes RSP+48 as the result buffer. At 0x471784e
the target returns the buffer in RAX. Taking the address of the typed
key wrapper restores exactly `mov rax,rbx` at +142. Removing these
three bytes in a diagnostic comparison recovers the entire private
compiler section. The caller computes RSP+48 again at 0x366aa99, so it
can still consume the descriptor without relying on RAX. This explains
why checking just the resulting rows misses the difference.

The second change leaves the 20-byte User implementation alone. The
companion uses a second length. The final hash section passes length
20 explicitly in EDX at +108 before the call at 0x47174b4. The short
build lacks this setup and uses different registers. Both changes are
compiler-context experiments. The original inlining and type choices
remain unknown. The two final builds agree on ELF, functions, fields
and fixture results. Both controls produce the same logical rows.

| Callee | ELF VA | Object equal | Outside fields | Placed equal |
| --- | --- | ---: | ---: | ---: |
| key | 0x47177c0 | 149/157 | 149/149 | 157/157 |
| rows | 0x4717bc0 | 124/136 | 124/124 | 136/136 |
| hash | 0x4717440 | 359/363 | 359/359 | 363/363 |
| find | 0x3ee6c20 | 268/300 | 268/268 | 300/300 |
| get | 0x4716880 | 191/205 | 189/189 | 205/205 |
| Total | | 1091/1161 | 1089/1089 | 1161/1161 |

The local append calls key then rows. Key and get call the same linked
hash and find symbols. Each object first reproduces its local linked
bytes with the compiler fields placed. Only the 18 four-byte PC32,
PLT32 and GOTPCREL fields are excluded from the outside count. Each
is placed as destination minus four minus field VA. The final check
compares all bytes. The creation sites 0x366a67b, 0x366aa94, 0x366aa9e
identify get, key and rows. The disjoint lookup at 0x4717a10 supplies
the hash, find and bounds calls. The neighboring hash calls at 0x471733b
and 0x4717624 agree on 0x45927a0. The neighboring lookup at 0x3ee6d50
confirms the find Locations and overflow slot. Existing RE-002 evidence
supplies insert_unique and the two map Locations. These are consistency
checks using known bindings. The three hashbrown panic sites agree on
file suffix and column but the compiler lines 91, 1919, 90 differ from
target 89, 1886, 88. No Location data equality is claimed.

## Forward update and readback

[trace.py](trace.py) uses tools/x86_115.py on #115 bytes, starting at
0x366aa89 after successful reverse insertion and stopping at 0x366ab66
after tag 0x1a2 and the owned result. The synthetic frame supplies the
master, a distinct child, an owned seven-byte label with capacity 33,
the table and output. It follows both actual entry branches.

* A hit passes zero, table, bucket pointer, index descriptor and hash.
  A miss passes table+24, table, hash and the 20-byte master. The rows
  call at 0x366aa9e reads an index at bucket-8 on the occupied path.
  On the vacant path it supplies (0,8,0) at 0x4717bfd to 0x3ec6a20.
* The synthetic table has 32 slots with home 30 and equal fingerprints.
  A full first group causes a second probe at 14. In the 17-master
  deleted-slot case the entry search compares rows 0 through 16.
  Insertion reuses slot 14 for row 17 without consuming growth left.
  Readback through 0x4716880 compares 0 through 15 then 17. Row 16
  stays in place. The interpretation checks all slot indices, primary
  and mirrored controls, counts, and the selected row. These are
  synthetic table states with no claim about a transaction history.
* With the master array full, the allocator model always moves it.
  The target returns the new base plus 56 times the row index. The
  caller clones the label via 0x141e750, grows via 0x43bbb80 if needed,
  appends at stride 64 and publishes length at 0x366ab27. The separate
  result retains the original descriptor. No repacking precedes get.

[traces.json](traces.json) records 126 target comparisons for the 53
Rust lines in [rust.log](rust.log). Each line begins with master count,
hit flag, old vector length, spare flag, final master count, selected
index and original label capacity. The remainder encodes all ordered
keys, vector capacities and lengths, child and master bytes, label
capacities and contents. Its SHA-256 without newline joins the logical
output to each matching trace. The trace digest covers sorted distinct
visited VAs packed as little-endian u64s before readback. Allocations,
entry prefixes, control bytes and synthetic return buffers are separate
target checks. The Rust comparison uses its own ordinary IndexMap and
compares logical state and vector capacities only.

Two index-equals-length controls stop before bounds calls 0x3ee6d39
and 0x4717c42. The second perturbs the bucket after the entry search.
Both identify (3,3) and separate panic Locations without an append.
Nine single-byte instruction mutations fail their designated observations.
Shifted starts, truncations, individual +8 field shifts and a one-bit
change at each placed byte fail. Object mutations are overwritten only
in the compiler relocation fields.

## Limits

The interpreter models hash output, malloc, realloc and memcpy. It
does not replay admission, reverse insertion, control-array rehash,
panic delivery or unwind. The full-array tests grow the dense master
array while retaining free index capacity. Padding is outside the Rust
comparison. The 275-byte local append has a different boundary from
creation. The local insert_unique at 515 bytes calls a separate raw
insertion helper. The target FDE at 0x3ec6a20 has 1,018 bytes including
the probe. Both complete extents are retained without an aligned score.
Next test which codegen boundary keeps that probe inside insert_unique
with this same 64-byte payload. No captured execution, public networking
or full-node equivalence claim. Repository-wide checks belong to the
coordinator.
