# RE-001 #3906 and RE-002 #11364 | Critical-message counter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `1975fae88d4fcb3ed71dee77396896fe713c060f`.
This packet covers the complete function at `0x1545390..0x15458f1`,
its unwind record and two incoming calls. It adds one disjoint code
window. No data window or whole-program identity claim follows.

## Evidence

The [tracking wrapper](../RE-001-node115-foundation-lazy-count/) spans
501 bytes. Its direct calls at `0x154c247` and `0x154c261` both resolve
to this entry. The [previous probe](../RE-001-node115-foundation-critical-counts/)
produced 1,352 bytes. The new Rust symbol and the #115 FDE each span
1,377 bytes. Before placement 1,341 bytes agree. The nine four-byte
fields below account for every difference. The placed comparison uses
no masks. See [the compiler records](records.json), [the exact body](placed.bin)
and [the unwind ledger](results.tsv).

| Field offset | Binding in #115 |
| --- | --- |
| +0x074 | 0x64e0f58 → 0x1567ad0, calendar hour |
| +0x229 | 0x64df9f8, bcmp GLOB_DAT |
| +0x40a | 0x450790, 8 zero bytes followed by 8 bytes of 0xff |
| +0x4a8 | 0x64e01f8 → 0x5bb59d0, slow lock |
| +0x4cc and +0x555 | 0x64e0f38 → 0x5bb5650, slow unlock |
| +0x50f | 0x64e0f60 → 0x15585c0, reserve |
| +0x54a | 0x63f0a50, PLT jump through 0x64ee178, _Unwind_Resume JUMP_SLOT |
| +0x55d | 0x64df4c0 → 0x1680cab, panic in cleanup |

Each field uses destination plus ELF addend minus field address. The
PC32 constant reference has addend −5 because the displacement precedes
the one-byte selector 2 in `shufpd`. The seven GOTPCREL fields and one
PLT32 field have addend −4. The replay checks the static slots, PLT stub,
dynamic relocation names and kinds, and both copies of the 16-byte constant.
The linked addresses are observed inputs. The comparator checks CIE, range,
CFA instructions, personality, types and all 37 LSDA bytes including five
call-site ranges. No tail trimming was needed.

## Reconstruction and control

The lock byte is at +72 and the optional table at +80. The layout probe
models the return registers with `(0, count)`. It computes the hour before
copying the site, initializes the hour word to zero, writes its first byte
and looks up the 32-byte key before evaluating the entry default. A row
occupies 48 bytes. Only the low 32 bits of the copied line word and the
first byte of the hour word participate in hashing and comparison alongside
the file name. These initialized stand-ins avoid reading uninitialized
padding. The original Rust types and source spelling remain unknown.

The date is read again after lookup. Any change, including a move to an
earlier day, resets the count before a saturating increment. Two local tests
exercise padding, saturation, lazy initialization and 4,680 calls against
[CriticalMessageCounts](../../../src/node115-base/src/crit_msg.rs) across
table growth, repeated sites, hour boundaries and date changes.

The two object compilations use the same base library and differ in the
explicit rustc-hash dependency. Version 2.1.0 gives `rol r14, 20`.
With 2.1.1 only the byte at `0x1545582` changes, to 26. Both frames agree.
This distinguishes those two builds without establishing a unique dependency
graph or compiler configuration. The local reserve symbol reached through
+0x50f spans 890 bytes versus 1,431 at the linked destination. Callee
equivalence and original link layout remain open.

## Offline replay

From the repository root with the pinned artifact, Rust 1.95.0 and the
locked crates cached, choose a fresh output path under work. The build uses
the occurrences and node115-base lockfiles. Only the reconstructed Rust
tests execute. The captured node and visor are read as files only.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-critical-count
out=work/critical-count-115
bash "$p/build.sh" "$out"
python3 -B "$p/replay.py" --objects "$out"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_critical_count_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline results](offline.log) include both fresh builds, object hashes,
the reserve size difference, replay and corruption tests. The second
replay command needs only the saved records and the pinned ELF.
