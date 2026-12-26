# RE-009 #3923 · The r field of BolePool in the ABCI writer

Which keys belong to the flag, amount and map in the exchange reserve
writer? In both Linux x86-64 node #115 instances the named form writes
an optional **u** flag, an unsigned **p** value, then the **t** sequence.
This order differs from the earlier
[decoder model](../RE-008-fam-a-order-decoders/state/l/src/exch.rs).
This packet concerns the writers only.

Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 7f21f18d2f, registry checked at 989d665b6b.
All addresses below are ELF VAs. The two complete FDEs are first-party
`exchange` windows reached from ABCI state serialization. No milestone
change. Static analysis only.

## Evidence

| BolePool call | r adapter and tail jump | Child interval | FDE | Raw equal | Outside RELA |
|---|---|---|---|---:|---:|
| 0x27613bc | 0x282ffe0 at +0x3c | [0x2bbec80, 0x2bbef9d) | 0xd83c30 | 741/797 | 741/741 |
| 0x5674ac1 | 0x5678e40 at +0x3c | [0x5a0a380, 0x5a0a69d) | 0xfc0924 | 742/797 | 741/741 |

The callers at 0x27610b0 and 0x5674790 pass their field at +0x58.
See also the [22-field writer](../RE-010-node115-exchange-state-serializers/).
Both 92-byte adapters load the one-byte key `r` before calling
`write_str` in named mode. The children test the byte at +0x28, selecting
two or three fields. They test serializer byte +0xb for map or array mode.
The key loads, in order, resolve as follows.

| Name | First literal | Second literal | Value in the child |
|---|---|---|---|
| u | 0x60cb1b | 0x93a41b | Omitted when zero. Otherwise use true marker 0xc3. |
| p | 0x60d2b8 | 0x93a6fe | Word at +0x20 to `write_uint`. |
| t | 0x60c480 | 0x93a3e7 | Pair sequence from the 32-byte container at +0. |

The sequence writers at 0x2227510 and 0x5283960 advance the small
representation by 184 bytes, deriving the value pointer at +8.
Both start with an array length. The first calls 0x2bbdba0 and
0x2bbe3a0 for the direct and buffered value paths, the second
0x5a09b00 and 0x5a09530. Replay rechecks the original unplaced compiler
bodies in [the first sequence packet](../RE-002-i3929-l1map-rmp-sequences/),
[the second](../RE-002-node115-p19-l1map-rmp-encoders/) and
[the Reserve row packet](../RE-002-node115-part-vendored-crates-14-reserve-rmp/).
These existing 934-byte and 1,473-byte row writers support the interpretation
of the container. The identifier type and fixed-point meaning of the
unsigned word remain inferred.

## Rust comparison

[model.rs](model.rs) adapts the MIT Reserve rows from
[the trading state encoders](../RE-002-node115-trading-state-encoders/)
with the field choices and newtype annotations from the Reserve row packet.
The [paired iterator](../RE-009-node115-abci-rmp-pairs/iter.rs) models
the small representation by VecDeque and the large one by BTreeMap.
The public flag constructor accepts only a bool. Its byte representation
preserves the compare and subtract-with-borrow sequence of both children.
The historical source names and type declarations remain unproven.

The Rust probe stages private copies of rmp 0.8.14 and rmp-serde 1.3.0.
It exposes the fallible writer for type naming and outlines the published
marker conversion once per writer type. Rustc inlines the original
conversion into that boundary. The resulting marker helper must match
all 78 bytes at both 0x25eab50 and 0x57d0b20 without masks. The growth
and reserve helpers agree outside their own fields. The first instance's
map and array writers agree as well. This build gives 713 bytes for the
second instance's 735-byte map and array writers, 1,299 for the 1,184
and 1,201-byte string writers, 1,873 for the 658 and 405-byte integer
writers and 1,102 for the 2,120 and 2,336-byte sequence writers.
The eight map, array, string and integer targets are separately checked
against the [linked encoder archive](../RE-002-node115-rmp-encode-link/),
including all 66 of its operand bindings for those targets.

[bodies.bin](bodies.bin) is one unplaced compiler section. Each comparison
excludes only the actual three PC32 and eleven PLT32 four-byte fields
with addend -4. The three literal bytes are read independently from the
object data sections. The other eleven references are direct calls.
Replay checks every destination and reproduces all bytes under the
observed placements. This is conditional on those bindings. Both CIE
and call-frame programs agree. Neither FDE has a personality or exception
table. Of 30 FDEs with the target length, only this pair matches.
[census.json](census.json) preserves the individual comparisons, raw
differences, controls, sites, bindings and frame records.

## Controls and reproduction

- Rotating the key spellings to `p,t,u` produces the exact same 797
  instruction bytes. All three literal bindings fail on both targets.
- Storing a bool directly yields 791 bytes. A transparent unsigned
  newtype yields 800. Unmodified rmp marker inlining gives 753.
- All 1,594 single-byte target changes fail either the fixed-byte check
  or the independent destination check. Three synthetic Rust tests cover
  offsets, empty and singleton containers, omission, unsigned encoding,
  named and compact output, and 15 and 16 rows in a wrapped deque and tree.

From the repository root on Linux x86-64, use Rust 1.95.0, Python 3.12
and Capstone 5.0.7. [run.sh](run.sh) uses the locked offline dependencies
including chrono 0.4.38, serde 1.0.229 and tikv-jemallocator 0.6.0.
Both Cargo invocations use the vendored RE-002 workspace so an empty
Cargo home works offline. The original RE-010 lock remains pinned in
the census as the reference for both allocator package versions.
[build.sh](build.sh) records opt-level 3, overflow checks, 16 codegen
units and ThinLTO. Two fresh object builds must agree. Only the
independent tests execute. Module hashes in anonymous symbol names may
be renumbered consistently across directories. The Rust v0 crate
disambiguator for serde_core::ser may also change consistently across
the two writers and their collect_seq references. Their symbol paths,
body digests, relocation records and lock digests still have to match. All transient build data
stays in work/.

```sh
p=research/work-items/RE-009-node115-abci-reserves
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
bash "$p/run.sh" >work/reserves.log
# The recorded interpreter was 3.12.3. Check the local version line separately.
grep '^python 3\.12\.[0-9]* capstone 5\.0\.7$' work/reserves.log
diff -u <(grep -v '^python ' "$p/offline.log") <(grep -v '^python ' work/reserves.log)
python3 -B -m unittest discover -s tests -p test_abci_reserves_115.py -v
```

The reader's alias handling, transitive helper placement, authenticated
state round trip and whole-ELF equivalence remain open. Which byte
visitors in the native reserve reader assign `u`, `p` and `t`, and which
spellings are accepted as aliases?
