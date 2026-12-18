# RE-001 #3929 · Pretty JSON for the hvs map with no possible key

Registration excludes 0x45f6db0. The existing
exact-copies-differing-callees shard already covers these bytes
on main at c6f0aa41fc. The independent probe results remain below
for comparison. This packet adds 1 window.

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9acb202e98. Two complete .text FDEs with empty attribution
in RE-001-node115-fde-residual-ledger-s3. Both are vendored-crates
under foundation, following their registered serialize_entry callers.
No gate change. Only the two sequence writers are counted.

## Observations

ELF VAs, exclusive ends. census.json checks the following two call chains,
including the key references and the panic text. frames.txt records
the direct calls and the object and node CFA programs.

| Outer FDE | hvs entry call | Entry FDE | Sequence call | Sequence FDE | Tree step |
|---|---|---|---|---|---|
| 0x367afe0..0x367b21d | 0x367b074 | 0x464bb50..0x464bcaa | 0x464bc5b | 0x45f6db0..0x45f70d0 | 0x37cd3f0 |
| 0x367a7b0..0x367a9ed | 0x367a844 | 0x4650460..0x46505a6 | 0x4650557 | 0x46169b0..0x4616ca1 | 0x37c9b00 |

Both outer records load three-byte keys vks at 0x79d31d and hvs at
0x79d320. The second field follows an add of 32 to rbx. The entry
writers in RE-002-i3929-wave20-serde-peer-relocations pass two ring
slices with tag 2 or the tree iterator. At 0x464bc04..0x464bc1c the
index scales by three then four. At 0x465050e..0x4650537 the pointer
stays fixed and the iterator uses counts. The first sequence advances
by 12 at 0x45f6eab, the other decrements a count. Both can emit an
empty array. The nonempty path calls 0x46f4260 then reaches ud2.

The tree steps both call 0x34affe0, at 0x37cd516 and 0x37c9bfe.
It loads the 71 bytes at 0x797d20 naming hard_quorum_policy::NoVoter
as uninhabited. This connects both JSON paths to the hard voter model
in RE-011-node115-bridge-identity-batch-22. The two-field ValueState
interpretation agrees with RE-008-alt-vote-trackers. Which tracker
uses each instance remains unknown. A 12-byte value could represent
time. Its semantics cannot be recovered from an empty sequence.

## Implementation and comparison

The MIT iterator model comes from RE-001-node115-nested-map-pretty.
Use an empty enum as key and [u32; 3] or () as layout witnesses.
The matching method is serde_core 1.0.229 Serializer::collect_seq with
serde_json 1.0.154 PrettyFormatter. bodies.bin and bodies.json keep
compiler output, offsets, symbols, hashes and object relocations.

| Start | Bytes | Equal raw bytes | Equal outside RELA | Fields |
|---|---:|---:|---:|---:|
| 0x45f6db0 | 800 | 737 | 736/736 | 16 |
| 0x46169b0 | 753 | 690 | 689/689 | 16 |

The earlier RE-002-node115-json-l1map-pair-seq offline.log reports
no compiled body for 0x45f6db0. The empty key resolves that gap.
Two locked builds agree. Neither function is raw equal. Mask only
four-byte PC32, PLT32 and GOTPCREL operands with addend -4. Check
each decoded destination. The object and target literals agree on
newline, comma-newline and opening bracket. Verify the source Location
for serde_json/src/ser.rs at 1979:9, relative overflow panic slot
and memcpy GLOB_DAT. Both frames agree with no LSDA. The compiler
emits 892 bytes with key and value reversed for the 12-byte pair.
Rust tests cover both empty map representations and both strides.
Entry mutation and shortened FDE controls fail. A bit flip per
operand survives masking but changes the decoded destination.

The 142-byte reserve, 106-byte extend_from_slice and 302-byte
begin_array_value helpers match outside their own fields. The
5-byte tree_next jump in each object is followed for attribution.
Both tree steps have the expected node offsets, 140/142 and 8/10,
but local extents of 178 and 156 differ from 316 and 276. The second
target already has a comparison in bridge batch 22.

A separate compiler check in trees.py reuses the MIT bridge batch 22
quorum probe and lock in a fresh scratch directory. Substitute a
12-byte [u32; 3] newtype for its 72-byte signature value. Compiling
the probe crate with five codegen units reproduces both tree steps.
The original eight-unit setting with that substitution yielded 178
and 156 bytes. Five is a probe setting. Original flags are unknown.
trees.txt preserves the full object sections and observed destinations.
0x37cd3f0 agrees on 292/292 bytes outside six fields and 0x37c9b00
on 252/252 outside six fields. Both unwind programs agree. Removing
the first relocation fails each comparison. These results support
the key attribution. Neither tree step is registered here.
The deeper steps 0x35c1da0 and 0x35c1cf0 are address checks only.
Transitive references,
application types and final placement remain open. Next trace
callers of 0x367afe0 to identify the 12-byte value.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12 and GNU
c++filt. RE-002-node115-json-l1map-pair-seq supplies the MIT object
reader and build driver. Rust 1.95.0 uses ThinLTO, opt-level 3, 16
codegen units, checked arithmetic, saved temporaries and v0 symbols.
Only independent probe tests execute. Target analysis is static.

```sh
p=research/work-items/RE-001-node115-empty-key-pretty
d=$(mktemp -d work/empty-key.XXXXXX)
export CARGO_BUILD_JOBS=2
CARGO_TARGET_DIR="$PWD/$d/test" cargo +1.95.0 test --locked --offline --manifest-path "$p/probe/Cargo.toml"
for run in a b; do
  python3 "$p/trees.py" "$(mktemp -d work/quorum.XXXXXX)" | diff -u "$p/trees.txt" -
  python3 "$p/census.py" --build "$d/$run"
  python3 "$p/frames.py" "$d/$run" | diff -u "$p/frames.txt" -
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

For initial generation add --write to the first census command,
run register.py --register and regenerate with make catalogue.
