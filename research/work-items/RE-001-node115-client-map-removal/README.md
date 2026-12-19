# RE-001 #3929 | Removing a failed gossip connection

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference registry and source tree `669267a1a02baa116c3a37032a81c2fa3d4839db`.
Coordinates are ELF VAs, ends exclusive. Static only.

The [connection updates](../RE-012-node115-gossip-connection-updates/) and
[replica subscriber](../RE-012-node115-gossip-replica-subscribers/) callbacks
converge on one foundation function. Calls at 0x5a63e59 and 0x5a6f59a from
0x5a63100 and 0x5a6e1e0 select 0x4ddc860..0x4ddcae0. These are its only
direct callers in the FDE scan. The existing
[L1Map::remove](../../../src/node115-base/src/l1_map.rs) instantiated on
a u64 key and the [client layout](../RE-001-node115-client-value-drops/)
reproduces all 596 fixed bytes. This supports adding one foundation member
to the bounded review. Both callers remain open.

## Evidence

The high-bit-only leading word selects the large representation. The
tree path calls 0x51d6870 on +8, reads the length at +24, then reaches
the demotion test even on a miss. Removal walks eight-byte unsigned
keys, calls 0x4d30420 and can shrink the root. The small path calls
0x57fbe10. A miss returns immediately. A hit removes a 176-byte row
and calls 0x580ef70 to shift the shorter side of the ring. The returned
168-byte value uses its leading capacity niche for None.

Only the large tag with remaining length below 32 enters conversion.
The function clears the old tree descriptor, calls 0x5b92c40 to collect
the iterator, drops the old representation through 0x524c6b0 and writes
the compact descriptor. The cleanup call at +621 goes to 0x4df68c0.
The [Rust probe](map.rs) retains both forms of removal and the iterator
consumers. The selected six-unit ThinLTO build uses an LLVM inlining
threshold of 225. The default threshold gives 776 bytes instead of 640.
These settings are experimental. This evidence does not recover the
source names, all value fields or production compiler flags.

[Members](members.tsv) and [records](records.json) cover 13 disjoint
complete FDEs from one build. One raw match and 12 relocation-qualified
comparisons account for 7,751 bytes, 7,222 raw equal and all 7,183
fixed bytes equal. Five were absent from the reference registry, at
0x4ddc860, 0x51d6870, 0x5b92c40, 0x4df68c0 and 0x4c324b0.
The last four are alloc or drop glue. The replays require whole
STT_FUNC sections and preserve both sides, the default negative,
destination vectors, raw callers, data records and unwind comparisons.

* Only 142 zero four-byte PC32, PLT32 and GOTPCREL fields with addend
  -4 are excluded. Every ordered target and instruction form is checked.
  The verifier checks RELATIVE slots and memcpy/memmove GLOB_DAT symbols,
  five assertion strings and six Locations with complete rustc paths.
  Each low-bit mutation, truncation and extension is rejected. All 432
  LSDA bytes agree. Outside pointer fields the leaf removal FDE has
  four extra trailing zero bytes and a changed length in the object.
* Two search and two shift bodies have identical reference vectors.
  The calls from 0x4ddc860 select 0x57fbe10 and 0x580ef70. The 278-byte
  cleanup twins instead select different second-sender and tail pairs.
  Replay follows the local symbols in the leaf object separately.
* **Initial linkage control.** The 225 probe emits the same promoted Value
  drop symbol for the top-level cleanup and the inner removal and
  conversion cleanups. Node #115 splits those calls between 0x4df68c0
  (278 bytes) and 0x51c3c40 (470 bytes, compared in the parent packet).
  The per-function destination checks preserve this conflict. No single
  placement resolves that symbol both ways. Bulk steal, allocator and
  reserve helpers, dynamic dispatch, CIE and personality identity also
  remain open. No registry or gate edit.

## Eight-component inventory

[offline.log](offline.log) first measures the isolated effect on the
[10,318-row baseline](../RE-001-node115-consensus-read-drop/review.tsv).
Hold the six generic cleanup intervals in the client-value packet and
four more in this packet. Each new pair has just one observed direct
caller, either the removal cleanup or the leaf cleanup. The replicated
helpers agree with the sender and tail shapes. Their assignment to
first-party consensus is unresolved.

[refresh.log](refresh.log) supersedes that intermediate count for the
reference registry. [Changes](changes.tsv) records the 34 additions,
ten holds and one newly compared interval. Replay materializes the full
list as review.tsv and per-site evidence as edges.jsonl under work/.
It rechecks 10,110 selected registry comparisons, including the held
ones and the 0x141b1ff suffix inside the existing 0x141b1e0 interval.
It keeps eight previously documented reader reassignments. All 33
additional registry intervals have incoming references, three have
RELATIVE slots and six have Location records. Foundation 0x2c7fa40
moves from open to compared. The additional packet comparison is
0x4ddc860. Packet-only shared helpers get separate boundary counts.

| Proposed review scope | Members | Raw | Relocation | Unequal extent | Placed | Open |
|---|---:|---:|---:|---:|---:|---:|
| Foundation | 6,057 | 256 | 5,675 | 11 | 0 | 115 |
| Serialization | 192 | 103 | 89 | 0 | 0 | 0 |
| Storage | 125 | 39 | 86 | 0 | 0 | 0 |
| Transport | 245 | 91 | 144 | 5 | 0 | 5 |
| Node runtime | 791 | 169 | 582 | 3 | 1 | 36 |
| Consensus | 721 | 170 | 515 | 1 | 0 | 35 |
| ABCI | 2,166 | 513 | 1,634 | 3 | 1 | 15 |
| Constants | 45 | 38 | 7 | 0 | 0 | 0 |
| Total | 10,342 | 1,379 | 8,732 | 23 | 2 | 206 |

The 7,011,348 reviewed bytes form 8,913 families when grouping on
normalized code and scanner references. Each emitted interval counts
once. No family mask is used for byte comparison. The inherited
registry classifications do not certify linked identity or every
callee. There are 1,457 distinct remaining unregistered destinations
under this boundary rule, 10,694 unresolved branch sites and 6,796
indirect sites. The graph includes candidate table edges and does
not prove complete function-pointer or vtable coverage. None of these
review sizes establishes a full total_function_windows denominator.

## Replay

At repository root, use Linux x86-64, rustc and Cargo 1.95.0,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Use a checkout with
the reference commit and the history required by the eight-way graph.
The locked offline builds reuse Tokio 1.53.1 and tikv-jemallocator
0.6.0. No captured code or compiled probe runs.

```sh
set -eu -o pipefail
q=research/work-items/RE-001-node115-client-map-removal
prev=research/work-items/RE-001-node115-client-value-drops
base=669267a1a02baa116c3a37032a81c2fa3d4839db
mkdir -p work/map-index
git archive "$base" research/byte-windows.json research/byte-windows | tar -x -C work/map-index
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
for x in a b; do
    d=work/counter-$x
    bash "$prev/build.sh" "$d/values" "$d/deps"
    bash "$q/build.sh" "$d/mapcheck" "$d/deps" "$d/values"
    python3 -B "$q/compare_removal.py" "$d/mapcheck" >"$d/mapcheck/run.log"
    diff -u "$q/offline.log" "$d/mapcheck/run.log"
    python3 -B "$q/refresh.py" work/map-index research/work-items/RE-001-node115-consensus-read-drop/review.tsv "$d/current" >"$d/current.log"
    diff -u "$q/refresh.log" "$d/current.log"
    cmp "$q/changes.tsv" "$d/current/changes.tsv"
done
for file in review.tsv edges.jsonl; do cmp work/counter-{a,b}/current/"$file"; done
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 python3 -B -m pytest -q tests/test_{foundation_l1_map_byte_matches,gossip_rpc_connections_local_state,gossip_rpc_request,node_runtime_high_rpc_reply}_115.py
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to the removal comparison to regenerate the local
records and member table.

## One linked placement for the cleanup split

The six-unit 225 build above is the negative control for the call graph.
In [the second build](build_split.sh) retain the same probe plus get,
get_mut, len, entry and insert, with LLVM inline threshold 226. These
operations change the codegen partition. The threshold and operations
are experimental inputs. They do not establish production flags or the
identities of additional node functions.

At 0x4ddc860 +621 the outer cleanup now calls a distinct 278-byte
Value release at 0x4df68c0. The tree and iterator sites at 0x51d6870
+425 and 0x5b92c40 +465 both reach the same 470-byte 0x51c3c40.
The 278-byte leaf cleanup at 0x4c324b0 reaches another sender and tail
pair. All three pairs have separate placements in one linked probe.

| Node #115 | Probe VA | Sender cleanup | Tail cleanup |
|---|---|---|---|
| 0x4df68c0 | 0x314c0 | 0x4de74b0 | 0x4dfe2f0 |
| 0x51c3c40 | 0x32170 | 0x51af5c0 | 0x51c87d0 |
| 0x4c324b0 | 0x2be00 | 0x4c29a20 | 0x4c35270 |

[Replay](compare_split.py) starts at the linked L1Map removal symbol
and follows 67 internal direct calls to 31 distinct placements. Repeated
local names resolve in the referring object. Four binary-search symbols
share one section and linked VA 0x2ef90, counted once at 0x57fbe10.
Each individual internal redirect fails against the recovered placement,
including substitutions of equal-length cleanups. The same object,
target, mutation and boundary checks apply as above. The iterator
conversion, iterator drop and leaf removal object FDEs have four extra
trailing zero bytes and changed lengths. All 800 LSDA bytes agree.

Capstone consumes every byte of each node and linked probe interval.
Of the 82 direct external transfers, 67 stay within this set. The
remaining 15 target the unwind resume PLT entry in the node. The probe
includes both bulk steals, both dying_next instances and the reserve
and finish_grow paths. The latter two are in cold text sections.
The navigate.rs Location references carry a +97 object addend,
checked before comparing the complete path. The Tokio block.rs
checks preserve both paths and require the same suffix, line and
column as in the client-value packet. The build and target path
prefixes and lengths differ.

[Records](split.json) include full object, linked and node bytes,
extents, symbols, aliases, ordered operands and the internal mapping.
[Output](split.log) covers 14,905 bytes with 13,890 raw object matches,
13,900 raw linked matches and all 13,801 fixed bytes equal on both
comparisons. Only the 276 original four-byte relocation operands are
excluded. One whole function is raw equal. The other 209 operands
outside the internal graph retain per-function destination checks.
Their full linked identities, indirect calls, allocator, unwind
personality and whole-image layout remain open. There are 13
intervals from this packet, ten from client-value, three from
client-arc and five additional dependency comparisons at 0x4c91c20,
0x4c9ba10, 0x5255090, 0x5963650 and 0x5963a10. This adds no
intervals to the review and does not assign the generic helpers to a
first-party component.

After the builds above, run the following from repository root.

```sh
set -eu
q=research/work-items/RE-001-node115-client-map-removal
for x in a b; do
    d=work/counter-$x
    bash "$q/build_split.sh" "$d/split" "$d/deps" "$d/values"
    python3 -B "$q/compare_split.py" "$d/split" >"$d/split/run.log"
    diff -u "$q/split.log" "$d/split/run.log"
done
```

Append `--write` to the split comparison command to regenerate split.json.
The two runs check selected code and graph records. No shared object
is loaded or executed.
