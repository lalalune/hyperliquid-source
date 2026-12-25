# RE-009 #3910 · The two Entry calls in a single typed build

Target `artifacts/node/115/hl-node`, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. The [first placement](../README.md) left two operands dependent
on the ordering of 349-byte tracker stand-ins. This follow-up replaces
those stand-ins with [the reconstructed scan](../../RE-009-i3910-table-entry-count/count.rs)
and checks the calls as part of one ThinLTO link.

**All 79 writer fields are now placed in this model.** The two remaining
fields follow from the offsets of the actual linked 1,438-byte tracker
specializations in a pair of matching FDEs. The comparison uses a common
translation of each linked pair. This is a checkable local layout model.
The original Rust type names, final whole-program link and global code
layout are unknown. These two writers already have registered windows.

| Function | Sample VA | #115 VA | Raw equal | Outside fields | Placed writer |
|---|---:|---:|---:|---:|---:|
| Height writer | 0x219c0 | 0x57c49f0 | 1,723 | 1,684 | 1,840/1,840 |
| Place writer | 0x220f0 | 0x57c5120 | 1,845 | 1,807 | 1,967/1,967 |
| Place Entry | 0x24e50 | 0x51eb7f0 | 1,279 | 1,274/1,274 | — |
| Height Entry | 0x253f0 | 0x51ebd90 | 1,279 | 1,274/1,274 | — |
| Prefix, both types | 0x26900 | 0x57c4710 | 300 | 285/285 | — |
| Seek key, both types | 0x26a60 | 0x57c4870 | 105 | 101/101 | — |

## Source and linkage

[compose.py](compose.py) joins existing MIT probes in scratch. The
[writer source](../../RE-009-i3910-storage-dec24-row-writes/harness/row/src/put.rs)
keeps its serializer and fallback choices. The generic table now carries
the value type V in its existing zero-size phantom field. Both value types
use the same Rust scan and iterator key methods. There is no artificial
value-size test. The additional iterator user preserves the destructor.
The upstream table library supplies the clock and startup stand-ins.
The Rust RocksDB 0.21.0 wrapper uses the existing header-only FFI projection
and [locked dependency subset](../../RE-009-i3910-open-pair/deps.lock).
We still use the row probe's log stand-in, serializer dependencies, allocator
shim and unresolvable external symbols. The build exists for comparison
only. It never runs.

[check_joint.py](check_joint.py) follows the actual writer PLT32 symbols,
checks the linked calls in the sample, then follows each Entry to the
two shared helpers. The typed helper names share STT_FUNC sections and
linked VAs in the sample. The Entry names occupy separate addresses.
The two writer objects and both tracker objects match the full
`bodies.bin` and `rebuilt.bin` source slices of the original probes.

1. The disjoint archive forwarder provides both writer anchors. Their
   relative spacing equals the independent link's 0x730.
2. Outside the writer ranges, eight #115 FDEs have length 1,438. For
   either tracker, only two match every non-RELA byte, CFI program and
   full 76-byte LSDA. The compiler produced two separate bodies at a
   distance of 0x5a0, exactly the same distance as those two candidates.
   Intersecting the sets of `target - linked` for both symbols leaves
   **one** offset, 0x51c69a0 in this run. No assignment from either
   target writer is used. Reversing the pair or introducing a one-byte
   skew violates that constraint.
3. The 345-byte prefix has two eligible FDEs among 188. The 121-byte key
   has two among 1,590. The same calculation with the independently linked
   0x160 separation eliminates 0x3d47ec0 and 0x3d48680. Both disjoint
   #115 Entry bodies reach the resulting prefix and key, and the key
   calls the prefix. The four helper FDEs have matching CFI programs and
   complete LSDAs. This checks the helpers outside 102 compiler fields
   and the stated call edges. Other helper operands retain their own
   evidence and limits.
4. [joint.json](joint.json) is saved before any comparison against writer
   bytes or prior binding records. It predicts height +0x1ac as
   `f0 71 a2 ff` and place +0x191 as `3b 65 a2 ff`. The checker uses
   only the other 77 bindings from [the first run](../prediction.json)
   and checks symbol roles, relocation kinds and addends again. It computes
   the displacements and compares all writer bytes and both exception
   programs. [verified.json](verified.json) records the result.

Reversing writer and extra-user declarations gives identical assignments.
Erasing V keeps both writer bodies exact but collapses the two link
destinations. Raising the real slow-scan threshold from 5,000 to 5,001
changes both trackers at +0x2ae and leaves zero matching FDEs. Switching
the two Entry calls disagrees at two bytes of each four-byte field.

The uniqueness statement depends on preserving a common translation within
each pair. The tracker code alone still admits a permutation. These runs
do not prove the compiler input was unique or establish helper, RocksDB,
database persistence or Storage-wide identity. The target binding of DB write comes
from the existing disjoint window. The additional test below reproduces
that helper in the same build.

## Joint DB write comparison

[submit.sh](submit.sh) repeats the same source with 15 final codegen units.
The table library continues to use 16. Both the normal and reversed builds
keep the two writer digests, the 1,438-byte Entry digests and the shared
key-helper matches. The 15-unit build also has both writers calling one
373-byte DBCommon::write. [submit.py](submit.py) follows these two calls in
the linked sample. It determines the destination from the disjoint block
call at 0x5828e9a. The 16-unit build from the table above has a 370-byte
write function that matches the sibling 0x2a0e680 outside all 18 fields.
That sibling and the two builds' identical ordered symbol/type/addend
lists supply the 18 displacements in the 373-byte version. This follows
the [existing batch proof](../../RE-009-i3910-archive-forward/README.md)
using the same joint source as the writers. It also checks the panic
message and source coordinates. The registry and local RocksDB source
path strings differ.

The result at 0x58287c0 is 318 raw-equal, 301/301 outside fields and
373/373 placed. Its 80-byte FDE and 28-byte LSDA match by placement
backward from the neighbouring block writer. All 18 one-byte destination
shifts fail comparison. The 8-unit control retains both writer objects
and the matching DB body but shortens both Entry bodies to 1,357 bytes.
The 16-unit control retains the Entry matches but yields the 370-byte
DB body. The choice of 15 is empirical. The exploratory sweep covered
1, 2, 4, 8 through 16 and 32 final units. It does not recover a production
compiler setting. [submit.json](submit.json) records the additional
predictions and [submit.log](submit.log) records these reruns.

## Replay

Linux x86-64, rustc 1.95.0, GNU binutils, Python 3.12, pyelftools 0.33,
Capstone 5.0.7, libclang, the dependencies of the [parent](../README.md)
and a cached offline Cargo registry for the locked RocksDB and bindgen
dependencies. Use a fresh directory from the repository root.

```sh
set -euo pipefail
p=research/work-items/RE-009-i3910-writer-match/joint
(cd "$p" && sha256sum -c MANIFEST.sha256)
d=work/freshjoint
bash "$p/run.sh" "$d"
cmp "$p/verified.json" "$d/verified.json"
bash "$p/submit.sh" "$d"
```

[offline.log](offline.log) records the four builds and comparison. Absolute
sample addresses can vary by linker. The comparison uses relative positions
within each pair. The predicted displacements and placed digests
are invariant to uniform translation of those pairs.
