# RE-002 #11389. Two cleanup functions for traced Tokio jobs

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates, Tokio 1.53.1.

## Result

Both complete .text FDEs match byte for byte after placing five fields
apiece. [Compiler output](bodies.bin) holds the unplaced 94-byte section
once. [Placed bytes](placed.bin) hold both placements in the order below.
[Records](records.json) preserve the direct comparisons, fields,
dependencies and shifted-reference controls.

| Address | Raw agreement | Outside fields | Placed, zero masks |
| --- | ---: | ---: | ---: |
| 0x15bd8f0 | 74/94 | 74/74 | 94/94 |
| 0x15be640 | 74/94 | 74/74 | 94/94 |

The [earlier task probe](../RE-002-i11389-tokio-metrics-spawn/)
has the same unplaced section. The [project worker](../RE-001-node115-foundation-worker/)
emits this code for two distinct drop functions. They belong to the
spawn_inner and with_current closures. Both have identical references
within each compiler build. Thus each compiler body predicts both
placements without identifying which call reaches which copy.

## Evidence

[Rebuild](rebuild.py) obtains the subject sections from the ordinary
16-unit Rust 1.95.0 worker object. It compares the same pair from the
12-unit build and the linked O3 control. The [worker pipeline](../RE-002-node115-tokio-worker-drops/)
links the saved spawn and Arc release modules with LLVM 23.1.5
`llvm-link --only-needed` and applies `opt -passes='default<O3>'`.
The O3 output supplies the separate 371-byte instrumented monitor
cleanup. Neither prior placed bytes nor prior link destinations are used.

Zero both subject ranges and the [nine spawn functions](../RE-002-node115-tokio-spawn-placement/)
before prediction. Reject attempts to read them. The resolver follows
these disjoint witnesses in the authenticated image.

* At +22 the instrument destructor has five candidate FDEs.
  The newly built 371-byte monitor cleanup has one matching FDE,
  0x15bdbc0. Its +57 call field selects 0x15bc3f0. That function
  calls 0x14fb5f0 and reaches a matching span and inner pair at
  0x15bdf70 and 0x15bf410. A separate cleanup at 0x15ba4b0 also
  reaches both. This identifies the use of one previously unassigned
  [worker span family](../RE-001-node115-worker-span-cleanup/).
* At +47 and +76 use the Arc release slot 0x64dfe10. The 211-byte
  plain task probe matches a single FDE, 0x15bd620. Its indirect tail
  jump at field +116 and call at field +193 agree. The dynamic
  relocation resolves the slot to the 127-byte 0x15c33c0 function.
* At +84 use the verified _Unwind_Resume PLT entry. At +90 use the
  panic_in_cleanup GOT slot. Both references agree in the plain and
  instrument destructors. All ten placements use S + A - P.
  Each eight-byte reference shift, omitted field and literal-byte
  mutation fails. Only after prediction compare to the two target FDEs.

## Ordering control and limits

The two direct Rust builds put the 301-byte mangled drop name before
the 40-byte Span name and the 441-byte drop name after it. The
linked O3 control moves other functions across this boundary. The
original type names and original link order are unknown. This
observation supplies no placement input. The traced worker's two
caller fields and both sampler scheduler pairs remain unresolved.
The Arc body, unwind metadata, whole crate and node are outside the
two measured FDEs.

## Offline replay

Use the [worker build prerequisites](../RE-002-node115-tokio-spawn-worker/#offline-replay)
plus LLVM 23.1.5 llvm-link. Set `dir` to the P01 build with its
original locked dependencies. From the repository root

```sh
set -eu
here=research/work-items/RE-002-node115-tokio-cleanup-pair
(cd "$here" && sha256sum -c MANIFEST.sha256)
python3 -B "$here/rebuild.py" "$dir"
```

The [offline log](offline.log) records two fresh builds. No captured
binary or compiled probe was executed.
