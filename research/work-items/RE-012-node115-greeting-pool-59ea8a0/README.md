# RE-012 #3927 | How does the snapshot reader transfer a five-word result across workers?

Node-runtime, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base dce6a79d39 plus the lane's [readers](../RE-012-node115-greeting-readers-4fc0160/)
and [Arc release](../RE-012-node115-replica-arc-5a8b8e0/). Static analysis only.
All ranges below are linked ELF virtual addresses with exclusive ends.

## Evidence

The [handoff](../RE-017-state-snapshot-handoff-115/) reported the scheduled
branch and five-word result. The earlier [LocalKey experiment](../RE-001-i11390-w13n39-localkey-atomic/)
retains a failed comparison and asks about Arc and optional buffer ownership.
This probe uses one borrowed Engine capture and returns an Arc followed by
an optional (Vec, u64) pair through rayon-core 1.12.1 ThreadPool::install.
The first field points to the 176-byte allocation modeled in [view.rs](view.rs).
The 40-byte result and the observed discriminants constrain layout. Exact
nested source types, names and original crate boundaries remain inferences.

The two calls at 0x4fc2450 and 0x4fc2577 enter 0x59ebeb0. Its null TLS
branch passes 0x64b7070 to the LocalKey path. The pointer at that address
relocates to 0x5a398a0. A non-null worker with a different registry takes
the cross-worker branch. The registry match takes the inline path.

| Complete target range | Caller | FDE | LSDA | Raw | Outside fields |
| --- | --- | --- | --- | ---: | ---: |
| 0x59ea8a0..0x59eaa4c | 0x59ec10a | 0x139fbe8 | 0x3e27b8 | 387/428 | 376/376 |
| 0x4f0d500..0x4f0d6a8 | 0x59ec0fa | 0x130a760 | 0x381bfc | 367/424 | 364/364 |
| 0x5a431b0..0x5a432af | 0x59eaa39 | 0x13a4510 | 0x3e5504 | 240/255 | 235/235 |

Both paths pass rsp+8 to 0x5bbfe20. The cross-worker path supplies
0x5669160 as callback at 0x59ea8ff, initializes rsp+24 to 2^63+1
and tests the latch at rsp+64 against 3. The LocalKey path calls [rsi]
at 0x4f0d518, branches to the access error on null, stores its latch
pointer at rsp+8 and initializes rsp+32 to the same sentinel. Its callback
is 0x56615f0. It waits via 0x64e6cc0 then copies 16+16+8 bytes to the
caller on success. The unwind paths call different job destructors.
The cross-worker destructor calls Arc::drop_slow via 0x64e5be0
(0x5a8b8e0) when the last strong count is released. The LocalKey job
destructor is still unmatched.

The two publication loops check bit 32 at registry+0x170, retrying
cmpxchg on failure when the bit is clear. At 0x59ea954 and 0x4f0d5a2
the high half of the low dword must be at least the low half. A smaller
value leads to the checked subtraction panic. For a nonzero low half the
code skips the wake call only when the halves differ and the pre-publish
XOR of the words at registry offsets 0 and 128 is below 2. The wait and
wake names derive from the compiled symbols. Concurrent behavior was
not exercised.

## Implementation and comparison

[build.sh](build.sh) builds a fresh independent probe with checked overflow,
four codegen units, PIC and ThinLTO. The linker is a no-op. Only object
files are analyzed. The dependencies use the repository's existing locks.
The encoder and mode initializer in the probe are opaque boundaries.
The selected three matches are dependency instantiations allocated here
to this reader. No first-party byte credit or gate change is requested.

[census.py](census.py) checks unique overlapping FDEs and direct callers.
It pairs each complete STT_FUNC with its own object relocations, checks all
33 target destinations, follows GOT slots, and compares the panic text and
Locations. For Rayon Locations it compares the path suffix after dropping
the build prefix and package version, plus both line and column. The
subtraction Location comes from a separate rayon-core object. Only the
four bytes per type 2, 4 or 9 relocation with addend -4 are excluded
from code equality. The target and object FDE records agree outside CIE,
initial PC and LSDA pointers. The personality slot is 0x64efa28.
All 52+56+20 LSDA bytes agree.

[bodies.bin](bodies.bin) concatenates the three object bodies in table
order. [census.json](census.json) keeps hashes, relocations, object code,
differences and the five remaining failed comparisons. Two fresh builds
agree. [offline.log](offline.log) records 1,107 rejected low-bit flips
(including all displacement bytes), six rejected length changes, and
two build controls. Hidden visibility makes the Arc slow release direct
and the destructor one byte shorter. A 48-byte result changes all three
extents. Neither control establishes a unique Rust source.

## Reproduce

From the repository root on Linux x86-64 with locked dependencies cached,
use fresh build directories. Add --write to the first census command to
regenerate the exports.

```sh
d=research/work-items/RE-012-node115-greeting-pool-59ea8a0
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
CARGO_TARGET_DIR="$PWD/work/ray12" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-002-node115-deps-wave-join-owners/Cargo.toml -p rayon-core
for i in a b hidden wider; do
    mode=$i
    case "$i" in a|b) mode=selected;; esac
    bash "$d/build.sh" "work/final14$i" "$mode"
done
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
python3 -B "$d/census.py" --builds work/final14a work/final14b --controls work/final14hidden work/final14wider
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_abci_snapshot_handoff115 tests.test_abci_greeting_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Of eight examined bodies zero are raw-equal, three are relocation-qualified
and five remain unmatched. The builder at 0x5444fa0 reaches 754 bytes with
350 raw differences including spills and cleanup. Its inline version inside
0x59ebeb0 yields 836/839 bytes. The SpinLatch callback yields 408/635,
the LockLatch callback 593/514 and its destructor 241/259. No TLS relaxation,
alignment or truncation is applied to these failures. Helper internals,
indirect targets at runtime, linked unwind and data placement, vtables and
whole-component ownership remain open. Next isolate why the inline worker
prepares rsp+0x78 for a payload cleanup at 0x5a50710 while the probe drops
the enclosing ArcInner at rsp+0x68.
