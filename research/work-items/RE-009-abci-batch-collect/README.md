# RE-009 #3923 · Parallel collection in the two ABCI batch runners

Does the out-of-line operation reached from each runner implement Rayon's
exact-length collection of prepared groups? Static result for Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base dce6a79d39c7fea7c437df44c23e268ec8213fce. Two new vendored-crates
comparisons allocated to abci. No first-party bytes or gate changes.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3, repository
Python dependencies and rustc 1.95.0 (LLVM 22.1.2). No captured executable runs.
The probe is compiled only. Its preparation functions are external declarations.

```sh
d=research/work-items/RE-009-abci-batch-collect
rustfmt +1.95.0 --edition 2024 --check "$d/collect.rs"
python3 -Bu "$d/verify.py" >work/replay15
cmp work/replay15 "$d/offline.log"
python3 -B -m unittest tests.test_abci_batch_runner_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The build uses the existing batch-runner dependency recipe with a temporary
empty Cargo home, four jobs and `cargo +1.95.0 build -q --release --offline
--locked --target-dir <temp>/deps --manifest-path
src/node115-risk-spot-keyed-refresh/Cargo.toml`. Its locked vendored Rayon
1.10.0, rayon-core 1.12.1 and tikv-jemallocator build supply the dependencies.
The two independent compiles of collect.rs as run.rs use
`rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Awarnings
-Ccodegen-units=8 -Crelocation-model=pie --crate-type=staticlib -Csave-temps
-L dependency=<deps> --extern rayon=<rlib> --extern tikv_jemallocator=<rlib>
--out-dir <dir> <dir>/run.rs -Clto=thin`. See verify.py for path resolution.
Use `--write` only to regenerate the two comparison files. To register once
from the base with this packet present, run `bash "$d/register.sh"` and
`make catalogue`. The script stages the overlap-checked census delta and
routes those two rows to fp-abci.json.

## Evidence

The [runner packet](../RE-009-node115-abci-batch-runner/README.md)
left both calls open. Each row below uses original ELF virtual addresses,
a decoded E8 in a runner FDE, a complete collector FDE and a separate
compiler STT_FUNC. The last two columns follow native calls at collector
field +0x60 and driver field +0xaf.

| Runner | Call | Collector, end exclusive | Driver | Bridge |
| --- | --- | --- | --- | --- |
| 0x5486610 | 0x548666b | 0x564b5f0..0x564b737 | 0x5b5b8f0 | 0x5b38500 |
| 0x54864a0 | 0x5486507 | 0x564bab0..0x564bbf7 | 0x5b5bac0 | 0x5b3a2d0 |

A separate reverse search starts at the group wrappers from the
[placement packet](../RE-009-node115-abci-batch-placement/README.md).
It scans all 1194-byte bridge and 455-byte driver FDEs for decoded direct
calls. Each wrapper identifies one driver through a bridge. The first route
calls 0x5618890 at 0x5b38631 and then 0x564bc00 at 0x5618914. The second
calls 0x5618990 at 0x5b3a401 and then 0x564b740 at 0x5618a14. This cross-check
does not read a collector operand to locate its driver. The choice of
which route belongs to each runner is checked against the native calls.

The two compiled entries reach distinct collector symbols. Traversing their
object relocations reaches only prepare for collect and only prepare_second
for second. Each uses its own drive symbol. The entries model the ordering
of the two runner paths. The callback names are inferred and interchangeable
without the caller context. The full scan of 327-byte FDEs returns exactly
these two addresses. Both unplaced bodies have identical text. Each native
extent appears once and the two correspond to one shared algorithm.
See [census.json](census.json) for raw call bytes, frame records, operand
destinations, body hashes and raw difference offsets, [bodies.bin](bodies.bin)
for the two compiler outputs and [offline.log](offline.log) for the replay.

At +0x14 the collector reads the old length from +16. It reserves if the
requested count exceeds spare capacity. The slow path passes alignment 8
and size 32 to 0x5963a10. The fast path uses old length times 32 plus the
data pointer. It copies a 32-byte iterator, calls the driver, checks the
returned write count and commits the new length only on equality. The
checked subtraction and capacity assertion bind to consumer.rs at 18:17
and 18:9. The write-count diagnostic binds to collect/mod.rs at 100:5.
The assertion string and encoded format template agree byte for byte.
The Location checks normalize the directory and Rayon version prefix
only and require identical file suffix, line and column.

## Implementation and comparison

The independently authored adapter forwards opt_len and keeps the mapped
iterator driver out of line. This models a compilation boundary. The two
group types carry a borrowed reference and an owned vector. Their 112- and
144-byte element layouts follow the runner probe. String arrays model
ownership and stride only. The collector itself establishes the 32-byte
outer element stride and cannot identify these inner payloads.

Each build yields 275/327 raw bytes equal per body, 263/263 equal outside
16 four-byte object fields with addend -4. The combined result is 550/654
raw, 526/526 outside fields, two relocation-qualified, zero raw-equal,
zero unmatched among these two collectors. Only PC32 data, PLT32 calls
and GOTPCREL operands at the recorded offsets are masked. Decoding the
native operands and checking their roles, slots and destinations permits
a separate placement check of all 654 bytes. This uses observed addresses
and provides no independent link-layout prediction. Both FDE comparisons
are equal after binding rust_eh_personality to 0x5cad7b0. The LSDA bytes
agree exactly. No vtable operand appears in these extents.

Every single-byte low-bit mutation fails placement. Only masked mutations
survive the text test. Substituting the other driver's displacement also
survives that test and fails placement. Widening the output reference to
a slice changes the stride to 40 and both extents to 328 bytes. Forcing
drive inline gives 389 bytes each. Neither control qualifies.

## Results and limitations

The reserve helper also qualifies at 142 bytes and is already registered.
There is no additional credit for that comparison. Probe drivers are 70
bytes against 455 each. The two cleanup boundaries at 0x563b460 and
0x5b6d220 produce 86 vs 172 and 41 vs 116 bytes respectively. The former
is shared across unwind sites and LLVM can reuse one drop symbol for
both closures. Both cleanup targets already have independent comparisons.
Allocation, formatting, panic and resume bindings do not close those
implementations. Complete iterator and callback semantics, original build
partitioning, indirect dependencies, whole-ELF layout and component identity
remain open. Next compare the two drivers with the vector drain and the
32-byte group cleanup loop inlined through the bridge call.
