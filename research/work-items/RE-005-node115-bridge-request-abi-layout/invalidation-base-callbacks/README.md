# RE-005 #3917 Bridge invalidation unwind base providers

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ff75b3057bd9a82ee95413467c1af7b34308375a. Static ELF VAs.

## Reproduce

Run at repository root with assertions enabled, default linker, Rust 1.95.0
and the locked offline MIT RE-009 fold harness with its vendored dependencies.
Only the reconstruction is compiled. Neither ELF is executed.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-base-callbacks
bash "$d/run.sh" >work/base-replay.log
cmp "$d/offline.log" work/base-replay.log
sha256sum -c "$d/MANIFEST.sha256"
~~~

Recorded using BUILDS=work/bridge-eh.IJ0ZrX from a fresh run of
invalidation-personality-link/run.sh. Unset BUILDS for two fresh Cargo
builds. A preliminary reuse of old work/bridge-eh.m3gdPA failed the
parent CIE check (missing DW.ref section in a codegen unit). It is
excluded. The log includes input hashes, tool versions and parent replay.

## Evidence

Change types: non-ui
Test results: Two builds. Both resolve two tables. Adjacent table selection and exchanged base providers fail comparison.
Proof of change: The parent CIE replay left 13 personality fields open. The callback tables independently account for PC32 fields +187 and +226.
Runtime logs: [Raw target, object, dynamic writers, FDE matches and controls](offline.log).

Follow the message caller 0x3da7c40 and fold 0x3d3a240 through their
CIE to 0x5cad7b0. For each object ABS64 entry, compare the associated
12-byte callback across same-size target FDEs using GOTPCREL placement
from the GLOB_DAT import name. The indirect tail jumps select
_Unwind_GetTextRelBase or _Unwind_GetDataRelBase. Each yields two hits.
Searching RELATIVE triples against these sets and the file image gives
one table per provider without consulting handler displacements.

| Provider | Table | +24 | +32 and +40 |
| --- | --- | --- | --- |
| Text | 0x64c3a88 | 0x5c824f0 | 0x5c81930 |
| Data | 0x64c3ab8 | 0x5c82500 | 0x5c81940 |

## Implementation and limits

96/96 raw table bytes including zero pointer storage, six corresponding
dynamic writes. Four distinct callback FDEs total 36/48 raw and 48/48
placed, no masks. The object names suggest a once shim and a repeated
closure. Identical code within each pair leaves role attribution dependent
on slot order. No claim about external library internals, live unwinds,
original build provenance or whole bridge identity. Shared Rust dependency
evidence only. Retain current registrations and gates. Next resolve the
remaining handler fields including the four dispatch bases.
