# RE-010 #3920 · Project the asset from a validated row and asset pair

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 637448244ec91ae03d963a90d14a551e342ac195. Independent comparison
fragment src/node115-hip3-disabled-record/comparison/resume_pair.rs.

## Reproduce

From repository root with fresh work names and parent offline dependencies.
Only rebuilt Rust runs. The log includes versions, flags and source digests.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/resume-pair
for i in A B; do
  python3 -B "$q/check.py" resume-pair-$i >work/pair-$i.log || exit 1
  cmp "$q/offline.log" work/pair-$i.log || exit 1
  for f in resolver.json resolver.hex; do cmp "$q/$f" "work/resume-pair-$i/$f" || exit 1; done
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-hip3-disabled-record/Cargo.toml
~~~

## Evidence

The [parent](../resume-payload/) replay retains the 425-byte candidate
and static oracle. In [offline.log](offline.log) the caller at ELF VA
0x2c48f6e reaches [0x2c4faf0,0x2c4fcc3), file offset VA minus 0x1000.
The two success checks on 0x1a2 precede the numeric result at +8.
The shared error path forwards the lookup failure. A pair intermediate
and an admitted-first length test reproduce the stack slots and branch
layout. A second char search in the harness keeps next_match out of line.
These are code generation choices. Inactive enum bytes carry no meaning.

## Implementation and comparison

Propose [resolver.json](resolver.json) and [compiler hex](resolver.hex)
as one first-party window. Two identical builds, 455/467 raw, 467/467
placed, no masks. Subtract field VA plus four from each binding.
The direct PLT32 call binds rust-core 0x43cd290. The two GOTPCREL
calls bind slots 0x64e6a68 and 0x64e69b8, verified relative relocations
to 0x446af70 and 0x421a8b0. See [row](../resume-owner/) and
[metadata](../resume-bytes/) comparisons. The local searcher is 518
versus 754 bytes and is excluded. Each call and three instruction
mutations break equality. All 848 projected caller records agree.
A strict bound and last-colon substitution each fail. Three crate
tests passed. Allocation, comparison, stake and removal retain parent
hooks. No gate requested. Next compare the row projection at 0x2c66560.
