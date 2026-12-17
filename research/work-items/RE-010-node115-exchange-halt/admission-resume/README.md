# RE-010 #3920 · Which account and set does delegated resume affect?

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c13e9a10dc6294c6be9f8bcfbf4e509ea548db32.
src/node115-hip3-disabled-record/comparison/admission_resume.rs joins
the permission and resume projections. Previously the first stopped
at the handoff and the second received a fixture address.

## Reproduce

At repository root with cached parent inputs and two unused work names.
Only independent repository Rust runs. Python assertions required.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/admission-resume
for i in A B; do
  python3 -B "$q/check.py" resume-join02$i >work/join02$i.log || exit 1
  cmp "$q/offline.log" work/join02$i.log || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-hip3-disabled-record/Cargo.toml
~~~

## Evidence

The [offline log](offline.log) includes versions, flags, case and source
digests, target FDE bytes and visited blocks. Text file offsets equal
VA minus 0x1000. The static interpreter reuses [resolver inputs](../resume-resolve/)
and [permission layouts](../admission-membership/). It enters dispatcher
0x2c47660..0x2c4d2e9 once per action with stack +0x2bc poisoned. On
admission, execution continues through 0x2c48f3c without a register
reset. The call at 0x2c48f6e resolves the full name again. Flag zero
branches at 0x2c48f95 to the guard at 0x2c4aa37 and success allows
0x2c4aa56 to call the resume check. The 20 bytes and selector are read
at the actual stake call boundary 0x2c59480. The removal callback maps
its actual set pointer and key to one of 24 membership bits.

## Implementation and comparison

Each 50-byte record holds early refusal u16, stake selector and address,
outer byte and nested error u16, then two rows of 12 membership bits.
Unreached or irrelevant fields are zero. Cases use four names including
duplicate metadata, two colons and 100 bytes, both permission layouts,
owner and delegated paths, disabled and denied cases, four deployers
and three stake replies. PDI zero in row one is a synthetic inconsistency
to distinguish numeric selection from the schema position.

Both builds match 768/768. Of 336 admitted, 48 bypass stake for zero,
96 pass stake and 192 forward a refusal without removal. The other 432
stop at 0x2c483eb. Substituting the caller changes 144 observations.
Changing selector 4 to 3 affects 288. Inverting 0x2c4aa46 affects 336.

Stable schema and completed Once assumed. Stake economics, destructor,
external memory operations and removal internals are hooks. No inference
about unspecified error bytes or early cleanup. No whole dispatcher
comparison, masks, new registration or gate. Next follow removal through
the actual B-tree and verify both rows after rebalancing.
