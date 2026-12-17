# RE-007 #3920 · Destination limits on the upper submit paths

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `eaaf1086bd`. Does the upper limit check have the same relocation
bindings in both submit layouts?

## Evidence

Change types: non-ui

Proof of change: The [candidate comparison](../RE-007-node115-whole-dex-registry-proof/)
left 0x54f3710..0x54f397e unregistered. Rebuilding the independently
authored [MIT Rust probe](../RE-007-node115-dex-registry-limits/probe/)
qualifies this one 622-byte FDE. The registry reuses its unmodified
object excerpt. The verifier compares two fresh builds directly with the
upper target, then checks the shared excerpt. 540 bytes agree raw and
all 526 outside the 24 four-byte RELA fields agree. Zero raw-equal bodies.
The [new records](records.json) retain the upper differences and bindings.

Test results: [Offline replay](offline.log) on Linux x86-64 includes four
probe and 51 component tests, the two clean release builds, 622 single-byte
corruptions and seven controls per caller. Before registration, --prepare
requires no overlapping window. Normal replay requires exactly one.

Runtime logs: [offline.log](offline.log) records the commands, digest,
tool versions, call sites and destinations. From the repository root run

```sh
p=research/work-items/RE-007-i3920-dex-registry-upper-limits
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-007-node115-dex-registry-limits/probe/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/dex-registry/Cargo.toml
```

## Caller evidence

| Submit FDE | Vector | Mode byte | Call to 0x54f3710 |
| --- | --- | --- | --- |
| 0x55788e0..0x557ac36 | +0x1330 | +0x1708 | 0x5579887 |
| 0x557ac40..0x557cf96 | +0x7c0 | +0xb98 | 0x557bbe7 |

Comparing +0xdcd..+0xea0 and +0xf47..+0xfbc relative to each start
gives 18 differing bytes. They fall in five checked state displacements
and four checked call displacements. In both paths the source and
destination lookups at +0xde2 and +0xe3a resolve through GOT 0x64e5aa8
to 0x446b2f0. Each compares the byte 0x3d8 beyond the vector with one
before the kind and token checks. The predicate at +0xe7b resolves
through 0x64e7b70 to 0x421a680. On the route to the limit check the
caller shifts r14 right by two, passes the result at rsp+16, loads
the vector pointer and length into rsi and rdx, then checks output
tag 0x1a2. These slices alone do not establish the original amount units.

The guard uses the shared probe's exact symbol, kind and addend checks.
Each signed operand resolves from the upper VA. The verifier checks
direct FDE starts, GOT pointees, the unwind PLT import, literal bytes,
Locations, vtable slots and lazy initializer separately. No placement.
Names and Rust types remain inferences. Lookup and shortfall use stand-ins.
This gives no separate credit to callers, dependencies or data, and
leaves component identity open. No captured code ran.
