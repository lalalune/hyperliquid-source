# RE-011 · #3917 · Bridge2 pruned block number field

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1c67038e9`. Can the two specialized field writers be placed
from their callers and the neighboring balance writers alone?

## Observations

Three state serializers pass owner +0x1d0 immediately after the balance
at +0x1c8. At 0x291e993 the general path loads the 32-byte name
last_pruned_deposit_block_number at 0x458380. The other parents call
145-byte FDEs at 0x44f6710 and 0x5b6b0f0 with the number in RDX.
The mode byte at writer +11 controls key emission. A key tag other than
2 bypasses the value. The value writer uses a stack result. On success
the field stores 0x8000000000000004. Either error writes the high bit
tag and two payload words. The order of the stores differs by path.

[Verification](verify.py) clears both specialized bodies in its search
copy. The balance calls 28 bytes before the two measured calls lead to
0x44fb970 and 0x5b692b0. Their +0x2d and +0x43 calls identify the two
writer pairs. The parents independently confirm the string calls.

| Field call | String writer | Integer writer |
| --- | --- | --- |
| 0x44d270c | 0x41c6110 | 0x3d517e0 |
| 0x5afbce9 | 0x57cf860 | 0x57d00b0 |

## Reconstruction and limits

The bridge crate separates the optional key from the unsigned value
conversion. A direct three-word output model compiled to 142 bytes
with a shared store. The typed [probe](probe.rs) instantiates the
crate with Marker, ValueWriteError and Error from the repository's
vendored rmp 0.8.15 and rmp-serde 1.3.0 under their existing licenses.
The integer writer's successful marker is discarded. The helpers in
the probe are external call boundaries. The original dependency graph,
inlining decisions and nested writer bodies remain open. The
[general fields](../RE-002-node115-rmp-serializer-link/) receive no
additional credit. These two specialized dependencies leave all
first-party gates unchanged.

## Offline evidence

Python 3.12.3, GNU objdump 2.42 and Rust 1.95.0 with opt-level 3,
checked overflow and one codegen unit. [Records](records.json) retain
the compiler source hash, RELA table and raw comparisons. Both complete
FDEs match all 133 non-relocation bytes per copy. Applying signed
S + A − P to the zero object fields at 33, 55 and 80 gives 290/290
equal bytes with zero masks. Six single-target shifts and fourteen
instruction mutations are rejected. No node or probe execution.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-13
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x44f6710 --stop-address=0x44f67a1 artifacts/node/115/hl-node
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make reproduce
make catalogue
make verify test catalogue-check
```
