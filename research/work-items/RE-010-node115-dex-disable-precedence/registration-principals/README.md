# RE-010 #3920 · Which address does delegated RegisterAsset forward?

Component dex-registry, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c5ad21c8a661c4f07678a996451b7bc72bd2a4d5.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) from
`bash research/work-items/RE-010-node115-dex-disable-precedence/registration-principals/replay.sh`
at this revision's root. Rust/Cargo 1.95.0 locked offline debug and release,
binutils 2.42, Python 3.12.3, Capstone 5.0.7. No captured execution.

Proof of change: Continue the [routing trace](../registration-route/README.md)
inside ELF VA FDE 0x2c47660..0x2c4d2e9. RDX supplies the caller saved
at rsp+0x48 and copied to +0x2d0. Owner equality and delegate success
converge at 0x2c485b2. RegisterAsset sets the batch count and allocation
to zero at 0x2c47b09 and 0x2c47b2e. The non-Main branch at 0x2c4864a
therefore reaches 0x2c48732 directly through the empty loop.

There, row+0x4a0 supplies the schema. Five loads at +0x70,74,76,7e,82
assemble its 20-byte deployer at rsp+0x2bc. On a miss, 0x2c4802c
instead takes caller bytes 0..6 directly and 6..20 from the entry copy.
Both dispatches use 0x60a848. After subtracting eight, both call sites
load RDX from +0x50 and form RCX at +0x2c4. In 0x2c46270..0x2c472b3
the caller feeds 0x2c46432 and the separately saved RCX is checked
at 0x2c464c9 or 0x2c46693 after that call succeeds.

Test results: The previous API returned only a route (base compile
control). src/dex-registry/src/registry.rs now returns both addresses.
tests/integration.rs rejects replacing the owner with the delegate in
a temporary Rust build and covers new names, changed owner and stale
authority. Both profiles pass 7/7. Detected 15/15 altered displacements.
Partial static data flow only, no masks, compiled comparison, registration
or gate request. Helper side effects and indirect dependencies remain
open. Next test the helper's unsigned bound and caller-dependent branch.
