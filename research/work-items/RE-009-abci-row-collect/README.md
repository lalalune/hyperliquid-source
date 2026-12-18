# RE-009 #3923 · Exact-length address row collection

The [list packet](../RE-009-abci-row-lists/README.md) left three calls to
424-byte functions open. Can Rayon's native collection logic explain
their reservation checks, driver arguments and cleanup? Static Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline dc73353b596671b7c10514d8b61dda5d16c3ce3e. Research allocation
abci, all comparisons vendored-crates. No change to first-party credit or gates.

## Evidence

ELF virtual addresses and exclusive ends. The decoded call at wrapper
offset +0x4b selects the collector. The collector calls the driver at
+0x96. [census.json](census.json) includes those instructions, native routes
to the bridge, the FDEs, bindings, comparison metrics, CFI and LSDA.

| Wrapper | Collector | Driver | Bridge | Raw equal |
|---|---|---|---|---|
| 0x5b32e20 | 0x564bdc0..0x564bf68 | 0x5b3da10 | 0x5b355d0 | 377/424 |
| 0x5b32f80 | 0x564bf70..0x564c118 | 0x5b3dc90 | 0x5b3a940 | 377/424 |
| 0x5b330e0 | 0x564b900..0x564baa8 | 0x5b3d790 | 0x5b37760 | 378/424 |

Each body compares requested count to remaining capacity. The slow
reservation passes alignment 8 and size 136 at +0xc0 and +0xc5. The
write address uses prior length times 136. A 40-byte iterator capture
is copied before passing the final 16 bytes by reference to the map
consumer. The result count at stack +0x60 must equal the request at
+0xa5 before length is advanced at +0xad. The mismatch cleanup calls
0x5b6d160. On the input unwind path +0x186 through +0x19a scale the
allocation capacity by 20 for sdallocx. The inferred key is an address.
The callback and payload fields beyond the observed layout stay opaque.

## Implementation and comparison

[inner.rs](inner.rs) keeps the address iterator drive method out of line.
This exposes the vector/consumer boundary while retaining Rayon 1.10.0
collection code. The original [rows.rs](../RE-009-abci-row-lists/rows.rs)
still gives 400 bytes. Widening input keys to 24 bytes keeps the output
stride and gives 424 bytes but fails outside the relocation mask.

Two builds give identical [STT_FUNC bytes](bodies.bin) and reports.
A sweep of all 424-byte target FDEs finds exactly the three above.
One shared compiled body compares against each extent once. Zero full
raw matches, 1,132/1,272 raw bytes and 1,092/1,092 bytes outside 45
four-byte PC32, PLT32 or GOTPCREL fields with addend -4. Each field
has a decoded counterpart. The verifier checks the three Rayon panic
locations, assertion data, GOT slots and RELATIVE targets, imported
_Unwind_Resume and direct edges. Placement uses observed destinations.
All single-byte mutations and all six driver swaps fail placement. Only
relocation-byte changes survive the mask. CFI and LSDA compare equal
after binding rust_eh_personality to 0x5cad7b0.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, repository
requirements and rustc 1.95.0. No captured execution. The verifier uses
the [list build recipe](../RE-009-abci-row-lists/verify.py), including
the locked offline release dependencies of node115-risk-spot-keyed-refresh.
Four codegen units, overflow checks on, opt-level 3, edition 2024,
staticlib, PIE relocation model, ThinLTO, save-temps. The --deps option
accepts the same locked release/deps directory for repeat runs.

```sh
d=research/work-items/RE-009-abci-row-collect
rustfmt +1.95.0 --edition 2024 --check "$d/inner.rs"
python3 -Bu "$d/verify.py" >work/row-collect.log
cmp work/row-collect.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) includes both controls and output hashes.
Register on the baseline with this packet present via
`bash "$d/register.sh"` and `make catalogue`.

## Limits

Reserve at 0x5963a10 qualifies in this profile. The 174-byte cleanup
differs from the 191-byte target covered separately by the list packet.
The wrapper drive method is a five-byte tail jump to a 311-byte bridge
against 324 native bytes. No helper is registered here. The actual
driver, callback behavior, allocator implementation, potential dispatch
tables beyond the window and executable layout remain open. Next test
whether separate producer and driver compilation retains the two
independent length loads at driver +0xb and +0xf.
