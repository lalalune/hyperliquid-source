# RE-001 / #3929 pair B — Which Chain decoder uses the four-name and range descriptors?

- Component `constants`, with a `foundation` ownership question. Linux x86-64 node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source and reference base `847db11145576bce72a6d590773ac9ff9b2f2e98`. The shared checkout advanced from `c4db87ea0eec8e557ab3191dcd55b63777366089` during inspection. The log records the revision used for validation.
- Bounded static observation and placement check. No gate, owner or byte-credit change requested.

## Evidence

Change types: non-ui

Proof of change: [The denominator](../RE-015-node115-constants-denominator/README.md) pins 44 first-party functions. The live allocation includes a 45th, [the previously identified Chain visitor](../RE-001-node115-chain-decoder-owners/README.md) at `0x268fe60`. That review followed the names. This replay binds the unit and numeric error paths as well, and finds a second four-arm visitor whose source comparison alone would suggest a different owner.

Test results: [validation.log](validation.log) records the digest check, two independent offline object builds, two matching exports, compiler-free replay and 66 rejected mutations. Repository-wide checks are delegated to the coordinator.

Runtime logs: [Static log](validation.log) and [raw records](records.json). No captured code executed. Addresses below are original ELF VAs. The verifier uses section headers for file offsets and GNU readelf's decoded `.eh_frame` FDEs for extents. It checks 18 extents, disassembling the ten selected callers, visitors and seeds completely with Capstone. Caller evidence covers the indicated edges only.

| Direct call site | Outer visitor → variant_seed | String / byte visitors | All four name-array xrefs |
|---|---|---|---|
| `0x1ffdd5c` | `0x268fe60 → 0x1fa8df0` | `0x2690cd0 / 0x26909a0` | `0x2690d3a / 0x2690ac3` |
| `0x1ffcfbb` | `0x268fcc0 → 0x1fafeb0` | `0x2690d70 / 0x2690b40` | `0x2690ddd / 0x2690c63` |

**Observed.** Both seeds call their respective string and byte readers twice each. All four readers load `0x6437328` with count four. The independently compiled [Chain](../../../src/global-constants/src/chain.rs) derive yields two separate objects. The 64-byte array resolves to Local, Sandbox, Testnet, Mainnet in order at `0x5f3ef8`, `0x5f3efd`, `0x5f3f04`, `0x5f3f0b`. The adjacent 16-byte descriptor at `0x6437368` resolves to `variant index 0 <= i < 4` at `0x5f3f8d`. Both seeds load that descriptor twice. Four unsigned comparisons branch above 3, while each in-range table maps 0–3 to the corresponding stored tag. Each outer switch has a separate fifth error arm. The four successful arms preserve the tag when the payload marker is 0x16.

The two outer visitors use the same unit vtable `0x6427908`. Their seeds share variant identifier `0x6428e68` and string Expected `0x64371c0`. Their +24 slots resolve to `0x26a1760`, `0x26a1ab0` and `0x5c4f180`. The first two thunks load the exact texts `unit` and `variant identifier`. The numeric error paths diverge at the format template `0x446a6b` versus GOT `0x64e0910 → 0x5c54c30`. The latter is registered as serde_json error handling. Vtable and GOT checks cover storage, relocation and destination, with no recursive helper equivalence claim.

**Inference.** The second path is consistent with the JSON-error Chain instantiation. The [registered ethabi comparison](../RE-002-i3929-harness-same-extent-wave2/README.md) for `node115-i3929-hse2-268fcc0` uses a StateMutability visitor. Its first call at +19 is masked. Following it identifies Chain spellings independently of the four-unit-variant shape. The shared range message alone cannot identify the enum. Original crate ownership and a unique source type remain unproven.

## Implementation and comparison

[probe.rs](probe.rs) instantiates the existing serde derive with a Content deserializer and value error. It supplies data evidence only. [build.sh](build.sh) uses the locked global-constants dev build with node-json, vendored serde 1.0.229 and rustc 1.95.0, then compiles the probe to ET_REL at opt-level 3 with overflow checks and one codegen unit. No final link. Both builds emitted identical objects in each checkout.

Repeating the build from a different root changed two Rust symbol suffixes
and one anonymous section hash. The verifier resolves the ELF references
by symbol index first. For JSON display only, it replaces those hash strings
with `<hash>` and requires a shared anonymous prefix across both objects.
It preserves the section numbers, function paths, offsets, data and raw
relocations. The [offline log](validation.log) retains both sets of original
labels. No code or data bytes are masked by this step.

The two RELRO sections agree in 80/80 file bytes, including 40 zero pointer bytes. Five object R_X86_64_64 records resolve to the same 50/50 text bytes as five dynamic R_X86_64_RELATIVE slots. The 31-byte invalid-value template also matches. The five checked spans have zero overlaps in the data registry at this revision. Absolute placement is observed. The probe does not predict the node link layout.

| FDE start | Registry candidate, raw equal | Equal outside remaining fields | Fields checked |
|---|---:|---:|---:|
| 0x268fe60 | 587/643 | 587/587 | 14 |
| 0x268fcc0 | 374/406 | 374/374 | 8 |
| 0x1fa8df0 | 697/742 | 690/690 | 13 |
| 0x1fafeb0 | 551/591 | 547/547 | 11 |

[verify.py](verify.py) reads the four registered candidate slices, including previously placed fields in the [seed comparisons](../RE-002-node115-serde-dispatch-references/README.md). Each remaining field is four bytes with addend −4. Records give offset, kind (2 PC32, 4 PLT32, 9 GOTPCREL), destination, instruction VA and raw instruction. Applying destination + addend − field VA to these 46 fields gives 2,382/2,382 equal bytes without further masks. This is conditional on observed bindings. Raw equality before this check is 2,209/2,382. No new raw-equal build or coverage is claimed.

## Reproduce

From the repo root on Linux x86-64 with Python 3.14.10, Capstone 5.0.7 and GNU readelf 2.47. The first replay uses retained compiler records. Rebuild to validate their origin. Only the assigned scratch directory receives build products.

```sh
set -eu
p=research/work-items/RE-001-node115-i3929-pair-b
w=work/i3929-pair-b
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
bash "$p/build.sh"
for n in a b; do
    python3 -B "$p/verify.py" "$w/$n/probe.o" > "$w/$n.json"
    cmp "$p/records.json" "$w/$n.json"
done
```

## Results and limitations

Controls run after the target hash check. All 46 shifted destinations, four opcode flips, a BoleOperation seed substitution, six missing slots, six wrong kinds, a same-length name swap, a short descriptor and a different pointer to identical range text failed. The controls are listed in the raw records. The replay covers the selected edges only. Unwind byte identity, runtime behavior, unrelated callers and full constants acceptance remain open for review.

Next question — can a Chain-specific JSON-error build reproduce the 406-byte visitor and its unwind program before reconsidering the dependency allocation?
