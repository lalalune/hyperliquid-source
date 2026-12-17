# RE-002 #3929 · gimli abbreviation handling in node #115

Linux x86-64 target artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf. Scope is rust-std / gimli.

## Evidence

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) lists no
gimli vendor or fork coordinate. [Build provenance](../RE-002-build-provenance/provenance-115.json)
reports three std path occurrences starting at file offset 0x43182e. The
[earlier path comparison](../RE-002-node115-rust-stdlib-dependency-paths/)
also finds 0.32.3 in 1.94.1. The #115 compiler comment agrees with rustc
1.95.0 (59807616e). Its installed library lock has std → addr2line → gimli
0.32.3. The lock, registry checksum and two shipped object digests are in
[offline.log](offline.log). The probe recompiles shipped bitcode with ThinLTO.
It does not rebuild the registry tarball or establish an original Cargo graph.

The stock libstd Unit::new object's three GOTPCREL references predict these
call displacement offsets inside the #115 FDE starting at 0x5c8bac0.
Each decodes as an indirect call through a RELATIVE slot whose addend names
the corresponding libgimli body. The stock, probe and target caller lengths
are 9176, 8962 and 9240. Stack displacements before push and new differ
between stock and target. The caller comparison is confined to these edges.

| Unit field | Callee | VA | Bytes | Protected call → cleanup |
|---|---|---|---:|---|
| +0x485 | Attributes::push | 0x177277e | 302 | 0x1772812 → 0x177288d |
| +0x5eb | Abbreviation::new | 0x17726fc | 130 | 0x177274e → 0x1772756 |
| +0x6ff | Abbreviations::insert | 0x1772602 | 250 | 0x177266f → 0x17726d4 |

The verifier reads PC-relative text and LSDA pointers from the actual zPLR
FDEs at the indexed addresses. It pairs probe FDEs by both object relocations,
compares length, range, augmentation length and all 77 CFI/padding bytes,
excluding CIE, initial PC and LSDA pointers. The three LSDA sections match
all 52 bytes including padding. Decoded cleanup-only call-site ranges each
contain one call with a landing pad. Direct jumps and pads land on decoded
instruction boundaries. Moving new's pad from +0x5a to +0x5b fails that check.
No personality identity or runtime unwinding claim.

All 602 bytes outside 20 four-byte PC32, PLT32 or GOTPCREL fields agree
across 682 bytes. The log retains every differing offset. Stock push has
313 bytes. ThinLTO reproduces the target layout but its malloc(80) reference
at +0x60 leads in #115 through 0x64df480 to internal 0x6355830. The probe
cannot identify the allocator implementation. In new, the zero-code branch
loads an eight-byte zero and the assertion Location. Stock data relocations
agree with #115's abbrev.rs line 301 column 9 and the provenance path offset.
The zero is nonunique. The assertion helper destination is observed only.

Coordinator disposition — existing node115-thinlto windows at all three
addresses have the logged target hashes. Insert and push are already raw
equal in the catalogue. New retains +0x3c and +0x54 relocation fields in
that comparison. Neither constant placement nor helper identity is independently
predicted here. No new registerable text, private fork attribution, exact build
flags, first-party credit or gate change. New evidence covers native calls,
cleanup mappings and the allocator difference.

## Replay

Boat Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU ar,
rustc +1.95.0 with rust-src. Run from the checkout root with work/ present.
Only the local probe is compiled. No binary is executed for comparison.

```sh
set -e
p=research/work-items/RE-002-node115-dep-rust-std-gimli-proof
make doctor
make verify
python3 "$p/verify.py" >work/gimli-replay.log
diff -u "$p/offline.log" work/gimli-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
