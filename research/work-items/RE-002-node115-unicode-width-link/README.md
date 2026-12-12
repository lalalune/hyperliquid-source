# RE-002 • Unicode-width immediately below URL on node #115

The one remaining unicode-width body in the overflow census, record 233
(`node115-ovf-vendor-5d01bc0`), now matches all 821 bytes. The target is
`artifacts/node/115/hl-node`, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is a `foundation` / `vendored-crates` observation with no new registry ID.
Only static analysis and source compilation were performed.

The verifier authenticates the 0.1.13 public archive against the pinned
[Cargo.lock](../RE-002-node115-vendor-census/build1/Cargo.lock). The archive
hash is `0336d538f7abc86d282a4189614dfaa90810dfc2c6f6427eaf88e16311dd225d`.
It checks both upstream notices. Rust 1.95.0 compiles the crate's actual lib.rs
with default empty features, opt-level 3, overflow checks and a source-path
remap to the observed vendor prefix. The unplaced section hash must equal the
original census candidate, which matches 788 bytes before placement.

Five complete adjacent table sections, 7,776 bytes in total, each occur once
in .rodata. The two presentation tables bind directly and the three width
tables have unique GOT entries in .rela.dyn. The 11-cell switch is rebuilt
from source offsets and matched in full. The first source location has two
copies. Only one is immediately followed by the lib.rs location in section
order. Together they end at the [URL RELRO run](../RE-002-node115-url-text-link/README.md).
The sysroot census supplies panic_bounds_check. Rebuilding the panic helpers
separately identifies the overflow function and its unique GOT slot.

All ten PC-relative fields are computed from source and independently
located destinations. The comparison checks the complete FDE without masks.
Shifting any one of the ten destinations by one produces a different body.
The verifier retains all ten control hashes. Rust LLD emits the further 11
alignment bytes before URL. The exact 832-byte interval
`[0x5d01bc0,0x5d01f00)` has SHA-256
`d77b198a603aa259c9b309df4984beadf0511d592932971ad96a0e6edf320c2b`.

## Reproduce

Use Python 3.14 with pyelftools 0.33, GNU as and Rust 1.95.0. No network
access is needed with the archive cached. [The log](offline.log) records the
offline replay, including raw output. From the repository root run

```sh
p=research/work-items/RE-002-node115-unicode-width-link
python3 -B "$p/rebuild.py" --crate "$HOME"/.cargo/registry/cache/index.crates.io-*/unicode-width-0.1.13.crate
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The default checks the recorded bytes and JSON. Add `--output-dir` with an
existing directory to generate independent copies. Other crate functions,
library versions with identical emitted code, original build provenance and
whole-program equivalence remain open. The preceding formatting helpers
are outside this comparison.
