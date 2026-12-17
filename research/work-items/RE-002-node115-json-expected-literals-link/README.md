# RE-002 · Serde expectation methods from JSON probes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/)
probe supplies 20 Serde expectation methods. The [windows](windows.json)
identify each compiler symbol, section and complete 25-byte FDE.
The field identifier literal accounts for 188 methods. The variant
identifier accounts for 98. The remaining 74 use other map, tuple,
sequence, scalar and JSON messages.

## Disjoint placement and whole-body selection

The methods load a formatter and its write_str entry, form a
RIP-relative reference to the compiler literal, set the length
and tail-jump. Collect every occurrence of each compiler literal
in .rodata, preserving the section-relative offsets of compiler
symbols. All 360 methods have at least one incoming relative relocation.
The [comparison](linked-comparison.json) retains all 4,476 references,
61 local compiler candidates and the 271 literal occurrences.
The compiler aliases have matching code and resolved literal contents
across the five codegen units searched. Concrete visitor types,
surrounding tables and callers remain unresolved.

Link every candidate for each start before reading any measured
code. A unique literal location predicts 200 methods. The other
160 require whole-body selection. The 2,388 losing candidates
give 7,709 differences. The 51 selected literal sites contribute
702 witness bytes with no credit.

## Results and controls

Compiler bodies agree on 7,569 bytes. Resolving 360 PC32 fields
yields **9,000 of 9,000** with no masks. All CIE and FDE checks
pass. These methods have no attached LSDA. Shifting each binding by
eight gives 381 differences. All 18,000 alternate selected addresses
fail with 57,078 differences. Every shifted start and single-byte
compiler perturbation fails comparison or invalidates a relocation.

Four additional raw-value bodies at 0x15a02b0, 0x1740000,
0x25ebc40 and 0x50d8df0 have identical code with a Wave 13
probe. Its 24-byte unwind record exceeds the 20-byte target FDE
by four trailing bytes. The comparison preserves these four
rejected probes without credit.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs for
the locked Wave 13 probe.

```sh
set -e
p=research/work-items/RE-002-node115-json-expected-literals-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained compiler roots.
Neither node nor harness ran. Other formatters, data placement,
dynamic dispatch and whole-ELF equivalence remain open.

The [additional replay](promotion-replay.log) reproduced a failure with the same
Rust toolchain and a different Cargo cache path. Private ThinLTO names
changed. The comparator permits only a one-to-one renaming of terminal
decimal promotion IDs on Rust symbols and anonymous constants. It checks
all other report bytes and both code files exactly. The log shows each
renaming and the SHA-256 of each raw rebuilt report. Use `--output-dir`
to retain that report. Run `python3 -B tests/test_json_thinlto_promotions_115.py -v`
for the corruption controls.
