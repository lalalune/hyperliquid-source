# RE-001 #3929 · Two observer slice cleanup paths

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference da8c970e98. Foundation allocation, dependency rust-core.
What does the second cleanup pass in two wrapped container drops release?

## Evidence

ELF VAs, exclusive ends. Each row has one direct caller in the FDE scan.

| Empty S3 index | Range | Caller / site | LSDA | Raw equal | Equal outside fields |
|---|---|---|---|---|---|
|21615|0x24b0ba0..0x24b0c17|0x24fc300 / 0x24fc420|0x220cd0|107/119|103/103|
|21623|0x24b0fe0..0x24b1057|0x24f9280 / 0x24f93a0|0x220d7c|107/119|103/103|

Both callers advance 0x268 bytes per row. At 0x24fc410 and 0x24f9390
they call 0x24b4310. After this loop they pass a pointer and remaining
count to the respective slice routine. Each routine adds eight to the
base and iterates in 616-byte steps until no entries remain. The call
at +48 drops the row field. If that unwinds, +95 drops the same field
on remaining entries, then resumes unwinding. A second unwind reaches
panic_in_cleanup. Both calls target 0x24b4310. This 188-byte destructor
releases three buffers at +40, +64 and +96, then checks two optional
streams at +152 and +328, consistent with the [Observer comparison](../RE-002-node115-hashbrown-observer-cleanup-link/README.md).
The parent layout suggests VecDeque. Only the child slice destructors
are claimed here.

## Implementation and comparison

[probe.rs](probe.rs) retains core::ptr::drop_in_place for a slice of
616-byte representative rows. It uses buffered file writers to model
unwind-capable fields. The helper implementations and other fields are
unresolved. Two compiles produce identical objects. One complete
119-byte STT_FUNC in [bodies.bin](bodies.bin) is compared once to each
distinct target FDE. Both qualify outside RELA, neither is raw-equal.
No additional source body is counted. The other two matching shapes
at 0x57ddf00 and 0x57de4b0 call 0x57e28b0 and receive no credit.

[census.json](census.json) records raw differences, caller bytes,
destinations, unwind rows and hashes. The three PLT32 and one GOTPCREL
four-byte fields per FDE have addend −4. Resume resolves through the PLT
and the panic slot through RELATIVE. CFI agrees after trailing DW_CFA_nop
padding and the 24-byte exception tables agree exactly. Rejects all
206 individual non-field byte changes, eight redirected operands,
truncations and damaged LSDA and CFI. The Rust helper body, stream
behavior, CIE linkage, indirect callers and whole-component extent are
open. Next verify the parent split arithmetic against VecDeque::as_slices.
No first-party credit or gate change.

## Reproduce

Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python 3.12.3, pyelftools
0.33 and Capstone 5.0.7. From the repository root, static only.
[offline.log](offline.log) holds the compact comparison.

```sh
p=research/work-items/RE-001-node115-observer-slices
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x24b0ba0 --stop-address=0x24b0c17 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24b0fe0 --stop-address=0x24b1057 artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The script runs rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes
--emit=obj probe.rs in the packet with temporary output under work/.
Use --generate to refresh the comparison and --register to register via
register_census_delta in dep-rust-core-02. Then run make catalogue.
