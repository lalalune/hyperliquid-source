# RE-007 #3916 · Linked deficit vector transfer and stack recovery

Risk, Rayon 1.10.0 dependency, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6a89ab6cd5c2a8f9462b591096c4c5aa2d40d923. Offline static analysis.

## Reproduce

From repo root, the same locked src/node115-risk-deficit-consume crate
and toolchain as [single-build](../single-build/README.md), rustc 1.95.0,
LLVM 22.1.2, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7.

```bash
p=research/work-items/RE-007-node115-risk-deficit-consume/linked-consumers
bash "$p/link.sh" work/risk-consume1 work/risk-consume2
python3 -B "$p/linked.py" work/risk-consume{1,2}/release/recon >work/linkedrisk.json
cmp "$p/result.json" work/linkedrisk.json
```

## Evidence

Ordinary linking drops the outer symbol. Passing its full emitted Rust name
to the linker with -u retains the code, without altering the Rust source.
Two separate output roots yielded identical ELF files. No executable ran.
The outer call at linked VA 0x47a02 reaches 0x47e30, the inner symbol.
This corresponds to #115 0x442dbd2 calling 0x35c3200. All eleven calls
resolve through direct symbol values, the relative allocator slot, memcpy
GLOB_DAT or the resume PLT jump and JUMP_SLOT. Target bindings come from
[consumer-placement](../consumer-placement/result.json). Full source and
target bytes, symbols, frames and displacements are in result.json.

## Implementation and comparison

ELF virtual addresses. The two complete code FDEs cover 0x442db80..0x442dc10
and 0x35c3200..0x35c3316. Linked raw matches are 130/144 and 250/278.
Placing eleven signed rel32 fields gives 422/422. No masks.
The two frame records at 0x12a07b0 and 0x11e9828 match 38/48 and 70/80
raw. Rebinding the backward CIE distance, initial PC and LSDA pointer
at offsets 4, 8 and 17 gives 128/128. The shared CIE at 0x103d604 matches
28/32 raw and 32/32 with the indirect personality displacement at +19
bound to 0x64efa28. All CFA and register recovery instructions match
unchanged. The two LSDA tables again match 32/32 raw.

## Results and limitations

All 582 single-byte flips and 18 one-byte binding shifts rejected across
the code and CFI. Candidate metadata ranges for controller overlap review
are the two FDEs and shared CIE above, counted once. No new code coverage
or gate requested. This proves linked containment and the retained edge.
It does not show that the inlined scan takes this edge at runtime. Personality
addresses resolve to equal 1439-byte extents only. No personality identity,
allocator identity, producer match or whole-program claim. Next compare
the 142-byte reserve callee at 0x43bd910 and its growth and error calls.
