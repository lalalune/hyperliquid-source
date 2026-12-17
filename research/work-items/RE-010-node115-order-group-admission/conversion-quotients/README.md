# RE-006 #3915 orderbook — wire quotients and trigger call identity

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 7e3d856c631fd038a087450ae387995eddb8051c. Non-UI static
observations and independent numeric projection.

## Reproduce

From repository root with GNU readelf, Python Capstone and rustc 1.95.0

```sh
p=research/work-items/RE-010-node115-order-group-admission
bash "$p/conversion-quotients/check.sh"
bash "$p/conversion-success-stores/check.sh"
```

[Offline log](offline.log) contains versions, real FDEs, focused bytes,
decoded branches, compiled comparison offsets, output digests and Cargo
debug/release tests with the unchanged lockfile. Only analysis tools
and local Rust execute. ELF VAs map to file offsets by subtracting
4096 for text, 8192 for these data slots and zero for the source string.

## Evidence

Converted::scale in src/node115-order-group-admission/src/conversion.rs
now derives previously supplied success values. Given stable valid asset
metadata, the byte at local record +29 must be below seven. The separate
cold path is represented as a premise error. At 0x517b92c..0x517ba3c
the two bit-decomposed powers give price step 10^(d+2) and size step
10^(8-d). Raw +16 must be positive and divisible or status 0x69 wins.
Raw +24 may be zero here but a remainder returns 0x6a. Kind 2 bypasses
the call at 0x517ba7e. Otherwise 0x593d920 applies the positive price
rule to +0 and supplies the replacement qword. A Rust test carries these
values through success stores. Earlier metadata and later admission
checks remain separate.

The call decodes to existing assets window node115-fp-w7-assets-593d920.
The wave7 compiled body has 260/272 raw equal bytes, 256/256 equal
outside four PC32 fields at offsets 249, 255, 262 and 268. No new
window credit. Both caller and helper independently target the same
Location and indirect slot pairs, confirmed with R_X86_64_RELATIVE
addends and the l1/src/perp_meta.rs string.

| Caller VA | Helper VA | Location | Line/column | Slot | Function VA |
|---|---|---|---|---|---|
| 0x517bd8f | 0x593da16 | 0x64768a8 | 163/38 | 0x64df830 | 0x1680c10 |
| 0x517c005 | 0x593da23 | 0x6478258 | 287/28 | 0x64df848 | 0x1681e40 |

## Results and limits

Static reference uses manually traced control flow, decoded factors
and unsigned divmod. Seven decimals × three kinds × nine boundary
values per numeric input include zero, adjacent steps, both division
widths and u64 maximum. All 15,309 matched in each profile, including
8,505 price, 3,024 size and 1,400 trigger failures and 2,380 successes.
Three changed multipliers and four shifted references broke comparison.
The earlier 72-image replay still passes. No captured execution, linked
rebuild, new compiled identity for scale, gate or registry request.
Target reference equality does not resolve source relocation symbols.
Next connect the 0x5aed4a0 result to the client ID check and downstream
failure forwarding, retaining exact precedence.
