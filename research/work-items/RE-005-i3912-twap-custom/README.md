# RE-005 #3912 · TWAP decoder custom errors

Action-wire, node #115 Linux x86-64, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e63905d80d plus the [two caller comparisons](../RE-005-i3912-twap-convert/README.md).
Two published dependency specializations, zero first-party bytes.
Static analysis only.

## Evidence

Which error constructors receive the failed TWAP decimal conversion?
The PLT32 operand at 0x292b300+346 goes to 0x2e325b0..0x2e32694.
The operand at 0x3c4b690+331 goes to 0x30461f0..0x30462ca.
Both callers have a matching Rust call to the corresponding
serde::de::Error::custom specialization. Compiler hash suffixes are
removed for that comparison. The other compiled functions in this
packet come from the separately built error layout model.

Both functions create a string and call the formatter through
0x64e28a0, resolved to 0x46ef710. The JSON function also uses
0x64e14f0 to reach 0x5c53f00. Normal and unwind exits call the
same drop within each function, 0x2df6730 for JSON and 0x3025070
for MessagePack. Both load a 55-byte diagnostic and use GOT slots
0x64df6a0, 0x64df4a0 and 0x64df4c0, resolved to 0x1680c30,
0x635de30 and 0x1680cab. Their unwind resume PLT entry is 0x63f0a50.

## Implementation and comparison

The previous wrapper build produced 258 and 248 bytes.
[model.rs](model.rs) compiles the [RE-005 layout model](../RE-005-node115-error-drop-glue/README.md)
in an external crate so the formatter is called indirectly.
Display renders only a discriminant for this probe. [wrapper.rs](wrapper.rs)
instantiates the two dependency generics with that type and jemalloc.
Neither the original Display text nor the exact source graph is inferred.

| Dependency | FDE start | Raw | Fixed | Library control |
| --- | --- | ---: | ---: | ---: |
| serde_json 1.0.154 | 0x2e325b0 | 180/228 | 180/180 | 221 |
| rmp-serde 1.3.0 | 0x30461f0 | 174/218 | 174/174 | 211 |

Two complete STT_FUNC symbols and two complete FDEs. Zero raw matches
and two relocation-qualified matches. [comparison.json](comparison.json)
preserves both hashes, all difference offsets, eight agreeing CFI rows
per function and all 23 operand destinations. Only four-byte PC32,
PLT32 and GOTPCREL fields with addend -4 are masked. The replay
includes both callers for attribution only, without duplicate credit.

## Reproduce

From the repository root with rustc 1.95.0, Python 3.12.3 and readelf
2.42. The locked dependencies must be cached. [build.sh](build.sh)
builds offline at opt-level 3 with overflow checks and 16 codegen
units. ThinLTO staticlib objects are compared before final linkage.
Changing only the output crate type to lib produces both shorter
controls. No compiled probe or captured executable is run.

```sh
p=research/work-items/RE-005-i3912-twap-custom
for n in a b; do
  bash "$p/build.sh" "work/err10$n"
  python3 "$p/check.py" --objects "work/err10$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[Both clean builds](offline.log) agree. Mutations at the first and
last fixed bytes and before the formatter operand fail in both bodies.
The 842-byte compiled drop is longer than 488 bytes at 0x2df6730
and differs at fixed offsets 300, 301, 381, 382 and 449 against
0x3025070. No drop credit. The three data references per function,
including vtables and location records, remain opaque. GOT destinations
are recorded but their code, LSDA, linked layout and full error
semantics remain open. No gate change. Next compare the cleanup
splits in the 488-byte drop with the larger model.
