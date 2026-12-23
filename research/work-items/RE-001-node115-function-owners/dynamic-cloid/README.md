# RE-001 #11362 · Dynamic optional client order ID

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference main 1747dea667270aa35bbc94ff611da423a7a5308e.
Scope is the complete field writer in this folder.

## Evidence

Propose one foundation / vendored-crates registration for the historical
unknown at ELF VA 0x260e230..0x260e38a, FDE 0xd2eb98. The earlier
[caller study](../cloid-field-keys/README.md) established the optional
Cloid interpretation without compiler evidence. This Rust comparison
identifies the rmp-serde 1.3.0 borrowed fallible writer specialization.
The precise original generic name and wrapper type remain inferred.

The replay first reproduces the prior edges.log byte for byte, including
the two calls at 0x25dd29a and 0x25dde7b. They supply c and cloid with
field offsets +161 and +148 respectively. The key is dynamic. After a
successful named key or in unnamed mode the adapter tests tag 1, skips
the tag byte and formats 16 bytes into 34 bytes of space. Other valid
input writes nil. The second write_str consumes the formatter result.

## Reproduce

Run from repository root on Linux x86-64, Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. The offline build uses the same
allocator, manifest template and vendored MIT writer as dynamic-tif.
The local Cargo lock adds vendored impl-serde 0.4.0 for serialize_raw.
The short build changes only the array length in the temporary probe.

```sh
d=research/work-items/RE-001-node115-function-owners/dynamic-cloid
bash "$d/build.sh" work/cloidshort11362 short
for out in work/cloida11362 work/cloidb11362; do
    bash "$d/build.sh" "$out"
    python3 "$d/replay.py" "$out" work/cloidshort11362 > "$out/result"
    cmp "$out/result" "$d/offline.log"
done
```

## Comparison and limits

Both builds reproduced offline.log. Raw equality is 326/346, placed
equality 346/346. Four PLT32 operands address write_str twice, finish_grow
and do_reserve_and_handle. GOTPCREL at +105 addresses 0x64e4d08, whose
R_X86_64_RELATIVE addend resolves to impl-serde to_hex_raw at 0x2eabb50.
Each field uses destination minus field VA minus four. No other masks.
Exactly one of 187 same-length indexed FDEs matches all fixed bytes.
Each single low-bit flip at 346 positions breaks equality, including
20 changes of destination. The 15-byte build retains the extent but changes
only +93, the ECX immediate at 0x260e28c. The target selects 16.

The log retains raw object and target bytes, hashes and destination IDs.
.text file offsets are VA minus 4096. No node execution, transitive helper
rebuild, CFI identity, whole-ELF or gate claim. Next test whether these
two optional types close the 1157 vs 1142 byte L4 parent discrepancy in
RE-012-info-l4-amount-115.
