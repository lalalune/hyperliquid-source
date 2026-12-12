# RE-002 · LocalKey snapshots and destructor registration

Can the six remaining dependency functions in the [held-key](../RE-001-node115-held-identity/README.md)
and [ThinLTO lifecycle](../RE-001-node115-held-lifecycle/README.md) comparisons be linked without
borrowing any of their own displacements? The [source-derived bodies](linked-code.bin) match
all 1,040 bytes of Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The starting revision is `e0769fd855df4a98d15757141b2196e4aa4be45a`.

| Complete FDE | Address | Equal before | Equal after | Source relocations |
| --- | --- | ---: | ---: | ---: |
| LocalKey lookup | 0x15d3ff0 | 224 | 244 | 5 |
| Snapshot | 0x15d3300 | 211 | 243 | 8 |
| Snapshot | 0x476a290 | 211 | 243 | 8 |
| Eager destructor | 0x15b6ca0 | 26 | 30 | 1 |
| AccessError Debug | 0x5ca9930 | 21 | 25 | 1 |
| Linux destructor registration | 0x5ca0d20 | 190 | 255 | 19 |

The original 255-byte registrar comparison retained all fields even though the
registry had no mask for nine TPOFF32 fields. Resolving them makes the raw
comparison possible. The other five rows reuse existing IDs. The
[other four helpers](../RE-002-node115-held-helper-link/README.md) have separate
evidence. The first-party enabled lookup stays at its prior comparison.

## Sources and placement

The [replay](rebuild.py) recompiles the parent harness with the same locked
allocator, checks its complete comparison and archive, and requires both
244-byte LocalKey aliases to have the same source hash as the standalone lookup.
Only source bytes, source relocation triples, operand roles and entry coordinates
enter placement. The parent records the original target operands for comparison.
The [new records](linked-comparison.json) retain each resolved field, linked
body hash, archive offset and control result.

* The [independent alloc build](../RE-002-node115-alloc-vector-link/README.md)
  identifies the allocator entries, memcpy and unwind trampoline. The ELF
  dynamic symbols, the sole self-referential DSO handle and the relocated GOT
  identify the imported and indirect operands. The capacity error handler
  has a complete [sysroot census](../RE-002-node115-std-census/README.md) record.
* The two 1,501-byte callbacks immediately following the snapshots have
  independent references to line 98 of base/src/lock_id.rs. The five-record
  runs in .data.rel.ro identify each line 115 entry. The first run also has
  the line 52 lookup site. Each group has exactly one matching Rust TLS
  diagnosis within the preceding 1,024 bytes. This locality assumption is
  specific to these two groups.
* The first 16-byte boundary after the 40-byte initial TLS object holds
  the fallback list template. Its offset minus PT_TLS memory size gives
  −0x1150. For TPOFF32, the replay adds the actual ELF addend to that
  displacement. The other fields use the symbol or slot address plus
  addend minus field VA, including the −5 initial atexit addend.
* The registrar's key and growth callees have unique complete unrelocated
  templates outside their own source fields. Three short drop candidates
  reduce to one by following the edge to the matching io::Error destructor.
  Five abort candidates reduce to one through the abort_internal callee.
  Two write_fmt candidates share the same code shape. Only one points to
  an adapter vtable whose functions at +24 and +32 match both independently
  compiled Stderr methods. These callees serve as witnesses only.
* The complete fatal message and AccessError literal are unique in .rodata.
  Shifting each of the 42 placements individually by eight bytes broke
  the corresponding raw comparison in every trial. No instruction or
  displacement is masked in the measured bodies.

## Clean offline replay

Use the parent Rust 1.95.0 ThinLTO harness with the locked Cargo cache, GNU
binutils, Capstone 5.0.7 and Python on Linux x86-64. The original
[Rust notices](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT) apply.
No captured code runs. Only the six FDEs receive credit. A match does not
establish original compiler unit ownership, panic source paths for every
application location, LSDA identity or the entire library.

```sh
p=research/work-items/RE-002-node115-held-lifecycle-link
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

```text
44e7658a72d9995b108f0fe03014b0e9634386ee12603ab05ec955ab688d5d0c linked-code.bin
b66dc4d37187181e6cb2dc744ce6c9a2b41ec38bf21a680408c1f488228e393e linked-comparison.json
```
