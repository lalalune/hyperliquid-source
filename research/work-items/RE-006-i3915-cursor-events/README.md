# RE-006 #3915 · What is released by the book cursor vectors?

Orderbook dependency rust-core, Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8601f56194. Static comparison, ELF VAs with exclusive ends.

## Evidence

| Destructor FDE | Vector callers | Stride | Table | Raw | Placed |
|---|---|---:|---|---:|---:|
| 0x5b0cb20..0x5b0ced5 | 0x5947b60, 0x56238f0 | 696 | 0x93d328 | 883 | 949 |
| 0x5b0f5c0..0x5b0f975 | 0x5949320, 0x56265a0 | 712 | 0x93d348 | 882 | 949 |

Each 194-byte caller invokes its destructor at +0x30 and +0x90.
Both capacity multiplications at +0x42 and +0xa2 use the stride
shown above. The [perp cursor](../RE-006-i3915-perp-cursor-link/README.md)
and [spot cursor](../RE-006-i3915-spot-cursor-link/README.md) packets
distinguish the scratch and pending vector calls. The same element
destructor serves the two vectors within each family. Equality of
drop behavior alone cannot establish a common nominal type.

The first qword minus 2 selects a table entry, with borrow selecting
entry 7. Values above index 7 take the container path. The eight
signed relative entries give these same offsets within each function.

| First qword | Code offset | Observed effect or inferred field |
|---|---|---|
| 0, 1, 9 | +0x3f | Tail drop of the pair at base |
| 2 | +0x33f | Return |
| 3 | +0x150 | Payload at +8, tail to 0x5b20e00 |
| 4 | +0xd8 | Text buffers |
| 5 | +0x10f | Release pair vector, stride 632 or 648 |
| 6, 8 | +0x3b | Add 8 before the same tail drop |
| 7 | +0x55 | String or tree cleanup |

The Rust candidate uses the existing MIT
[consumer](../RE-006-i3915-book-event-release/consumer.rs) layout.
The earlier seven-slot by-value consumer is 965 bytes and uses RSI.
Here the pointer is in RDI. In a temporary copy, rebuild() introduces
a second owned pair variant before Whole and exposes the function
pointer to drop_in_place of Record. The two builds per layout agree on
the selected symbols, instructions, relocation tuples, tables and
unwind bytes. The two raw bodies differ only at +0x12b and +0x144,
the vector advance and capacity multiplier. Substituting the other
layout fails outside the relocation fields. Each shape occurs in
exactly one same-length #115 FDE after excluding its own RELA fields.

## Comparison and limits

The registry records raw Rust output and 21 four-byte PC-relative
fields per function. All 865 remaining bytes per function agree.
The separate placed comparison applies S+A-P with addend -4 and
target-assisted destinations from the observed tables and the earlier
consumer's helper bindings. No remaining byte masks. Each 32-byte
table is reconstructed from eight PC32 records. The 32-byte CIE and
40-byte LSDA agree after personality placement. The 188-byte object
FDE agrees after setting the PC-relative references and accounting
for four trailing zero bytes and the resulting length change against
184 bytes. The two 185-byte pair drops at 0x5b118c0 and 0x5b13310 and
one shared 200-byte payload at 0x5b20e00 also compare after placement.
They receive no new registration.

[windows.json](windows.json) retains all fields, hashes, helper checks,
table destinations and frame bytes. [offline.log](offline.log) records
both comparisons. Controls reject a flipped bit in every body and
table byte, changed extent, shifted destinations, incorrect symbols,
addends, and unwind pointer shifts. These two dependency windows do
not close first-party identity. Full tree and allocator semantics,
the concrete payload types and transitive data and unwind relationships
remain open. Next compare the shared tree cursor at 0x51dcf80 with
the compiled dying_next and check the two exceptional exits.

## Reproduction

Run from the repository root on Linux x86-64 with Python, Capstone,
pyelftools, Cargo and rustc 1.95.0. No captured binary or built object
is executed.

    p=research/work-items/RE-006-i3915-cursor-events
    mkdir -p work
    python3 "$p/verify.py" >work/cursor-events.log
    diff -u "$p/offline.log" work/cursor-events.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

The verifier pins consumer.rs and release.py. It calls the existing
[flush probe](../RE-010-i3919-exchange-flush-records/probe/) preparation
and [object builder](../RE-010-i3919-exchange-event-append/census.py)
under work/ with the following command per target directory.

    RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all" cargo +1.95.0 rustc -j 4 --quiet --release --offline --locked --manifest-path "$probe/Cargo.toml" -p exch --lib --target-dir "$dir" -- -Csave-temps

The profile uses opt-level 3, overflow checks, 16 codegen units and
ThinLTO. Use --write for recording. Use --register for the existing
orderbook registration tool and then run make catalogue.
