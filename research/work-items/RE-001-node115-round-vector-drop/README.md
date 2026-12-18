# RE-001 #3929 · Vector and map cleanup at 0x1d93930

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2cae1ee02c. Static analysis only. Foundation allocation,
rust-core dependency. Which aggregate drop explains this empty S3 row
and both of its out-of-line unwind cleanups?

## Observations

The FDE at 0x10af738 covers [0x1d93930, 0x1d93aaf). Its 52 LSDA
bytes at 0x1c7ef8 equal the compiler output. So do the function
length, augmentation size and CFI instructions, ignoring trailing
DW_CFA_nop padding. CIE, PC and LSDA pointer encodings are retained
separately. The following direct transfers in .text were checked by
decoding from the start of each caller FDE.

| Caller | Sites |
| --- | --- |
| 0x1d7f620 | 0x1d865f2, 0x1d901df, 0x1d90e05, 0x1d92117 |
| 0x1d990c0 | 0x1d99989, 0x1d99dfd |
| 0x1da1a60 | 0x1da1a95 (tail jump) |
| 0x1f2bd40 | 0x1f2ef24, 0x1f2f04d |
| 0x1f8c2f0 | 0x1f8d216 |

The first call at 0x1d93941 passes the original pointer to 0x1da8da0.
The loop loads +80 and +88, advances by 104, and calls 0x22fc4b0
for each row. A zero word at +72 skips release. Otherwise capacity
times 104 gives the allocation size. The final field at +96 tests
signed overflow on negation. A nonempty ring scales capacity by 24.
The tree path initializes a two-ended iterator and calls 0x2447f90
until the returned pointer is null.

On header failure the call at 0x1d93a49 passes +72 to 0x1d9ca90.
On row failure the loop at 0x1d93a60 advances over the remaining
rows and releases the allocation. Both paths reach 0x1d93a96,
passing +96 to 0x1d95b80 before resuming unwind.

## Interpretation and boundaries

The Rust 1.95.0 probe uses core::ptr::drop_in_place with the
[round row model](../RE-009-node115-abci-round-map-cleanup/README.md)
and repository L1Map. The header follows the
[string and map comparison](../RE-002-node115-l1map-result-drop-glue/README.md).
The two padding words represent unknown bytes. The final key and
value are layout representatives. A 20-byte combined field width
and eight-byte alignment are consistent with 0xe8-byte leaves and
24-byte ring entries. Neither field types nor a unique domain owner
are established. The existing generic vector registration's symbol
name alone cannot identify the payload.

| Body | Raw equal | Equal outside fields | Fields | New coverage |
| --- | ---: | ---: | ---: | ---: |
| 0x1d93930 | 343/383 | 335/335 | 12 | 383 |
| 0x1d9ca90 | 150/172 | 148/148 | 6 | 0 |
| 0x1d95b80 | 164/171 | 163/163 | 2 | 0 |

All fields are zero-filled four-byte object PLT32 or GOTPCREL
operands with addend -4. Each symbol role and target operand is
checked separately. The two nested comparisons also point to
0x22fc4b0 and 0x2447f90 respectively. GOT slots 0x64df4a0 and
0x64df4c0 resolve to 0x635de30 and 0x1680cab, and 0x63f0a50
is the _Unwind_Resume PLT entry. No vtable or literal reference
occurs in the registered body. Three other FDEs match under
the root mask, at 0x187a800, 0x1880160 and 0x1d98f40. Each
uses a different header cleanup and already has a nonempty S3
attribution. They are excluded.

This build's header and pair helpers measure 516 and 290 bytes
against 333 and 248. The tree iterator has the right length but
only 145/938 raw bytes agree and differences remain outside fields.
The verifier checks existing target hashes for all three destinations.
Their local bodies remain open, along with indirect callers, full
unwind linkage, whole-program placement and component identity.

## Replay

From the repository root with cached locked crates, pyelftools and
Capstone, run

```
p=research/work-items/RE-001-node115-round-vector-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/round-vector-drop.log
diff -u "$p/offline.log" work/round-vector-drop.log
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The script builds the locked allocator and runs two ThinLTO
comparisons with four codegen units and linking disabled. It checks
the full symbol, source relocations, target digest, FDE, S3 ledger,
registry pins and overlap. A third build with the vector shifted
eight bytes retains length and field count but agrees on just
213/335 unmasked bytes. Truncation, an opcode mutation and redirects
of all 20 operands are rejected. See census.json for source inputs,
masks, caller bytes, twin destinations and unwind bytes. bodies.bin
concatenates the three unplaced sections in table order.
To regenerate in a scratch checkout, run the same script with
`--record`, then `--register` and `make catalogue`.
