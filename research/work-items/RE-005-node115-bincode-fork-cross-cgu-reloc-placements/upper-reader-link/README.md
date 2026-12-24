# RE-005 #3907 · Can one PIE link reproduce both upper scalar readers and all their calls?

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 60ec7a248f7f44130c846f712942d8bd621179e3. Static comparison only.

## Result

The parent comparison resolved fields separately and used the u32 slow
reader as an anchor for the common error slot. Here LLD allocates the
slots and applies every relocation in one link. The input script specifies
only section positions and roots. It supplies no symbol values, instruction
bytes, table cells or GOT entries. The compiler and linker never read #115.

| Inferred role | ELF VA | Full FDE bytes | Jump table VA |
| --- | --- | ---: | --- |
| u32 fast | 0x5821150 | 243 | 0x935bcc |
| usize fast | 0x5821340 | 229 | 0x935bec |
| u32 slow | 0x5822490 | 293 | 0x935c14 |
| invalid discriminant | 0x5822700 | 14 | none |
| usize slow | 0x5822710 | 316 | 0x935c34 |

1,043/1,095 text bytes agree before linking and 1,095/1,095 after,
without masks. All sixteen signed relative table cells agree (64 bytes).
The three zero-initialized GOT cells at 0x64e7f70 agree (24 bytes), as do
their ELF64 RELATIVE offsets, types and addends. The twelve RIP-relative
calls comprise two slow paths and ten error calls, all reaching those
linked definitions. Moving only the GOT by eight bytes changes thirteen
text bytes across the four readers. The helper and tables are unchanged.
The log retains full target bytes, object text, differences, call
instructions, resolved VAs, case destinations and the failed layout.

## Reproduce

From the repository root with work/ present, Python 3.12.3, Capstone
5.0.7, rustc 1.95.0 and bundled LLD 22.1.2 on x86_64-unknown-linux-gnu

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/upper-reader-link
    python3 -B "$d/compare.py" >work/upper-reader-link.log
    cmp "$d/offline.log" work/upper-reader-link.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Two temporary builds of the parent MIT harness caller_a.rs and fork
rlib agree in full object and PIE hashes. Direct rustc, edition 2021,
opt-level 3, overflow checks, v0 symbols, no Cargo dependencies. See
compare.py for arguments. The comparison uses the authenticated ELF
section mapping and parsed .eh_frame extents. Both images stay unexecuted.

The VAs are layout inputs. No claim about original compilation units,
unwind equivalence (discarded in the probe), other readers, or complete
ELF identity. No new window or gate requested. Next test whether the
lower copy can use separate error slots for the same helper.
