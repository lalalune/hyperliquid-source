# RE-010 #3919 | Exchange map collector cleanup order

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe base revision `9ec2f51b628d39a246e53034d4d8615eabf02e06`.
Component `exchange`. Two complete relocation-qualified .text FDEs.
The LSDA difference below keeps unwind equivalence open. No gate requested.

## Evidence

ELF VAs, exclusive ends. Each row follows two direct E8 calls. The middle
functions are the existing Result collectors, excluded from the byte count.

| Handler FDE start | Call | Result collector | Call | L1Map FDE | Raw equal | Equal outside relocations |
|---|---|---|---|---|---:|---:|
| 0x2c59960 | 0x2c5b781 | 0x2784fc0 | 0x278502a | 0x2cfb5e0..0x2cfb744 | 318/356 | 316/316 |
| 0x28cd7a0 | 0x28d2835 | 0x27854b0 | 0x278550f | 0x2cfcf00..0x2cfd051 | 299/337 | 297/297 |

Handler attribution follows [outcome operation 3](../RE-010-node115-outcome-handlers/README.md)
and [vote_global](../RE-010-node115-action-wire-mapped-inventory/inventory.tsv).
The second chain extends the [outlined Result collector](../RE-010-i3919-exchange-l1map-try-collect-outlined/README.md)
to the vote handler. The scans found one direct call per collector. Indirect
callers remain possible. The verifier pins both chains, each enclosing FDE,
and the complete target and compiler bytes in census.json and bodies.bin.

Observed control flow in both bodies skips sorting at lengths 0 and 1,
selects insertion at 2 through 20 and drift sort from 21, then compares the
**deduplicated** count against 64. The ring path calls shrink_to with zero
through 64 rows. Above 64 the tree path constructs the end pointer at
40 or 32 bytes per row and writes the high-bit niche. These boundaries
are checked by comparing every instruction byte, including the immediates.

| Role inferred from compiler symbol | Outcome | Vote |
|---|---|---|
| Vec collect | 0x2360b40 | 0x237d110 |
| dedup_by | 0x2319fe0 | 0x231a5e0 |
| BTreeMap collect | 0x23a69c0 | 0x23a59b0 |
| VecDeque shrink | 0x24d3bd0 | 0x24d29b0 |
| insertion | 0x26cdd20 | 0x26cf430 |
| driftsort GOT and RELATIVE value | 0x64e7fc8 → 0x4f44320 | 0x64e8030 → 0x4f3c480 |
| Vec cleanup | 0x2ddf890 | 0x2e04250 |
| VecDeque cleanup | 0x2de4d20 | 0x2dda400 |
| resume, twice | 0x63f0a50 | 0x63f0a50 |

## Implementation and controls

The MIT Rust probe reuses the earlier outlined probe's generic map,
allocator, String iterator and error layout. It instantiates another sort
upstream and adds a 0x50-byte opaque iterator yielding Result rows for the
outcome path. The two shunts occupy 88 and 80 bytes. A u64 key paired with
(u64, String), and a String paired with u64, are layout hypotheses.
The probe sorts stably and swaps on equal keys to retain the last value.
The default builds of the dedup callees independently match 376/376 and
422/422 bytes outside GOT fields, including bcmp for the String key and
sized deallocation. Both are unclaimed controls. Neither helper contributes
a new registry entry. Their ExtTSP builds have different extents (372 and
422 bytes), so this is not one matched call graph.

Default block placement reverses the two landing pads. The two stack
displacements differ at offsets 321 and 342, or 302 and 323, and the drop
relocations also reverse. ExtTSP resolves both differences. This demonstrates
a compiler configuration, without establishing the historical flags.
Each new comparison masks nine PLT32 and one GOTPCREL operand, four bytes
each, addend -4. Each is checked against its symbol role and linked
destination. Toggling bit zero at every byte, renaming each symbol and
changing either extent by one byte all fail. No instruction or branch
bytes are normalized. No data or vtable references occur beyond the GOT
calls in these two bodies.

The FDE instruction streams agree after trailing DW_CFA_nop padding.
The target LSDA maps shrink and drift to the ring and Vec pads respectively.
The object agrees there but adds Vec cleanup over offsets [109,119) or
[97,107) around dedup_by. The target has no cleanup there. Full CIE,
personality and linked exception-table identity remain open. The next
question is whether the actual Vec collectors at 0x2360b40 and 0x237d110
can replace the opaque iterator contracts. Full helper equivalence,
original type names, component denominator and whole-ELF identity remain open.

## Reproduce

From the repository root on Linux x86-64 with pyelftools and rustc 1.95.0,
run the following. The first run in a fresh checkout uses three independent
target directories under work/exchange115/map-cleanups. Cargo builds the
locked two-crate probe offline, release opt-level 3, overflow checks on,
16 codegen units, ThinLTO, five jobs maximum. The two matching builds add
`-Cllvm-args=-enable-ext-tsp-block-placement`. The exact rustc invocation
and unresolved-symbol linker option are in census.py. Nothing compiled or
captured is executed. Use --save only to regenerate the archived comparison.

```sh
d=research/work-items/RE-010-i3919-exchange-map-cleanups
python3 "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2cfb5e0 --stop-address=0x2cfb744 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2cfcf00 --stop-address=0x2cfd051 artifacts/node/115/hl-node
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Existing coverage and new constraints

The [foundation probe](../RE-001-node115-base-l1map-from-iter/README.md)
already registers both intervals in exchange-p01.json with Box<str> keys.
Keep those records as the sole candidates. Here the direct call chains and
the compiled deduplication bodies discriminate between the two key layouts.
In particular 0x2319fe0 compares integer keys, whereas 0x231a5e0 has a
bcmp operand. A shared constructor shape alone cannot establish a String
key for both. The [helper comparison](../RE-010-i3919-exchange-collector-frames/README.md)
tests the corresponding cleanups and rejects alternate matching placements.
