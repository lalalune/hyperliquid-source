# RE-007 #3916 · Spot price selection and two-leg scaling

Component `risk`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. MIT reconstruction.
All addresses below are ELF virtual addresses, with exclusive ends.

Can the 13 register differences at `0x3bf61d0` be eliminated while compiling
the real scale calculation and map probes together? The new selector agrees
on **836/836 bytes after placement**. It also agrees on 760/760 bytes before
placement outside its 19 four-byte RELA fields. Only this one previously
unmatched risk window is proposed for replacement. No gate change.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0, pyelftools
0.32 and Capstone 5.0.6. The [offline log](offline.log) gives exact versions.
No node, visor or network operation runs. The executable tests use a Rust
price fixture. The real order-book reader is checked separately as code.

```sh
P=research/work-items/RE-007-risk-spotprice-115
rustfmt +1.95.0 --edition 2021 --config skip_children=true --check "$P/route.rs" "$P/fixture.rs"
python3 -B "$P/verify.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

[build.py](build.py) stages the [book-chain rows](../../../src/node115-risk-book-chain/src/main.rs)
and the [asset product and metadata accessors](../RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src)
in each of two new temporary roots under `work/`. In a temporary copy of
the book-chain manifest, indexmap 2.10.0 and equivalent 1.0.2 remain fixed.
The only lock change allowed by the verifier is hashbrown 0.15.4 to 0.15.2.
All three are unmodified vendored sources, retaining upstream licenses.
Cargo resolves offline in an empty home, then builds with `--locked --release -j1`.
Patching with absolute paths outside the temporary workspace changed Cargo
crate metadata across checkouts. That could swap the two `get_index_of`
symbols and their raw CIE back-distances (0x390 and 0x3cc). All code bytes
and placed FDEs stayed equal. Each build now copies the three dependencies
under its temporary workspace, uses relative patch paths and remaps the
two vendor prefixes to their #115 diagnostic spellings. The verifier requires
byte-identical objects in two different build paths. For every FDE, it
also checks the raw CIE pointer against the record boundaries and stores
both object offsets. Neither lookup ordering nor any CIE byte is masked.
The driver records the exact remaps, compiler options and input digests.
[verify.py](verify.py) uses `--emit=obj`, checks all retained files by
default, and regenerates only the binary evidence and report with `--write`.

## Observations and inference

The [previous comparison](../RE-007-risk-spot-price-route/README.md) yielded
754/836 raw equal bytes and 747/760 outside relocations. Reusing the
`Vec::get` accessor in the combined build still yields that exact source
body. Explicitly checking the length before borrowing the token and inlining
the access reproduces the count in R8 and base in R9 at `0x3bf638d` and
the second list pointer in R8 and count in R9 at `0x3bf643d`. The paired
tests keep the same compiler, dependencies, layouts and caller. This is
one compatible source expression. The original source spelling is unknown.

* The caller loads R13 through GOT `0x64e78d0` at `0x3bf4db2`. At
  `0x3bf4e32` it passes the receiver, token and context, calls R13 and
  tests RAX for zero. Zero token or a matching three-map chain short-circuits
  before reading the metadata. The final row compares its word at +48 with
  the first map value. The 24- and 120-byte bucket probes have identical
  symbol stems and extents. Their compiled code distinguishes them.
* Token rows have stride 344 and hold the pair-list pointer and count at
  +88/+96. The first listed 32-byte pair with a zero second word wins.
  The direct tail at `0x3bf6406` and the reader pointer at `0x3bf6471`
  both use GOT `0x64e4e90`. The candidate uses a vector of 288-byte books
  for the third argument, consistent with the
  [order-book reader](../RE-006-node115-orderbook-fde-rebuild/README.md).
* Otherwise only the first pair selects a bridge token. The bridge search
  is direct only. Its price is read first, the original pair second.
  At `0x3bf64ab`, the product receives these unsigned words, the original
  pair index and receiver +16. The divisor is ten to the bridge token's
  wei-decimals minus size-decimals, read at +73 and +72. If the product
  overflows, divide an exactly divisible operand first, else truncate the
  larger operand before multiplying. A second overflow returns zero.
  Negative or overflowing decimal exponents reach the scale unwrap.
  Field names and units follow the asset reconstruction.

## Placement and comparison

[records.json](records.json) contains address witnesses, relocation
and mismatch offsets, normalized symbol roles, SHA-256 values, unplaced FDEs
and the shared CIE. [route.bin](route.bin) is the unplaced compiler section.
[helpers.bin](helpers.bin) concatenates the five other unplaced sections
in table order. [placed.bin](placed.bin) is the compiler route with its
19 RELA fields bound from disjoint callers. The final comparison has no masks.

| Function | Start | Unplaced raw equal | RELA fields | Placed equal |
| --- | --- | ---: | ---: | ---: |
| Spot selector | 0x3bf61d0 | 767/836 | 19 | 836/836 |
| Scaled product | 0x3c201e0 | 397/421 | 6 | 421/421 |
| IndexMap hash | 0x47172c0 | 367/371 | 1 | 371/371 |
| Short bucket lookup | 0x3ed2180 | 212/244 | 8 | 244/244 |
| Asset bucket lookup | 0x3ed2b10 | 212/244 | 8 | 244/244 |
| Standard library writer | 0x45927a0 | 471/471 | 0 | 471/471 |
| Total, one Rust object | | 2,426/2,587 | 42 | 2,587/2,587 |

The linker calculation uses symbol or GOT slot plus the recorded -4 addend
minus field VA. PC32 references to diagnostics require all 24 descriptor
bytes, the source file relocation, the #115 RELATIVE addend and filename
content. Eight distinct descriptors match. In particular the hashbrown
line coordinates are 88, 89 and 1886. The prior 0.15.4 dependency gave
90, 91 and 1919 even when its lookup instructions matched.
The second key width keeps the library writer shared. A single integer
width alone previously emitted a 355-byte hash instead of 371.

The book-chain FDE at `0x3c09af0` binds the three map callees. Other
witnesses include `0x3c4a168` for the product and `0x22e81f1` for the
price slot. The verifier requires complete instruction decoding from
each witness's FDE start and repeats placement discovery with all six
measured code ranges inaccessible. This is a consistency check using
known outside references. The witnesses were selected with knowledge
of the earlier route analysis. No measured displacement supplies its
replacement bytes.

All six complete compiler symbols have matching #115 FDE extents. The
selector spans VA `0x3bf61d0..0x3bf6514` and file offsets
`0x3bf51d0..0x3bf5514`. The verifier checks all CIE and FDE bytes including
padding after computing CIE back-distances and PC-relative start fields.
There are no LSDAs in these six FDEs. The selector has 217 instructions.

## Evidence

Change types: non-ui

Test results: Running the commands above against the stated base plus this
packet on Linux x86-64 gave two agreeing builds and 11 passing [tests](fixture.rs).
They cover map suppression, empty paths, direct priority, order of reads,
missing token and bad pair indices on both legs, decimal scale boundaries,
and product overflow and truncation. The old accessor still reproduces
the old residual. All 13 register changes, 19 displaced selector fields,
42 individual +8 placement changes, swapped lookup, damaged CFA, diagnostic
line, filename and reader GOT binding are rejected.

Proof of change: [route.rs](route.rs) joins the selector, real product and
map implementation. The table above gives full extents with all branches.
The raw comparison and former failure remain in [records.json](records.json).

Runtime logs: [offline.log](offline.log) records the checks and retained
hashes. Only the independent Rust fixture binary executes.

## Limits and next step

The order-book reader `0x3c11570` is an external Rust ABI declaration in
this object. Its archived code agrees on 805/871 raw bytes and all 799
outside 18 relocation fields. Three panic callees agree with their archived
placed bodies. This comparison leaves the reader's transitive calls, its
unwind paths, complete receiver layout and final whole-program link open.
The next question is whether the price reader can share this typed receiver
and book layout in one linked build. No helper or shared data is counted
again as risk coverage.
