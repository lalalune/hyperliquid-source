# RE-006 #3915 · Order and modify content readers

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1ea4c907f5. Do the compiled content readers place across the
two address groups, including the nested order in a modification?

## Observations

ELF VAs. The names and error types below are inferred from the locked
RE-008-fam-a-order-decoders/wires harness. All three ModifyWire readers
refer to the 2-element struct description, call a reader for a 7-element
OrderWireSerde, then call through GOT slot 0x64e4cf8 to 0x3b83d70.
The shared target at that slot has 417 bytes. The harness conversion
TryFrom has 447, so its semantics remain open.

| Error | ModifyWire | Bytes | Call site | OrderWireSerde | Bytes | Table base |
|---|---|---:|---|---|---:|---|
| MessagePack | 0x20be860 | 3978 | 0x20bec59 | 0x205bdd0 | 9426 | 0x5dd1fc |
| MessagePack | 0x39bee00 | 3978 | 0x39bf1f9 | 0x3a780c0 | 9426 | 0x7a9708 |
| JSON | 0x399ec30 | 2949 | 0x399efb5 | 0x3a67640 | 7077 | 0x7a9224 |
| JSON | — | — | — | 0x20d33f0 | 7077 | 0x5df6dc |

Each of the four order readers addresses its own 212-byte block.
The object has PC32 references with addends -4, 56, 96 and 176 to
one section. After accounting for the end of each operand these select
bases 0, 60, 100 and 180. Each table uses offsets relative to its own
base. In particular the first group yields 0x5dd1fc, 0x5dd238, 0x5dd260
and 0x5dd2b0, consistent with the
[asset key evidence](../RE-005-node115-order-signing/asset-3912/README.md).
The replay places the table section from object relocations and checks
every destination is an instruction boundary. The ModifyWire tables
each have 15 entries. incoming.txt lists 19 direct references from
a .text rel32 scan, checked with Capstone from caller FDE starts.
The three internal calls must agree with the corresponding object
symbol and body. No lower JSON ModifyWire placement is claimed.

## Reproduce

Use Linux x86-64, GNU c++filt, rustc 1.95.0, pyelftools 0.33 and
Capstone 5.0.7. First run the build loop through `done` in the
[reader packet](../RE-006-order-readers-19c5200/README.md#reproduce)
to prepare the allocator archives and clock objects. Then from the
root build the existing wires harness with ThinLTO and overflow checks.

```bash
set -eu
p=research/work-items/RE-006-wire-content-205bdd0
q=research/work-items/RE-008-fam-a-order-decoders/wires
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
  d="$PWD/work/book-$i"
  jem=("$d"/allocator/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
  test "${#jem[@]}" = 1
  CARGO_TARGET_DIR="$PWD/work/wires-$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 rustc --bin deps_content_bin --manifest-path "$q/Cargo.toml" \
    --release --locked --offline -j 5 --target x86_64-unknown-linux-gnu -- \
    -Clink-arg="${jem[0]}" -Clink-arg="$d/clock.o"
done
python3 -B "$p/wire.py" work/wires-a work/wires-b >work/wire-content.log
cmp "$p/offline.log" work/wire-content.log
python3 -B -m unittest tests.test_fam_a_order_decoders_115
```

Use --generate to regenerate windows.json and bodies.bin, or --register
followed by make catalogue for fam-a-order-decoders.json.

## Bounds and controls

The paired builds agree on 16 deps_content objects and the serde_core
object providing the BoolVisitor expected-text literal. Four distinct
raw bodies account for seven physical FDEs, 41,312 of 43,911 bytes
equal before placement. layout.txt records the target-derived address
of each symbol at first use by function size and field offset, in
ascending VA order within each size. The replay reuses bindings and
applies 715 ELF RELA fields to object bytes. All 43,911 bytes agree
without masks. It rejects extent changes, each one-byte mutation,
each shifted binding at a field and corruption of every dispatch entry.
The replay checks CFI and LSDA via the reader packet, vtable references,
formatter literals and source locations with the observed vendor prefix.
offline.log records the differences, bindings and hashes.

This upgrades seven existing windows. The target provides layout,
so the result cannot predict an independent final link. Ten distinct
helper destinations have length gaps listed in SIZES. OrderId helper
0x269f230 also differs at byte 295 outside relocation fields. Other
helper comparisons allowing relocation fields and the allocator ABI
mapping receive no additional credit. Indirect callers, complete
exception and data identity, other readers and whole-ELF identity
remain open. Static analysis only.
