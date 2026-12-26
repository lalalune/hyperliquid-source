# RE-002 #11390 · Borrowed 32-byte rows at 0x2383660

Node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. All addresses are ELF VAs.

The [alloc inventory](../RE-002-node115-alloc-reference-inventory/inventory.tsv)
lists one call from the function at `0x2e1da10`. The direct call at
`0x2e1e61a` reaches `0x2383660..0x23837f3` (exclusive end).
[probe.rs](probe.rs) reproduces Rust's `Vec::spec_from_iter_nested`
specialization over a `FromFn` iterator. Its raw object hash begins
with the inventory's `6cb11e943a`.

## What the loops collect

The three input words are a cursor, a limit and a lookup context.
The first loop advances by 32 bytes, copies a row to the stack and
calls the [registered lookup](../../byte-windows/fp-consensus.json)
at `0x2e1f740`. A nonzero result skips the row. The first accepted
row causes an allocation of 32 bytes. At offset `+0x78` the collector
subtracts the stride from the advanced cursor and stores the resulting
pointer in the buffer. The extension loop makes the same lookup at
`+0xd1`, reserves additional space if necessary and writes pointers
with stride eight. The output owns a buffer of borrowed references.

The two maps in the probe give the lookup a by-value argument and a
nullable result. The model leaves the actual lookup algorithm and
application types open. The helper `all_refs` keeps a second user of
the same vector layout. Without that helper the code still matches,
but the object CFA entry has four additional trailing zero bytes.
The submitted build compares the entire CFA entry including padding.

## Two competing Rust expressions

* The direct `filter` control emits 394 bytes. It combines the initial
  and repeated length stores at the loop header. The node writes length
  one separately at `+0x91` and updates it at `+0x11a`.
* Using `Iterator::find` within `from_fn` yields 403 bytes and the same
  unwind records. It reads the context before the cursor and limit.
  This changes eight fixed bytes in the input loads at `+0x14..+0x1f`.
  An explicit loop using `next()?` reproduces their observed order.

These controls test code generation. The original source expression
and compiler profile remain unknown.

## Comparison and address bindings

[records.json](records.json) preserves compiler bytes, hashes, symbols,
RELA entries, unwind records and both controls. FDE `0x10ffa50` spans
403 bytes. The normalized CIE, CFA program, personality and four
call-site entries in the LSDA at `0x214968` agree.

| Comparison | Equal bytes |
|---|---:|
| Raw compiler object | 377 / 403 |
| Outside seven four-byte RELA fields | 375 / 375 |
| [Placed body](placed.bin) without masking | 403 / 403 |

The [driver](check.py) independently reproduces the reserve helper at
`0x231e050` in the same build, including 130 fixed bytes out of 142 and
its unwind data. The lookup address and extent come from the node.
The driver checks that both lookup relocations use the same destination.
The reserve, lookup and unwind addresses and three GOT slots are observed
inputs. The slot contents are checked. Each placed operand uses the symbol
or slot VA plus the RELA addend minus the field VA, as recorded in
[offline.log](offline.log). The link addresses are not predicted.
Only the collector adds a comparison window.

## Reproduce

From repository root with the pinned image, Python 3.14.5 and Rust
1.95.0 for x86_64-unknown-linux-gnu. The driver builds the
[allocator model](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
as an rlib. It requests objects using edition 2021, opt-level 3,
overflow checks, v0 symbols, five codegen units and ThinLTO.
It compares two independent builds and compiles both controls.
Neither the probe nor the node is run.

```sh
p=research/work-items/RE-002-i11390-borrowed-rows-2383660
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_borrowed_rows_2383660_115.py
python3 tools/byte_window_overlaps.py
```

The Python tests require no compiler. They check the saved objects,
bindings and registry, reject both controls, perturb every byte and
alter the relocation metadata and unwind records.
