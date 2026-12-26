# RE-002 #11390 · Vec element cleanup at 0x5b4ae00

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Addresses are ELF VAs.

The [alloc inventory](../RE-002-node115-alloc-reference-inventory/inventory.tsv)
identifies two callers and the raw hash prefix `c44fc7396d`. The
[probe](probe.rs) reproduces the entire 471-byte function at
`0x5b4ae00..0x5b4afd7` (exclusive end) with that hash prefix.
It models the element destruction phase of a vector with a 224-byte
stride. The callers handle the backing allocation separately.

| Direct call | Multiply by 224 | Tail jump through sdallocx slot |
|---|---|---|
| `0x4f2d407` | `0x4f2d418` | `0x4f2d428` |
| `0x4f3fd0c` | `0x4f3fd11` | `0x4f3fd2b` |

[check.py](check.py) checks both calls, both multiplications and both
RIP-relative jumps. The first caller reads capacity at +0 and only
frees a nonempty allocation. The callee reads length at +16 and the
data pointer at +8. Empty vectors return immediately.

## Layout evidence

The loop reads a discriminant at entry offset +32. Depending on the
variant it drops a byte buffer, calls the out-of-line payload destructor
or skips both. It then visits an optional tree set at +0. The cleanup
path at `0x5b4af87` tests the set before dropping the remaining entries
via `0x5b25ff0`. The [prior single-entry comparison](../RE-001-node115-p08-vote-entry-drop/README.md)
established both field offsets and the order of destruction.

The stand-in uses a nested enum with a vector payload and thirteen unit
variants. The enclosing enum can use otherwise invalid values of the
inner discriminant. An external callback represents payload destruction.
Field names, padding, the precise type of each plain field, and original
source syntax are unknown. The example is compiled to objects only.

Both controls have 471 bytes and identical unwind records.

* Removing one plain word reduces the stride from 224 to 216. Exactly
  four fixed bytes differ at `+0x35`, `+0x66`, `+0x7a` and `+0x1b8`,
  including the step in the cleanup loop.
* Removing one inner unit variant leaves the stride intact. Three
  fixed bytes change at `+0x25`, `+0x3e` and `+0x8a`, in the constants
  for discriminant selection.

## Byte and unwind comparison

[records.json](records.json) preserves compiler bytes, hashes, symbols,
RELA records, both controls and unwind data. FDE `0x13bc4e4` covers
the full compiler extent. CIE, CFA program, personality and the five
call-site records at LSDA `0x3f5a84` agree after the repository reader's
normalization. The same compilation reproduces two registered helpers.

| Function | Raw equal | Outside RELA fields | Placed |
|---|---:|---:|---:|
| Vector element cleanup | 443 / 471 | 439 / 439 | 471 / 471 |
| Entry drop at `0x5b25ff0` | 249 / 270 | 246 / 246 | 270 / 270 |
| Tree drop at `0x5242510` | 135 / 139 | 135 / 135 | 139 / 139 |

Only the first row adds a window. For all three bodies the driver checks
symbol roles, field positions, kinds, addends and zero placeholders.
Placement writes the observed destination plus the RELA addend minus
the field VA. The [placed caller](placed.bin) compares without a mask.
The driver checks both GOT slots against their contents.

The payload destructor at `0x5b24a50` and the iterator step at
`0x51dc470` use existing node destinations and extents. The payload
callback stands in for the [registered destructor](../../byte-windows/fp-action-wire.json).
The model's iterator step emits 673 bytes against 938 in the node.
Neither of these helper bodies is claimed here. All placement results
depend on observed link addresses.

## Reproduce

Run from repository root with the pinned image, Python 3.14.5 and
Rust 1.95.0 with the x86_64-unknown-linux-gnu target. The driver
builds the [allocator model](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
as an rlib. The probe uses edition 2021, opt-level 3, overflow checks,
five codegen units, ThinLTO, v0 symbols, inline threshold 350 and import
limit 45. These settings reproduce the observed inlining boundaries.
The node and the probe are never executed.

```sh
p=research/work-items/RE-002-i11390-vec-entry-drop-5b4ae00
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_vec_entry_drop_5b4ae00_115.py
python3 tools/byte_window_overlaps.py
```

The driver compares two fresh builds and rejects both controls.
The compiler-free tests replay the saved objects, check the shard
and perturb every code byte, every binding, RELA and unwind metadata.
