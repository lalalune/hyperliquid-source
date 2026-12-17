# RE-010 #3914 — NonceSetDe array allocation and count

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `l1-shared`. PR 11149's downstream nonce experiment supplied the
two outer caller leads. Only static inspection of #115 and independently
authored offline checks were used. The existing
[ordering packet](../../RE-001-node115-nonce-ordering/README.md) identifies
the calls and leaves the providers open. The parent packet checks ordering
after decoding. This probe follows the three binary readers into allocation.

## Observations

All addresses are linked ELF VAs. Subtract 0x1000 for .text file offsets.
For .rodata use the VA directly. The probe checks unwind extents and the
actual name loads, lengths and direct calls. Extents alone imply no ownership.

| Caller | Reader (3,627 bytes each) | Dispatch table | Selected bytes equal to first reader |
|---|---|---|---|
| 0x2923c30 | 0x17ca720 | 0x49f898 | 607/607 (reference) |
| 0x4227d30 | 0x2f44ba0 | 0x646ba0 | 591/607 |
| 0x5b07c50 | 0x47c1ba0 | 0x7ed380 | 592/607 |

Each caller passes the ten bytes `NonceSetDe`, so the reader's comparison
against `_ExtStruct` falls through. In the first reader, fixarray uses the
low nibble at 0x17ca81c. The signed table entries for 0xdc and 0xdd lead
to 0x17cabe0 and 0x17cab58. These check remaining bytes, load big-endian
16- and 32-bit counts and join at 0x17ca93e. With the 16-bit depth field
at +0x22 greater than one, the decrement passes both checks.

* At 0x17ca95a unsigned CMOVB selects min(EBP, 131072) into R12D.
  Zero skips allocation. Otherwise the argument to slot 0x64df480 is
  eight times that minimum, at most 1 MiB. EBP retains the full count.
* Following a tag-9 element result, 0x17caa70 compares length and capacity.
  Equality calls slot 0x64e2620 and reloads both before the append. The
  store at 0x17ca9c8 uses an eight-byte stride. DEC EBP at 0x17ca9b2 and
  TEST EBP at 0x17ca9cc control repetition.

Thus 131072 bounds the initial reserve. A successful array32 path with
131073 elements still processes the last entry. This inference assumes
successful reads and allocation. The growth helper's precise policy,
error handling and upstream input limits remain open.

## Reproduce from the repository root

```sh
make index fde-index
d=research/work-items/RE-010-node115-l1-shared-closure/nonce-array-reserve
python3 "$d/probe.py" > work/nonce-array.log
diff -u "$d/offline.log" work/nonce-array.log
CARGO_TARGET_DIR=work/nonce3/target cargo test --offline --locked --manifest-path src/l1-shared/Cargo.toml --test integration nonce_set_ -- --test-threads=1
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[Raw log](offline.log) includes GNU objdump instruction bytes for the first
reader (symbol annotations removed), versions, selected hashes and six
in-memory corruption rejections. Only four disp32 fields at reader offsets
0x139, 0x25f, 0x32e and 0x35e are rebound after validating three dispatch
destinations and the identical allocation, element and growth slots.
Both peers then match all 607 bytes across seven disjoint spans. This is
a target-to-target comparison. A separate exploratory Rust wrapper using
an opaque provider and standard allocator measured 380 bytes against 353,
so no compiled match, registry change or gate credit is claimed.

[Offline tests](tests.log) record the base and updated main revisions.
The same filter passed one test before and two after. The new test checks
the current Rust post-decode boundary with 131073 ordered values and a
duplicate at index 131072. It does not exercise a wire decoder. Next,
identify the growth slot's implementation and validate its capacity update.
