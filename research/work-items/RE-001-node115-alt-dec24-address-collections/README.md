# RE-001 node #115: address set, row clone and low-level entries (foundation-alt, Dec 24)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: which source forms give the unmatched collection helpers around the record writers at 0x50fc360 and the
caller 0x4d55cc0?

## Result

| Start | Bytes | Raw equal | Function | Dependency |
|---|---:|---:|---|---|
| 0x5349620 | 454 | 411 | `BTreeSet::from_iter` over an array of 20-byte addresses | rust-alloc |
| 0x5a329e0 | 505 | 498 | closure: entry of an address in an `L1Map` if its level is at most 100 | none |
| 0x5b431e0 | 551 | 526 | `Vec::clone` for a 144-byte row with a text | rust-alloc |
| 0x5b7ca10 | 621 | 585 | `Vec::from_iter` over the entries selected by the closure | rust-alloc |

Four complete `.eh_frame` functions, 2,131 bytes. All bytes outside the recorded relocation fields are equal, each
field resolves to the address bound to its symbol in [cases.json](cases.json), and unwind programs and exception
tables are identical. Three are standard-library code for types of the node and are registered as `rust-alloc`. The
closure is the only one with logic of its own.

## Observations

* 0x5349620 calls the short sort at 0x53e5830 with two arguments. The other two of `insertion_sort_shift_left` are
  constant and were removed, so that sort is private to the unit of `from_iter`. The long sort at 0x36f6870 is reached
  through the GOT and lies in another part of the file. Both follow if an upstream crate already sorts addresses.
* The row of 0x5b431e0 starts with two pairs of tag and number, then the text at +0x20. rustc puts the field with the
  most unused values first, and only `Option<f64>` has more of them than the capacity of a `String`.
* 0x5a329e0 reads the map at +0x128 of the captured structure. Its value has 24 bytes, begins with a signed number and
  is returned whole, together with the address, if that number is at most 100.
* 0x5b7ca10 iterates over a `BTreeSet` and keeps the captured reference behind the 72-byte iterator.

## Limits

* Field names, `State`, `Entry`, `Row` and the meaning of the number 100 are not known. Of nine spellings of the closure
  tried, three give the target; the simplest is used.
* The array length of 0x5349620 is not visible in its code; the harness uses 2.
* Codegen-unit counts (4, 16, 6 and 7) and the function `other` in `sets` only arrange codegen units. The closure and
  its collector match in different builds of the same source.
* Called functions are bound by address and are not compared here. The allocator is a shim with the call shape of
  jemalloc; its symbols are never linked.

## Reproduce

From the repository root, rustc 1.95.0. No `Cargo.lock` has a registry entry. `--rebuild` makes each of the four builds
twice, each time with a new empty `CARGO_HOME`, and requires equal functions.

```sh
p=research/work-items/RE-001-node115-alt-dec24-address-collections
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec24_address_collections_115.py
```

`offline.log` holds the output.
