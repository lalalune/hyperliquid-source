# RE-006 / 3916 · Open-order UserData pretty JSON writer (0x44851c0)

Orderbook code found from the risk 3916 part list. Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Registry: The registered window for this extent is node115-harness-rematch-map-writers-44851c0 (packet RE-002-node115-harness-rematch-map-writers, same body). This packet is an independent reproduction and adds no window or credit.
Addresses are ELF virtual addresses in hex, ends exclusive. Static analysis only. No gate change.

| Function | Bytes | Raw equal | Equal outside relocation fields | Relocations |
| --- | ---: | ---: | ---: | --- |
| 44851c0..448548c | 716 | 660 | 656/656 | key literals `e`, `a`; calls 4649110, 4667d20, 43bd910 (5); GOT memcpy, serde_json `Error::syntax` 5c54800, add/sub overflow panics 1681da0/1681e40; serde_json ser.rs Locations 2022:9 and 2032:9 |

[verify.py](verify.py) builds the [probe](probe/) workspace twice from clean (Rust 1.95.0, ThinLTO,
opt-level 3, overflow checks, tikv-jemallocator 0.6.0, the repository vendored serde 1.0.229,
serde_json 1.0.154 and indexmap 2.10.0, all dependencies from repository paths, offline and locked).
It checks that both builds are identical and compares the function with node 115 outside its 15
relocation fields. It also checks every relocation destination in the target: the FDE of each direct call, the
GOT relocation of each indirect one, the bytes of both key literals and the file, line and column
of both Locations. Eleven corrupted inputs are rejected. The serde_json source path is remapped to
`/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json`, the path node 115 records. The raw output is
[offline.log](offline.log). `tests/test_user_data_pretty_115.py` rechecks the committed body
against the binary without building.

# # Observations

* One direct caller, 466c7dd in the map writer 466c4b0..466cb67. That writer is called from
  44855a0, registered by orderbook as the `user_to_data` field writer of `open_order_tracker`
  ([RE-006-i3915-order-pretty](../RE-006-i3915-order-pretty/README.md)).
* PrettyFormatter object: indent increment with the ser.rs 2022:9 overflow check, `{`, then the
  empty-struct path when the words at +0x30 and +0x48 are both zero. It writes `}` directly and
  stores the Compound tag and state as one word.
* Key `e` (1 byte at 7d0bd9) with the value at +0x48, written through 4649110. That function is a
  `serialize_entry` shared by 17 callers, and it formats the qword at its value pointer as a decimal
  integer. It is skipped when the word is zero.
* Key `a` (1 byte at 7d098e) with the value pointer +0, written through 4667d20 (1706 bytes, one
  caller). That function writes a sequence of pairs, with keys through the u64 writer 37be790 and
  values through 4484470. It is skipped when the word at +0x30 is zero. That word is the entry count of an
  IndexMap whose entry vector follows its hash table.
* SerializeStruct::end: newline, indentation by repeated memcpy of the indent string, `}`, with
  the ser.rs 2032:9 underflow check.

# # Inferences

* The type is `UserData { e: u64, a: SeqMap<_, _> }` with `skip_serializing_if` on both fields,
  in that declaration order. It matches the `UserData { a, e }` field set the existing state readers
  decode (for example RE-001-node115-foundation-p07-json-newtype-maps). The writer shows `e` first.
* Three source shapes were needed in exploratory builds (not part of the committed evidence) and are
  recorded as harness facts, not as proof of the original code. (1) `SeqMap` lives in its own crate with an `inline` `Serialize`. Without that, ThinLTO
  imports the small `serialize_entry` and inlines it into this function. (2) The `e` predicate is a generic
  `is_default` (`*x == T::default()`). With a monomorphic `*x == 0` the empty
  path is merged through a phi instead of jump-threaded. (3) The `book` crate uses 4 codegen units.

# # Unknowns and limits

* `PerpData`, the key types and the `SeqMap` name are stand-ins. They shape only the callees
  4667d20 and 4484470, which are not compared here.
* The original names of the struct, the fields beyond the observed keys and the predicates are unknown.
* Ownership is orderbook by the caller chain. The function was on the risk part list by address
  proximity only, so this window is not risk credit.
