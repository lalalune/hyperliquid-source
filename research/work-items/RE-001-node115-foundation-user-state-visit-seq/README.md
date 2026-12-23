RE-001 #115: the borrow-lend UserState reader over a byte string
=================================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**3 new windows, 1,287 bytes (3 x 429). Every byte outside the 4-byte relocation fields is equal (1,203 bytes); 1,207 bytes
are equal without filling any field.** The functions are the derived
`<<UserState as Deserialize>::__Visitor as Visitor>::visit_seq` for
`SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>`, at 0x1814250, 0x2f99210 and 0x47eba60 (the three copies
of the state readers). Each refers to the text `struct UserState with 2 elements` itself. All 15 functions they call
that the build defines have the body of the compiled function.

Observations
------------

- #115 reads element 0 through 0x2757040 (one byte in, a 24-byte value out, Ok tag 9) and element 1 through 0x2724270.
- When the sequence is empty, element 0 takes a default whose third word is 0xf6401a: chrono's packed `NaiveDate` for
  1970-01-01 (0xf6401a >> 13 = 1970). That is `BucketCounter { n: 0, t: Time::default() }`, so element 0 is a
  `#[serde(default)]` `BucketCounter` and element 1 (`t`, token_to_state) is required: a missing element 1 calls
  0x17fbb40 with 1 (read as `invalid_length(1, ..)`).
- The copied harness (RE-001-node115-foundation-signature-visit-seq) declares `BoleUserState` with `t` first and `o`
  second. That build makes the reader 512 bytes and it matches none of the three starts (control in offline.log).

Inference
---------

- With the fields in the order `o`, `t` the reader is 429 bytes and equal outside relocations at all three addresses.
  The struct moves into a module `bole` so that its Rust name is `UserState`, like the text; the serde name was already
  `UserState` through `rename`. The module name is a choice of this harness, not something #115 shows.
- The owner table (RE-001-node115-function-owners) has only an inventory lead for these starts (`component:foundation`,
  "only this inventory lists it"), and says the type name `UserState` is not settled. The windows are registered under
  foundation, with the other `BucketCounter` readers. The type belongs to borrow-lend state, so the owner may move to the
  component that settles that type.

Also in the harness, not claimed
--------------------------------

- `UserData` has its fields in the order `e`, `a` here (the copied harness has `a`, `e`). Its byte-string reader is
  494 bytes like #115 0x184f9e0, 0x2fd6640 and 0x4827250 but differs in 14 bytes outside relocations (near.py): an
  rcx/rdx swap and two thread-local accesses that an object file has as GOT loads and the linked node has relaxed to
  immediates. No window is claimed for it.

Reproduce
---------

```
bash research/work-items/RE-001-node115-foundation-user-state-visit-seq/build.sh work/us/a 16
bash research/work-items/RE-001-node115-foundation-user-state-visit-seq/build.sh work/us/b 16
python3 -B research/work-items/RE-001-node115-foundation-user-state-visit-seq/replay.py work/us/a work/us/b
python3 -B research/work-items/RE-001-node115-foundation-user-state-visit-seq/replay.py
python3 -B -m unittest tests/test_foundation_user_state_visit_seq_115.py
```

`offline.log` holds the raw output of these commands and of the control build. Rust 1.95.0, 16 codegen units.
`replay.py`, `register.py` and `target.py` are those of the signature packet, with the shard name and window ids
changed; `starts.txt` holds the three starts.

Limits
------

- Only these three windows are claimed. The other readers in the copied harness are evidence of the earlier packets.
