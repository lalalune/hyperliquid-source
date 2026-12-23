# RE-007 #3916 · question description setter at 0x3c08d00 (unmatched same-extent candidate)

Component risk, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One previously unregistered FDE [0x3c08d00, 0x3c08e45), 325 bytes. The rebuilt
function has the same length but is **not byte identical**: two stores on the
too-long path come in the other order (9 bytes, see Comparison).

## Replay

Run from the repository root with Rust 1.95.0, Python 3.12 and pyelftools 0.33.
The node is static input and is never executed.

```sh
p=research/work-items/RE-007-i3916-question-description-setter
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_question_description_setter_115.py
```

The first export added `--write`. The verifier builds the [probe](probe/) workspace
twice in separate empty Cargo homes and target directories (lockfile, ThinLTO,
opt-level 3, overflow checks, 16 codegen units, CARGO_INCREMENTAL=0, indexmap
2.10.0 remapped to the `/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap` path that
#115 records). It takes `set_question_description` from the `exch` objects and
compares it with the node bytes. The `base` crate reuses the MIT map and
allocator stand-ins of
[RE-010-i3919-exchange-l1map-try-collect-outlined](../RE-010-i3919-exchange-l1map-try-collect-outlined/).
The other `exch` functions keep IndexMap::hash and get_index_of out of line, as in
the node. [offline.log](offline.log) is the raw output of the run, with both
bodies in hex, the negative controls and the objdump lines of the two node stores.

## Evidence (observed)

- The FDE is reached only through GOT slot 0x64e7d90, from indirect calls at
  0x2c59f2e, 0x55d045e and 0x55d25be.
- All 9 relocation fields resolve to the expected destinations:
  IndexMap::hash::<u64> 0x47172c0, IndexMapCore<u64, Question>::get_index_of
  0x3ed2b10, four GOT calls of _rjem_sdallocx, panic_bounds_check, the
  _Unwind_Resume PLT stub and core::panic::Location 0x6493b48 = indexmap
  src/map.rs:820:30 (`get_mut`; file, line and column are checked).
- Ten corruptions (opcode, target bytes, truncation, unplaced body, missing
  relocation, other callee, other GOT symbol, other Location line and file) are
  rejected.

## Inferred role

`set_question_description(book, id, text: String) -> Result<(), E>`: the question
is looked up with get_mut in the IndexMap at Book+0xd8 (0x78-byte buckets). If it
is missing: Err 0x155 and the text is dropped. If the text is longer than 3000
bytes: the text is dropped, then Err 0x158 with the length at +0x18. Otherwise
the old description String at entry+0x18 is freed and the text is stored there.
The error enum and the names are inferred models.

## Source shape that matters

Two build devices, described as such and not as claims about the node source:
the length check is a helper (`checked_text`) that takes the String by value and
is used with `?`, which frees the text before the error is written; and the
store goes through `ManuallyDrop` plus `String::from_raw_parts`. That makes rustc
keep the String as three scalars, loaded right after the lookup the way the node
does, instead of a 24-byte memcpy after the free.

## Comparison and limits

282/325 bytes raw equal; 280 of the 289 bytes outside the 9 four-byte relocation
fields are equal. The 9 differing bytes (+0xb1..+0xb9) are the two stores of the
too-long error: the node writes `mov [rbx+0x18], r14` and then
`mov word [rbx], 0x158`, and this build writes them in the other order. Other
forms of the error construction (map_err from a payload-only error, a let-bound
length, an explicit drop before the Err, match instead of `?`) give the same
order or a larger body. The twin outcome setter 0x3c08910 has the same shape in
the node but is not registered here. The window is registered with the label
words `unmatched same-extent candidate`; it is not a byte match.
