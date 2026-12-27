# RE-002 #11389 · Which JSON set does 0x3fbf8d0 read?

Foundation, dependency `vendored-crates`. Linux x86-64 node #115, ELF virtual addresses,
exclusive ends. Reference and harness base `e558ef9e57044b574eaedf34351c5647cdc0fb97`.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

The previously uncovered set reader in `[0x3fbf8d0, 0x3fbfd3d)` matches the
complete `serde_json::Deserializer<StrRead>::deserialize_seq` monomorphization
for a BTreeSet of transparent 20-byte address wrappers. The candidate is the
unlinked 1,133-byte function extracted from rustc. Of these bytes 1,023 match
directly. All 1,021 bytes outside the 28 four-byte ELF relocation fields match.
[records.json](records.json) gives both digests, the compiled symbol, each
offset, kind, addend and decoded destination. The two builds also compare
the unwind program, personality and exception table.

## Observations

- The [Exchange reader](../RE-010-node115-exchange-readers/) identifies
  field 44 as `disabled_precompiles`. Its JSON array path calls the element
  reader at 0x4092954 (`e8 17 b7 e5 ff` → 0x3eee070). That reader calls
  0x3fbf8d0 at 0x3eee0b5 (`e8 16 18 0d 00`). The displacement begins at
  caller +0x46. By contrast 0x3ef0ae5 calls the already covered
  [pair set](../RE-002-node115-json-pair-set/) at 0x3fc1c70 (1,706 bytes).
- The candidate checks for `[` at 0x3fbf94a, reads the depth flag and
  counter at +0x48 and +0x49 and calls the sequence availability check
  at 0x3fbfa19. It calls the independently
  [matched FixedBytes<20> reader](../RE-001-node115-fixed-bytes-readers-units/)
  at 0x3fbfa3f (`e8 9c 24 d8 ff` → 0x3d41ee0).
- The tree has its key count at +0xe6 and its first edge at +0xe8.
  At 0x3fbfad0 `ba 14 00 00 00` sets the length of the memcmp through
  GOT slot 0x64dfb50. At 0x3fbfaf0 `49 83 c5 14` advances by 20 bytes.
  Equality at 0x3fbfafd jumps to 0x3fbfa01, skipping the vacant insertion
  call at 0x3fbf9fc. The sequence closes through 0x3ef3560.
- [context.py](context.py) checks the four PC32 data references that the
  shared comparator marks `unchecked_data`. The visitor table at 0x647e078
  has drop, size and alignment words (0, 0, 1) and a formatter at 0x38db620
  using the ten bytes `a sequence`. The two `de.rs` locations agree at
  1750:17. The target `read.rs` location is 570:9 and the local build has
  597:9. Paths also differ. These are observed differences in the referenced
  data. No target address or data byte was placed into [bodies.bin](bodies.bin).
  The shared direct-call check accepts 13 FDE calls and two calls to the
  `_Unwind_Resume` PLT entry at 0x63f0a50.

## Inference and limits

The field context and the element callee support an address type. Neither the
nominal first-party type nor the original codegen split is established.
[address.rs](address.rs) models the out-of-line decoder with the byte-array
input form only. Its body and other callees receive no credit here. The
transparent wrapper follows `impl_serde!` in
`src/node115-db/vendor/alloy-primitives-1.7.3/src/bits/macros.rs`. The
inlining hint on that wrapper affects how the compiler copies the key.
With a 19-byte key the body grows to 1,134 bytes. Omitting the hint
preserves the full 1,133-byte length but changes 12 non-relocation bytes
between +0x193 and +0x1ae. In the matching build the copy first loads
one byte from RSP+0x17 and eight from RSP+0x18. The second control
loads eight from RSP+0x17 and one from RSP+0x1f.
The replay also rejects eight single-bit changes and a displaced relocation.
No progress gate is requested. A remaining question is which serde_json
revision accounts for the 27-line difference in the read cursor panic.

## Reproduce

Run at repository root. Python 3.14.5 on macOS arm64, cargo and rustc 1.95.0,
with the x86_64-unknown-linux-gnu target installed. Cargo builds the sibling
pair-set harness offline with its unchanged lockfile and allocation model
in a temporary target directory. The dependencies include serde_core 1.0.229
and serde_json 1.0.154 with raw_value and unbounded_depth. The script changes
the set element in a temporary copy of the Rust source and appends address.rs.
Rustc uses edition 2021, level 3, checked overflow, four units, ThinLTO,
v0 symbols, saved temporaries and a no-op linker. It remaps the two source
roots to /w and /probe. Neither the probe nor the node executes.
The shared record check ignores compiler-generated .llvm suffixes and registry
labels when comparing builds. It requires the unlinked bytes to be identical.

```sh
p=research/work-items/RE-002-node115-json-address-set
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_json_address_set_115.py
```

Initial capture uses `--write`. [offline.log](offline.log) includes the
two clean builds, negative controls and static checks.

## Rebuilding on Linux x86-64

The original record was emitted on macOS. With the same Rust 1.95.0
target on Linux the function body and unwind record reproduced, but
the v0 names of serde_core and serde_json carried different crate IDs.
The original comparison rejected the new record. [Linux output](linux.json)
retains the second set of symbols alongside the original evidence.

The fallback requires the complete stable Linux record and compares
both sets of Rust symbols with GNU c++filt -s rust (binutils 2.47).
Only the two observed crate ID pairs are mapped. Rust back-references
are decoded before the comparison, since changing a crate ID's length
changes their spelling. The existing LLVM suffix and registry ID rules
still apply. No additional machine-code fields are excluded.
See the [offline rebuild and controls](linux.log).
