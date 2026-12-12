# RE-001 lock reference names and diagnostic layout

Issue #3906, Foundation. This packet examines the Linux x86-64 node #115 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses below are link-time ELF VAs. The comparison baseline is main `3a0a1d0b83c21288cfd305e1b961f2f4bda21d1a`.

## Observations

The previous [struct Debug comparison](../RE-001-node115-foundation-byte-matches/README.md) used storage of the right width for the lock fields. Two field vtables now identify the code behind that storage. Both `LockId.inner` and `LockLocation.id` pass the record directly at offset 0. Vtable `0x63fddf8` gives a null drop slot, size 32, alignment 8 and a relative relocation to `0x1551df0` in slot 24. `LockId.deadlock_detection` uses a referenced boolean at offset 32. `LockLocation.call_location` uses a referenced 24-byte location at the same offset. The location's own formatting methods read a string slice at offset 0 and an unsigned 32-bit line at offset 16. [Six field bindings](comparison.json) compare the Rust object's absolute vtable relocations with the ELF's relative relocations and the complete target callback extents.

The inner method copies 32 bytes for a read-locked registry lookup. The hash incorporates the word at offset 24, the filename bytes and the line number. The bucket comparison checks the word, line, filename length and file bytes. A hit clones the stored name. A miss writes `bad lock_id_ref <number>` and a newline to stderr, then constructs `unknown(<number>)`. It releases the guard before writing `Id(<name>, <number>, <debug location>)`. The pointer-to-string, line and number also correspond to the [held-vector lookup](../RE-001-node115-held-identity/README.md). The native record and field labels support file/line and numeric identity semantics. The number's original type spelling and the registry's mutation policy remain open.

## Independent reconstruction

The [Foundation implementation](../../../src/node115-base/src/lock_id/name.rs) provides the key's equality, hashing, owned name lookup and formatting. Existing named-lock callers retain their concrete types. The [harness](harness.rs) supplies the global read lock and a Debug implementation around the same source. The locked dependencies include rustc-hash 2.1.0, parking_lot 0.12.3 and tikv-jemallocator 0.6.0. These versions reproduce the selected code. The binary does not distinguish every compatible library release. The new source is MIT. The original Rust and third-party implementations keep the licenses declared by their packages.

| Compared FDE | Address | Bytes | Raw equal | Equal outside relocation fields |
| --- | --- | ---: | ---: | ---: |
| Lock reference Debug | `0x1551df0` | 1,364 | 1,213 | 1,212/1,212 |
| CodeLocation Debug | `0x1500880` | 221 | 189 | 189/189 |
| Owned String Display | `0x15433a0` | 20 | 16 | 16/16 |
| LockId Debug | `0x1544000` | 224 | 192 | 192/192 |
| LockLocation Debug | `0x15440e0` | 221 | 189 | 189/189 |
| Empty locked map initializer | `0x154d220` | 33 | 25 | 25/25 |
| Referenced boolean | `0x15ea2d0` | 53 | 37 | 37/37 |
| Referenced line number | `0x15eb2a0` | 419 | 395 | 395/395 |
| Filename slice | `0x15eb8d0` | 19 | 15 | 15/15 |
| Referenced unsigned number | `0x15eba90` | 249 | 241 | 241/241 |

The root's 38 compiler RELA fields occupy 152 bytes. [The record](comparison.json) preserves every mask, raw difference, source symbol, destination, FDE and CIE. Instruction ends account for the trailing immediate on the RIP-relative memory compare. The 48-byte lazy registry image at `0x64f0130` contains the initializer pointer and the state word 3. The once location resolves to the pinned Rust source, line 219 column 20. The CIE's personality reference points through `0x64efa28`. Exception action tables, the transitive internals of the lock and allocator helpers, and full-component identity remain open. The catalogue gains only the 1,364-byte first-party formatter.

## Replay

Use Linux x86-64 with rustc 1.95.0 (59807616e), Cargo, Capstone and the locked packages in the Cargo cache. The [release control](rustc-hash-2.1.1.bin) additionally requires rustc-hash 2.1.1. The build uses ThinLTO, 16 codegen units, optimization level 3, PIE and disabled overflow checks. The verifier reads the full digest-checked ELF and compiler objects. The captured ELF is an input to static parsing.

```sh
p=research/work-items/RE-001-node115-lock-name
python3 -B "$p/rebuild.py" work/lock-name-rebuild --also-check-hash-release
cmp "$p/formatter.bin" work/lock-name-rebuild/formatter.bin
cmp "$p/rustc-hash-2.1.1.bin" work/lock-name-rebuild/rustc-hash-2.1.1.bin
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-base/Cargo.toml -- --nocapture
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The release control changes one source-body byte at offset `0x1ed`. Version 2.1.1 rotates the hash by 26 bits. The target and version 2.1.0 rotate by 20. The integration tests vary filename storage and content, line and token independently. They include a stored empty name, a maximum-number miss and a filename requiring Debug escaping. The next open boundary is the owner that writes the names behind this global registry.


The [raw second-checkout report](second-checkout.json.gz) reproduced the formatter bytes, the six field bindings and each of the ten body hashes. Cargo gave local legacy symbols and anonymous data labels different hash suffixes. Five compiler FDEs placed their CIE back-pointer at a different distance. The verifier checks the resolved CIE, requires a one-to-one mapping of full symbol names across all uses, and compares the remaining record fields exactly. Both the committed record and the replay output retain the original object-local values.
