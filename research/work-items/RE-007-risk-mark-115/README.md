# RE-007 #3916 · Owned asset fold in Rayon mark collection

Component `risk`, dependency `vendored-crates`. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Independent MIT Rust.
All addresses are unrebased ELF virtual addresses. The captured ELF is read as data only.

The complete 647-byte fold at `[0x24e5d00,0x24e5f87)` now matches outside the eight
four-byte object relocations. Raw equality is **616/647 bytes**. All **615/615**
other bytes match, as do all 33 bytes of the five-row exception table. The old
[636-byte build](../RE-007-node115-risk-mark-collect/README.md) remains a negative
result. This is one Rayon generic instance, allocated to risk. It provides no
first-party byte credit or whole-component gate.

## Reproduce

From repository root on Linux x86-64 with Rust 1.95.0, Cargo, a native C compiler,
make, Python 3.12, Capstone 5 and pyelftools 0.32 installed, run

```sh
P=research/work-items/RE-007-risk-mark-115
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/replay.py"
```

Replay authenticates #115 and builds the pinned path dependencies twice in
distinct temporary directories under ignored `work/`. The script runs three
tests of the reconstructed Rust and then checks the committed body and records.
`--write` regenerates these two files. No package downloads are required.
Rustc 1.95.0 `59807616e`, LLVM 22.1.2, release opt-level 3, overflow checks,
ThinLTO, 16 dependency codegen units and 4 for the binary, v0 symbol mangling,
saved optimized objects. [offline.log](offline.log) records commands, warnings
and results. The chosen partition is a reproducible property of this probe.
The node's original partition is unknown.

## Evidence

The split helper's panic at `0x29f9f92` selects a 19-byte diagnostic and the
location `0x6445198`, decoded as `rayon/src/vec.rs:221:35`. In the pinned Rayon
1.10.0 this is `DrainProducer::split_at` calling `split_at_mut`. The
[slice model](../../../src/node115-risk-mark-collect/src/main.rs) instead
uses `slice/mod.rs`. The [earlier vector probe](../RE-012-node115-tcp-write-polls/README.md)
investigated join cleanup. This packet takes the vector approach through the
fold, including separate book and oracle accessors. A Rust `Vec<u64>` passed
to `into_par_iter` is a sufficient producer. Its caller's nominal type and the
exact library versions are inferences.

At `0x29f9d9f` the helper calls this fold, then `0x229ba90`. The fold searches
the full ID in a B-tree before indexing two vectors with `asset % 10000`.
The five captured words supply the skip set, books, premium context, oracle
and parameters. Book and oracle strides are 288 and 96. The call at
`0x24e5e57` receives the first oracle word unchanged. A zero second return
word stores `(asset, 1, oracle_word)`. Nonzero stores `(asset, 0, first_word)`.
No price conversion or rounding occurs in the selected caller. The premium
calculation is outside the fold. Its test fixture in [px](px/src/lib.rs)
only models the return ABI and chooses deterministic payloads. See the prior
[funding collect](../RE-014-funding-collect-115/README.md) and
[premium](../RE-010-i3919-exchange-rebuild-native-premium/README.md) evidence.

The new [closure](src/main.rs) captures a five-reference structure. It loads
the book through an upstream function available for ThinLTO, then reads the
oracle through the inlineable accessor. Using `map_or_else` preserves the
floating-point copy and the raw integer fallback. The separate `push_mark`
user instantiates the generic vector growth function upstream. These are
compiler-shape choices. They recover the full instruction stream including
the two distinct bounds exits. Prior [unwind analysis](../RE-007-i3916-risk-ownership-fold-unwind/README.md)
found the slice build had one bounds call and four exception rows.

[records.json](records.json) records the unmodified STT_FUNC body hash,
target body hash, every relocation and destination, raw differences and
all exception rows. [bodies.bin](bodies.bin) contains only compiler output.
The target FDE record is at `0x111a3e4`. The exception table at `0x222a00`
agrees byte for byte with the linked rebuild, excluding three bytes of
object-section alignment. Pricing and the two bounds paths free the saved
original allocation on unwind. Growth instead reloads the copied vector.
The two bounds landing pads at `0x24e5f59` and `0x24e5f57` jump to `0x24e5f5b`.

| Object displacement | Reference in #115 | Role |
|---|---|---|
| +0x159 | GOT 0x64e5f70 → 0x44d9060 | premium |
| +0x1a5 | GOT 0x64e4d28 → 0x59621c0 | vector growth |
| +0x220 | 0x6437528 | l1/src/books.rs 14:16 |
| +0x226, +0x235 | GOT 0x64df620 → 0x1680cbf | bounds panic |
| +0x22f | 0x6431400 | l1/src/clearinghouse/oracle/oracle.rs 438:18 |
| +0x27b | GOT 0x64df4a0 → 0x635de30 | sized free |
| +0x283 | 0x63f0a50 | unwind resume |

Each field is a four-byte PC32, PLT32 or GOTPCREL RELA operand with addend
−4. GOT destinations come from symbol-zero RELATIVE records. No opcode,
padding, jump, instruction ordering or constant normalization is used.

## Limits

The Rust tests cover skip-before-index, short vectors, zero and maximum
identifiers, distinct whole-ID and local-index behavior, NaN and negative-zero
payloads, duplicate order, growth and reduction using one and two Rayon workers.
Four unmasked instruction mutations, eight redirected operand mutations and
three extent/mask/start corruptions must be detected. Mutations are in memory.
The checker reads complete FDE bounds and compiler symbols. It checks linked
target references independently of the masks. It does not establish callee,
allocator, source-path, panic-data, scheduler or whole-ELF identity. No captured
execution, emulation, live safety assertion or acceptance-gate change.

The same four-unit probe emits a 558-byte bridge and a 1,586-byte join.
Those negative results are preserved. [Separate dispatch builds](join/README.md)
match the complete 808-byte bridge and 1,618-byte join under the stated
relocation and TLS checks. Run `python3 "$P/join/replay.py"` for those builds.

### Cross-checkout replay

Rust v0 crate disambiguators and anonymous location labels vary with the
checkout. [records.json](records.json) retains the original compiler names.
Within one replay both builds must agree on every raw name, row and byte.
Between checkouts replay compares the Rust symbol paths and type arguments
using GNU binutils `c++filt -s rust`, excluding bracketed crate hashes.
For the two anonymous PC32 labels it verifies the object symbol classes,
follows both linked operands in the rebuilt executable, and reads the Rust
locations through their RELATIVE records. The expected locations are
`px/src/lib.rs` at 21:13 and 25:15. This check is separate from the captured
book and oracle locations. All other record fields and both complete bodies
remain byte-specific.
