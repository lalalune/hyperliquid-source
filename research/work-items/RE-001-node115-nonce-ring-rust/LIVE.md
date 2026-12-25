# RE-001 nonce-ring replay after the array reader export

Linux x86-64 node #115, 105896032 bytes, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The original validation files and their negative results are unchanged.

## Blocker and provenance

The focused test failed on 8d1ee70a25723b0ca739790c404de92ad37ba16e.
Its scoped inputs are identical on 28db14324bba70fec04fd2692ad2adbec7958044.
The historical record expects lib.rs SHA-256
8922b2929fc1484f185928f0dfb5e4db4e177c11594f04f736c501d4ec1112e7.
The current file hashes to
c233921119a1617c1bb4914147963b31ae422a23afe229377b3476f1ae0094e2.
Copying just the current lib.rs as the comparator did reproduced this
diagnostic with direct Linux rustc 1.95.0.

    error[E0583]: file not found for module `array_prefix`
    29 | mod array_prefix;

Commit 19f8801cc3b7e7a1003c35c68c6a5b4f43b4651e contains the measured
lib.rs (blob 914c3da4c2748e0bcfdfdf7a6b81a2537c12dfb5), Cargo files,
comparator, binder and evaluator. Their SHA-256 values all match the
original migration-validation.json. Check this snapshot from repository root.

    old=19f8801cc3b7e7a1003c35c68c6a5b4f43b4651e
    for f in src/node115-nonce-ring/{Cargo.toml,Cargo.lock,src/lib.rs} tools/{nonce_ring_rust,nonce_ordering_static,evm_amount_scale}.py
    do
        git show "$old:$f" | sha256sum
    done
    git diff "$old" 28db14324bba70fec04fd2692ad2adbec7958044 -- src/node115-nonce-ring/src/lib.rs

Only a blank line, the module declaration and the public re-export were
appended. The comparator requires exactly those bytes and verifies the
entire preceding file, module, Cargo manifest and lock. A test mutates
each input and the suffix. Live source pins cover both Rust files.

## Static scope and measured result

The five original FDE/body records and unsigned JB comparisons remain the
ordering oracle. All 14,161 exhaustive, 47,872 layout and 5,784 unaligned
evaluations matched. The 47-byte, 17-instruction compiled predicate has
the original own-code SHA-256
4ea94f922b183e5bb0c59c30ccf06d4fe48b9682fc50d53fe9f0f1a576294f6f.
The two full builds agree with each other, as do the two isolated builds.
Full and isolated objects have different hashes. Their unrelocated
predicate sections agree byte for byte, also for each of the three
compiled mutations. The evaluator still admits only the isolated object.
Equality, skipped wrap and omitted first-pair controls all disagree with
the native relation on their retained vectors. Unset memory still fails.
See live-validation.json for raw flags, inputs, object hashes and controls.

The separate array reader is outside that predicate. Following the
provider identified in RE-010-node115-l1-shared-nonce-set-byte-matches,
the fixarray mask at 0x17ca81c joins the depth check via 0x17ca93b.
The signed table at 0x49f898 sends dc and dd to 0x17cabe0 and 0x17cab58.
The big-endian counts join at 0x17ca93e. Short counts drain at 0x17cac1f
and set byte 1 before the depth check. Initial depth zero branches to
0x17cb497 before decrement. Decrement to zero reaches byte 8 at
0x17caeb4. The 0x20000-element clamp at 0x17ca95a..0x17ca966 affects
the request scaled by eight at 0x17ca972. The count remains in ebp.
The focused suite binds this provider and both dispatch entries.
The crate's three header and four predicate tests pass. No caller ABI,
element decoding, replay policy, captured execution or target code
identity is claimed.

## Replay after the input guards, 2026-12-23

Input guards merged after the 2026-12-17 replay changed all three tools the
record binds: the comparator (21a91e3dfb, 4d4a574c9c, 7f835ad8de), the native
binder nonce_ordering_static.py (739a51926e, ce4c72460f) and the evaluator
evm_amount_scale.py (d2697f642e, 194bc3b081, 918d9c24e0, 472350d4a7).
The same rustc 1.95.0 executable (SHA-256
bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6) was used
again. In live-validation.json only the three tool digests and the elapsed
seconds changed: the native record, compiled bytes, object hashes, all
67,817 evaluations and the three compiled controls are the same.
The 2026-11 record keeps the binder and evaluator digests it was measured
with, so the two records no longer share those two fields.

## Offline replay

The new run used direct rustc 1.95.0, LLVM 22.1.2 and Capstone 5.0.7.
The default command still requires 1.94.1. That compiler was unavailable
for this replay. Its original measurements remain historical.

    compiler="$(rustup which --toolchain 1.95.0 rustc)"
    python3 -B tools/nonce_ring_rust.py --live-195 --rustc "$compiler" --out-dir work/nonce-ring-live
    HYPERLIQUID_NONCE_RING_RUSTC_195="$compiler" python3 -B -m unittest discover -s tests -p test_nonce_ring_rust.py -v
    cargo +1.95.0 test --locked --offline --manifest-path src/node115-nonce-ring/Cargo.toml
    objdump -M intel -d --start-address=0x17ca720 --stop-address=0x17cb54b artifacts/node/115/hl-node

Use a fresh comparison directory. No native provider or captured node
instructions enter the evaluator. The Cargo tests run the local crate only.
