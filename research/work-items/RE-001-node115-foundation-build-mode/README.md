# RE-001 Cached argument summary and directory probe

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus the integrated Foundation writer. This follows the previously unresolved second metadata failure in the [record writer](../RE-001-node115-foundation-record-writer/README.md).

## Corrected interpretation

The calls at `0x1568e9c` and `0x15695bb` in the process-argument initializer both reach `0x150caf0`. A fresh compilation of [build_mode.rs](../../../src/node115-base/src/build_mode.rs) produces the same complete 663-byte `str::trim_matches` specialization outside two four-byte GOT fields. Both operands are Rust's WHITESPACE_MAP. Both target fields lead through `0x64dfc30` to the 256 bytes at `0x479266`. The low bit marks U+0085 and U+00A0. The second bit selects U+2000 through U+200A, U+2028, U+2029, U+202F and U+205F. The code handles ASCII whitespace, U+1680 and U+3000 directly. The helper returns a pointer and length within its input. No case conversion occurs.

The previous [argument-selection simulation](../RE-005-node115-build-mode-arg-selection/README.md) predicted a leading space and lowercase text. Its assertions blocked verification of the reconstructed cache. The correction changes that simulation and dependent fixtures, checks both table loads and the bitmap, and retains the original target disassembly and FDE hashes. The existing owned-directory consumer also needed this correction. Both reconstructed crates still have their own cell. Shared storage across a final linked node remains unproved.

The reconstructed initializer includes the program name, skips arguments beginning with two hyphens, and shortens paths containing `/cham/` to the last component before its last hyphen. A selected path ending in a slash panics. Each piece is trimmed, prefixed with one space and appended. A second trim surrounds the assembled value. Thus plain `run-client` survives, `/opt/cham/run-client` yields `run` and two nonempty pieces separated by an empty piece keep two internal spaces. These names describe behavior. There is no observed source name for the static.

## Comparison

The access at `0x1560a40` matches all 107 bytes outside ten compiler relocation fields, 67 bytes raw equal. Both paths load the pointer and length at offsets 8 and 16 after testing or initializing the Once state at offset 24. The directory probe at `0x1500a60` shares that cell, callback table and Once Location. A first metadata failure simply returns false. A second failure forces initialization, discards the string and returns false. The probe, trim helper, callback shim at `0x1568980` and Once closure at `0x155fd80` are already registered. [Comparison records](records.json) separate these four rechecks from the sole new accessor. [Rebuilt bytes](rebuilt.hex) come from compiler objects only.

The initializer itself is 2,448 compiler bytes against 2,364 target bytes. Its two trim edges were verified on each side. Code generation, including the argument iterator setup and allocation paths, remains unequal. Other unclosed areas include the system metadata call and full unwinding behavior. This result establishes neither complete component identity nor use by a particular deployment.

## Replay

Build both MIT probes with the exact locked dependencies and compiler flags in the [writer instructions](../RE-001-node115-foundation-record-writer/README.md). Use clean output directories. Neither captured code nor the probe executable runs.

```sh
packet=research/work-items/RE-001-node115-foundation-build-mode
for build in a b; do
    python3 "$packet/verify.py" "work/foundation-wave20-integrated/obs-$build"
done
python3 -B -m unittest -v tests.test_build_mode_arg_selection
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test build_mode
cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/Cargo.toml --lib build_mode
```

The [offline log](validation.txt) covers two replays, negative controls and focused tests. The verifier rejects changes to each opcode, either trim call, the whitespace data, initializer pointer and callback entry.
