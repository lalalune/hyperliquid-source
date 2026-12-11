# RE-002 · Which revm-precompile output layout does node #115 write?

Node #115's identity precompile writes its gas reservoir at output offset `0x50` and returns. In a controlled rebuild of both public candidates, revm-precompile 36.0.1 ends its output stores at the same offset. Release 36.0.0 also initializes the eight bytes at `0x58`. This result rules out the unmodified 36.0.0 return layout at the selected call boundary.

The authenticated Linux x86-64 target SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Task RE-002 covers build provenance. The [earlier fork survey](../RE-002-node115-private-forks-provenance/README.md) identified 36.0.0 and 36.0.1 as candidate upstream bases for the private fork. Its 34 source coordinates point into 12 files. Each of those files is byte-identical between these archives. Of all 34 files under each archive's `src/`, only `src/interface.rs` differs. The later version removes the u64 `PrecompileOutput::refill_amount` and the three corresponding zero initializers. The archived VCS commits are `f7ccd08cc4944238bae0eaf6e07917b1485d0881` and `a8af4de3c873ceeafcfef785b1b0e545fe461c36`, respectively.

| Examined identity_precompile body | Complete extent | Final reservoir store | Next output store |
| --- | ---: | --- | --- |
| Node #115 FDE | 237 B | VA `0x5c3b509` stores r8 at [rdi+0x50] | None |
| 36.0.0 public build | 183 B | Section +0x9c stores rbx at [r14+0x50] | Section +0xa0 stores zero at [r14+0x58] |
| 36.0.1 public build | 175 B | Section +0x9c stores rbx at [r14+0x50] | None |

## Evidence and controls

The [existing ThinLTO census](../RE-002-node115-thinlto-std-vendor-census/README.md) identifies ELF VA `[0x5c3b440,0x5c3b52d)` as `identity_precompile` by a complete FDE comparison with 36.0.3. Its raw target body SHA-256 is `809a1bb2f336125779cea0385d224494e51f7c6962df0bb1060d9c592b142d68`. The normal out-of-gas, empty-input and copied-input paths all reach the common result stores at `0x5c3b4eb`. The copied-input path saves the outgoing buffer pointer and reservoir across helper calls, then restores rdi and r8. A failing allocation goes to the divergent helper at `0x5c3b527`.

Both published crates were built with the same compiler, features and dependency rlibs under the pinned gcc-revm4003 harness lock. Each comparison body spans one ELF function symbol and its full text section. [records.json](records.json) retains the unmasked body hashes, the output store instructions with their raw bytes, object section offsets or target VAs, and the two archive checksums. It also records the number of observed target locations per file. The 36.0.0 build supplies the opposite-layout control. The verifier authenticates the input archives, checks their entire source-file difference set, and resolves the 34 recorded filename relocations and line/column values from the target itself.

These two builds have different extents from the target and receive zero raw or normalized window credit. No operands are masked. The finding distinguishes the two return layouts. A local patch to an older base, a later release, or a compatible independent implementation could produce the same layout. The private fork revision, allocator/linker choices, other helpers and whole-crate equivalence remain open. No component gate changes.

## Reproduce

Reference baseline `043140db1f03cf49f10d462436a5f385ad28abb3`. Run on Linux x86-64 from the repository root with Python 3.12+ (tested 3.14.8), rustc 1.95.0 and GNU nm/objdump (tested binutils 2.47). The native dependencies of the previously established release harness must be available to build that harness, including the C compiler and libclang. The captured binary is only read. The two candidate crates are compiled, and their object files are inspected without execution.

The public input archives are [36.0.0](https://static.crates.io/crates/revm-precompile/revm-precompile-36.0.0.crate) and [36.0.1](https://static.crates.io/crates/revm-precompile/revm-precompile-36.0.1.crate). Place the registry archives in the cache directory; the script validates their SHA-256 values before extraction. For an already built harness, proceed directly to the replay command. To create it in a fresh scratch directory with its lockfile's dependencies available in the local Cargo cache:

```sh
harness=work/vendor-ovf-revm4003
mkdir -p "$harness/src"
cp research/work-items/RE-002-node115-vendor-census/gcc-revm4003/Cargo.{toml,lock} "$harness/"
touch "$harness/src/lib.rs"
RUSTFLAGS='-C overflow-checks=yes' cargo +1.95.0 build --offline --locked --release --lib \
  --target x86_64-unknown-linux-gnu --manifest-path "$harness/Cargo.toml"
packet=research/work-items/RE-002-node115-revm-output-layout
python3 -B "$packet/replay.py" --check --cache work/dep-pr-review/crates \
  --work work/revm-precompile-layout/replay --harness "$harness"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The explicit rustc invocations use edition 2021, opt-level 3, overflow checks enabled, one codegen unit and the std, blst, c-kzg, secp256k1 and portable features. The script resolves exact direct rlibs from Cargo's previously built release fingerprints. It uses one dependency graph for both candidates; their original transitive lockfiles are not asserted to be the node lockfile. The next dependency-specific check is to verify another output consumer against the same returned layout.
