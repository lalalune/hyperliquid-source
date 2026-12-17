# RE-012 #11358 · Common startup inputs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `d31950852d7f73c5c27495bf42a3a5646caaed54`. MIT.

## Question

Which direct workspace packages does the reconstructed program use on both
successful run commands through `workspace_health`? A baseline Mainnet dry
run printed 26. That included isolated assertions on constants, an empty book
and unrelated arithmetic. Those checks now run in the integration tests.
The parser and startup checks share six direct inputs before optional
checkpoint restore, block execution or HTTP service.

| Path | Direct package | Evidence in compiled Rust MIR |
| --- | --- | --- |
| CLI settings | node115-startup-output | OutputSettings::read |
| CLI chain and auxiliary streams | node-runtime | validate_chains and AuxStreamConfig::validate |
| Display | global-constants | ChainDisplay::to_string |
| Chain defaults and epoch | node115-base | split_unix_day_seconds |
| Offline integer round trip | bincode-fork | encode_to_vec and decode_from_slice |
| Offline LZ4 round trip | net-utils | compress_prepend_size and decompress_size_prepended |

The two parser types bind to the command fields. The other four inputs
supply imports used in the health function. `startup_crates()` reports the
package names attached to those imports. The compiler rejects unused imports.
The MIR check looks for the named calls in the corresponding functions and
compares the compiler's package strings with the six observed dependencies.
It rejects removing either the settings reader or LZ4 compressor from a copy
of the MIR and changing the reported package list. This checks specific call
sites under rustc 1.95.0. It is neither a complete call graph nor an inventory
of library code reachable after startup.

## Original observations

The static check binds the entire digest and the three ELF VA ranges below
to decoded .eh_frame FDEs. Their hashes and the two call encodings are in
[offline.log](offline.log). The command FDE at
`0x5654bf0..0x5655d5c` calls through slot `0x64ebcb8` at
`0x56550de` and `0x56551e9`. The RELATIVE addend selects
`0x564d390..0x564d6d8`, the [output constructor](../RE-012-node115-cli-output-config/CONTRACT.md)
used by [both run settings readers](../RE-012-startup-output-settings-115/README.md).
The [chain formatter](../RE-015-i3909-data-init-unwind-closure/README.md)
occupies `0x1778c60..0x1778cca`. No captured code ran.

The six-package accounting belongs to the reconstruction. No native
subsystem count, execution of these local round trips in #115, byte identity,
network capability, storage fidelity or gate credit follows from it.

## Re-export review

At the baseline, the manifest has 118 direct path dependencies. 32 names
occurred under src outside lib.rs, 45 more occurred only in the tests,
40 were unused re-exports, and the remaining alias
`node115-risk-available-margin` was neither referenced nor re-exported.
The review intersected identifiers in the pre-change Rust files with the
110 one-line public crate imports in lib.rs, then checked external consumers,
grouped imports, wildcards, aliases, Cargo manifests and pinned lib.rs hashes.
No repository caller was found for the [40 removed names](unused.txt).
The integration tests still use re-exports and keep theirs. No module,
dependency, lockfile or historical evidence was removed. Consumers outside
this checkout could still import a removed name.

The following review commands require the baseline object locally.

```sh
base=d31950852d7f73c5c27495bf42a3a5646caaed54
p=research/work-items/RE-012-i11358-startup-wiring-inputs
git show "$base:src/hl-node/src/lib.rs" | sha256sum
git grep -n -E 'hl_node[[:space:]]*(::|as )|extern crate hl_node' "$base" -- '*.rs' '*.rs.in' '*.sh' '*.py' ':!**/vendor/**'
git grep -n -w -f "$p/unused.txt" "$base" -- src/hl-node/src src/hl-node/tests
git grep -n -w hl-node "$base" -- '**/Cargo.toml'
git grep -l 469973491f3d6e970d448c7a917edff87705ce4a26041ae75adc5ee605de1fdc "$base" -- research tests tools
```

## Offline reproduction

From repository root, use Python 3.12.3, Capstone 5.0.7 and rustc/Cargo
1.95.0. Use a fresh target directory so the MIR paths are unambiguous.
Only source-built code executes. No configured network or chain is contacted.

```sh
p=research/work-items/RE-012-i11358-startup-wiring-inputs
m=src/hl-node/Cargo.toml
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/11358-wiring/cargo"
make doctor verify
cargo +1.95.0 test --offline --locked --manifest-path "$m" --test cli_and_workspace --test wired_node115_modules --test nonvalidator_startup --test nonvalidator_output
for cmd in run-non-validator run-validator; do
  "$CARGO_TARGET_DIR/debug/hl-node" --chain Mainnet "$cmd" --dry-run
done
cargo +1.95.0 rustc --offline --locked --manifest-path "$m" --lib -- --emit=mir
cargo +1.95.0 rustc --offline --locked --manifest-path "$m" --bin hl-node -- --emit=mir
python3 -B "$p/verify.py" "$CARGO_TARGET_DIR/debug/deps"
cargo +1.95.0 check --offline --locked --manifest-path "$m" --tests
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

All 25 selected tests passed. Cargo checked every hl-node test target.
Both dry runs returned zero and printed six. Non-validator startup logged
the expected absent local override. The HTTP response's independent count
and its integration test belong to a separate change. Restoring #115 state,
processing native blocks and reproducing deployment remain open in #11358.
