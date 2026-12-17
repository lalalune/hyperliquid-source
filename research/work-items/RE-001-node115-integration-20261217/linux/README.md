# RE-001 Linux build and test inventory for node #115

The source revision is `0ab076917e40e223826376daaf79b4df8e6b8a5b`. The authenticated Linux x86-64 target is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Tests used the independent Rust source and static evidence on Ubuntu 24.04.4 x86-64, rustc 1.95.0 and Python 3.12.3. Test processes had only the loopback interface. The captured node and visor remained non-executable and were never launched. No gate changes follow from these checks.

## Results

- All 23 components, 313 registered paths and 351 baseline builds passed. The Rust harnesses reported 3,050 passes and zero failed, ignored, measured or filtered tests. Thirty builds contained zero tests. Counts measure test invocations and can include repeated tests through adapters.
- The baseline includes 320 Cargo manifests with adjacent locks, 8 without adjacent locks and 23 direct rustc builds. The latter include the four-word prefix client fixture linked with its reader and decoder libraries. The ABCI run explicitly included the opt-in synthetic LZ4 test.
- All 33 Python files cited by the pinned progress record passed all 78 cases. This includes the four cases in `test_constants_json_default_order_115.py`.
- All three additional Cargo runs with `--all-features` passed 177 tests. These contain 72 names already present in the same crates' default runs and add 105 names. They are excluded from 3,050.
- The independent `src/hl-node` linked twice offline, each time with a new empty Cargo home and a new target directory. Cargo reported 274 local packages and zero external sources. Both 1,289,568-byte outputs had SHA-256 `1d8aaa8f7dd6a6826342f36a28b4e1b1c8cda787d069d57155f79cf39c1034e0` and `cmp` returned zero. The rebuilt ELF has 628,307 bytes of `.text`. Repeating the build on this VM establishes only local repeatability. The release ELF was inspected statically. No live node, full ELF equivalence, container or network compatibility claim is made.

## Limits and negative results

In `modules.tsv`, `unlocked` describes the command for every manifest without its own adjacent lock. Each was also tested from the clean checkout with `--locked`. Three permutation adapters inherited a parent workspace lock and passed. Five rejected the strict invocation with status 101 because they lacked an effective lock. Those five passed only without `--locked`. Thus 323 of 328 non-vendored Cargo manifests passed with `--locked`. The 27 vendor manifests were dependency inputs. The 23 standalone builds have no Cargo manifests.

The first staging copy omitted `inputs.txt` and `expected.txt` for two sponge permutation adapter tests. Both passed after the exact pinned files were added. The initial errors and the five missing-lock errors remain in `failures.log`. Both independent release runs logged a GCC `stdio2.h` diagnostic from vendored `secp256k1-sys 0.10.0` as a Cargo warning. The crate's build script retries with its bundled headers after a failed C compile. The resulting object files were x86-64 ELF. See `release-warning.log`.

The December 16 macOS review recorded 2,658 Rust passes at an earlier revision. The difference of 392 also reflects platform, dependency-cache and source changes. It cannot be attributed solely to new tests. Of the 351 common build paths, 12 moved from direct rustc to locked Cargo and 8 from Cargo without an adjacent lock to locked Cargo. The 33 cited Python files form a bounded subset of the repository tests.

## Reproduction

Use a clean checkout of the pinned revision with authenticated Git LFS objects, pinned submodules and the project's Python dependencies installed. In the commands below, `PROJECT` is that checkout and `OUT` is a new writable scratch directory. LZ4 1.9.4 must be on PATH for the synthetic round trip. The run extracted Ubuntu's `lz4=1.9.4-1build1.1` package in scratch and verified its SHA-256 in `results.log`.

```sh
cd "$PROJECT"
export RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1
make doctor
make verify
make catalogue-check
for crate in node115-db/rocksdb-checkpoint node115-db/archive-block node115-db/checkpoint-hash action-dispatch exchange net-utils node115-transient-rollback-branches/physical
do
  cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "src/$crate/Cargo.toml"
done
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
export LIBCLANG_PATH=/usr/lib/llvm-18/lib CARGO_TERM_COLOR=never
export PATH="$OUT/host/usr/bin:$PATH"
mkdir -p "$OUT/stage" "$OUT/bin"
git archive HEAD -- src research/imported/node115-reader-45e91f8499f1a78460407d235f580c1625f44d1a research/work-items/RE-009-sponge-permutation-115/inputs.txt research/work-items/RE-009-sponge-permutation-115/expected.txt | tar -x -C "$OUT/stage"
```

Each `commands.tsv` row specifies the working directory, `CARGO_TARGET_DIR`, exit status and exact command. Groups `rust` and `gate` provide the baseline. Groups `strict` and `feature` are supplemental. Rows tagged `first` record only the initial missing-fixture condition. The commands ran inside namespaces created with the following prefix before the corresponding command and arguments.

```sh
unshare --user --map-current-user --net --keep-caps bash -ec 'ip link set lo up; test "$(ls /sys/class/net)" = lo || test "$(ip -o link | cut -d: -f2 | xargs)" = lo; exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all -- "$@"' _
```

The release checks used the same isolated environment. Each directory was initially empty.

```sh
cd "$PROJECT"
for suffix in '' '-repeat'
do
  export CARGO_HOME="$OUT/empty-cargo$suffix" CARGO_TARGET_DIR="$OUT/target-release$suffix"
  mkdir -p "$CARGO_HOME"
  test -z "$(ls -A "$CARGO_HOME")"
  cargo +1.95.0 build --release --offline --locked -j 6 --manifest-path src/hl-node/Cargo.toml
  cargo +1.95.0 metadata --format-version 1 --offline --locked --manifest-path src/hl-node/Cargo.toml | python3 -c 'import json,sys; x=json.load(sys.stdin)["packages"]; print("packages",len(x),"external_sources",sum(bool(p["source"]) for p in x))'
  sha256sum "$CARGO_TARGET_DIR/release/hl-node"
  readelf -W -h -l -S -d "$CARGO_TARGET_DIR/release/hl-node"
done
cmp "$OUT/target-release-repeat/release/hl-node" "$OUT/target-release/release/hl-node"
git status -sb
sha256sum artifacts/node/115/hl-node
```

`results.log` includes environment, preflight, per-component totals, release metadata and postflight identity. `build-results.log` extracts the Rust harness summaries and Python runner results. `commands.tsv` includes direct rustc dependency and fixture invocations. Paths in the logs are normalized to `$PROJECT`, `$OUT`, `$HOME` and `$TMP`. Exit codes and test counts are unchanged.
