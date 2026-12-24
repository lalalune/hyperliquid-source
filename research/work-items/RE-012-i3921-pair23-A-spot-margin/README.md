# RE-012 #3921 — Spot account responses with and without the margin calculation

Component `info-api`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `979e2fa219541d989738686f494d3d5c00d0d557`. The base source hashes
still matched at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
MIT. No captured executable ran. This is a bounded Rust handler comparison.

## Evidence

The [independent branch and writer packet](../RE-012-i3921-pair23-B-spot-queries/README.md)
records the source hashes, byte-level observations, callers, vtable slots,
40 branch cases, nine corrupted instruction controls and original responses.
All addresses here are ELF VAs. The map visitor at `0x1fbeca0` rejects a
duplicate at `0x1fbf17a` and non-Boolean values at `0x1fbf1bb`. With no
flag, the sentinel 2 becomes 0 at `0x1fbf3da`. The service at `0x29764d8`
passes the decoded flag into the query that calls `0x296a390`. The ECX
argument bypasses the margin calculation at `0x296a535`. The reader then
clears the ratio tag and marks three maps absent. It sets the enabled
flag independently at `0x296aa62`. The writer at `0x2f0eb30` omits these
absent fields, even if enabled is true. The error body is the serde failure
case at [0x2f07444](../RE-012-i3929-info-request-body/README.md).

## Implementation and comparison

The snapshot handler previously validated the field as nullable and
discarded it. It now defaults a missing flag to false and rejects explicit
null in both the router's pre-charge validation and the direct handler.
The scanner reports the position of repeated declared payload fields to
its callers. The existing public discriminator parser retains its syntax
diagnostic. HTTP dispatch returns the deserialization error for those
duplicates. That mapping applies to repeated declared payload fields
across variants. Only the spot flag has a new duplicate-field trace here.

The modified `src/info-api/src/response/spot.rs` writer borrows a separate
balance slice for a bypassed query. It retains escrows and the account
mode but omits the four margin fields, without changing the stored reply.
The pre-calculation collection is built at `0x296a4c6` and taken directly
at `0x296a68c`. A snapshot producer must populate
`spot_balances_without_margin` for each owner whose pre-calculation rows
differ, including an explicitly empty list. A missing override means
the normal and pre-calculation balance rows are identical. This sparse
representation is an implementation choice. Real state extraction and
the actual calculation at `0x2c64870` remain open.

The same [decoder](decoder.tsv) and [empty-account](responses.tsv) probes
now agree on **13/13** status/body or body comparisons, previously 9/13.
Four additional non-bypass control outputs stayed byte-identical. The
probe asserts 200 for all stored snapshots. See [comparison.log](comparison.log).
The five new integration tests also check changed balance rows, an empty
override, a missing user, escrow preservation, nested and escaped keys,
and the rate-limit cost of a valid retry after five non-Boolean inputs.
The example numeric rows are synthetic fixtures. No arithmetic or
reachability claim is made for those amounts.

## Reproduce

Use the two paired packets in the same tree, Rust 1.95.0 (59807616e),
Python 3.12.14 and Capstone 5.0.7. From the repository root after applying
the changes, using the existing path dependencies and lockfile, run

~~~sh
p=research/work-items/RE-012-i3921-pair23-A-spot-margin
b=research/work-items/RE-012-i3921-pair23-B-spot-queries
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
shasum -a 256 -c "$p/source.sha256"
python3 -B "$b/check.py" | diff - "$b/observations.txt"
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_TARGET_DIR="$PWD/work/i3921-spot-test"
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml --test spot_margin_115
cargo +1.95.0 check --offline --locked --manifest-path src/info-api/Cargo.toml --target x86_64-unknown-linux-gnu --tests
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
deps="$CARGO_TARGET_DIR/debug/deps"
for name in decoder probe; do
    rustc +1.95.0 --edition=2021 "$b/$name.rs" -L "dependency=$deps" \
      --extern "info_api=$(find "$deps" -name 'libinfo_api-*.rlib')" \
      --extern "global_constants=$(find "$deps" -name 'libglobal_constants-*.rlib')" \
      -o "$CARGO_TARGET_DIR/$name"
done
"$CARGO_TARGET_DIR/decoder" | diff - "$p/decoder.tsv"
"$CARGO_TARGET_DIR/probe" | diff - "$p/responses.tsv"
python3 -B "$p/compare.py" | diff - "$p/comparison.log"
~~~

Use a fresh target directory. To reproduce the baseline, follow the B
packet at the base source hashes. The new override test uses an added
field and cannot compile on that base. The original shared probes
instead exercise the same public interface on each revision.

## Results and limitations

[Offline test log](offline.log), Darwin arm64, isolated source copy with
absolute scratch paths removed. All 175 crate tests passed, including
five new tests. Linux x86-64 test code passed cross-checking. Existing
`global-constants` unused-import warning retained. No test ran on Linux
hardware, no HTTP sockets, no header comparison, no Rust symbol or
relocation comparison for this handler, no identity or other gate change.
Next recover the state projection before and after `0x2c64870` to construct
both sets of balance rows directly.
