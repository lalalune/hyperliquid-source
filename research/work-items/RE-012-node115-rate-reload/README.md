# RE-012 · IP multiplier reload and error retention

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The question is when the IP bucket reset at `0x59dbbb4` commits a
replacement multiplier and which diagnostics survive a failed reload.
This work changes [the tracker](../../../src/net-utils/src/rate_config.rs)
and [file reader](../../../src/net-utils/src/rate_config/file.rs). It
extends the [initial mapping](../RE-012-node115-rate-config/README.md)
and [file path](../RE-012-node115-ip-config-file/README.md). Only the
598-byte reload FDE replaces an earlier transport size mismatch.

## Observations

* At `0x59dbba9` the receiver is the tracker at +0x28. The next operand
  selects `net_utils/src/rate_limiter.rs` line 131 column 20. The direct
  call lands at `0x57d32a0`. The caller passes this location in RSI.
  The callee saves it in R14 and forwards it in RDX at `0x57d335b` and
  RCX at `0x57d33ea`. The file reader immediately reuses RDX for the
  path length. Its use of the location is unproven.
* The cadence check precedes metadata. On a metadata error, `0x57d330b`
  drops the temporary error and returns false. For newer timestamps
  only, `0x57d335e` calls the loader with the path borrowed at
  `0x57d32dd`. A successful read replaces the multiplier and timestamp
  at +0x18 and +0x40, drops the old error at +0x38, clears the slot,
  and checks the argument cell at `0x64f01c0`. A failed read reports
  before replacing the error and keeps the previous timestamp.
* At creation, `0x477df0f` checks the same cell before the default write
  at `0x477df30`. A successful initial read checks it at `0x477e01b`.
  Both slow branches use the same Once table and caller record as
  `0x57d349e`. Failed initial loads bypass these success checks.
* The initial error, update error and previous-error report all go
  through `0x150b310`. Each prepares a null first word, leaves the
  next word unspecified and clears +0x10 through +0x15. The logger
  reads these fields at `0x150b350..0x150b383`. An optional context
  and six boolean flags model this layout. Their non-default meanings
  remain unknown. Sinks accepting only text keep their existing API.
* Both missing-file constructors also wrap their formatting arguments.
  `0x4769f70` and `0x582a220` each set a 10,000-byte budget and append
  `[...]` even on exact exhaustion. Their write tables share
  `0x14cd3b0`, which backs up over UTF-8 continuation bytes and sets
  the remaining count to zero. The budget covers the entire message.
  The untruncated error object remains available for later reports.

## Unwinding

The [comparison](records.json) includes the whole 64-byte exception
table at `0x3ce288`. All nine rows and the surrounding action data
agree byte for byte. The replay checks eleven call sites.

| Throwing operation | Landing | Effect |
| --- | --- | --- |
| Reader or Once initialization | `0x57d34d4` | Recheck metadata result before unwinding |
| Error report | `0x57d34c5` | Drop the incoming error, retain the old one |
| Old error drop after failed read | `0x57d34a6` | Install the replacement |
| Old error drop after successful read | `0x57d34b2` | Clear the slot, keep the new value and stamp |
| Drop while unwinding | `0x57d34f0` | Panic in cleanup |

## Comparison and limits

The [compile-only root](src/main.rs) instantiates the production
tracker with a zero-sized JSON store, a one-word optional error and
the shared whole-second metadata helper. A one-field decoded struct
is projected to its integer at the caller. The comparison retains the
location operand at the reader boundary and sends warning arguments
to a [compile-only sink](src/lib.rs). No probe binary was run.

The [raw object bodies](rebuilt.hex) are concatenated in decoded byte
offset order. The target bytes, object hashes, relocation offsets and
raw differences are in [records.json](records.json). The reload
matches 534 of 598 bytes raw and 518 of 518 outside 20 four-byte
PC-relative fields. The replay checks their destinations, relocation
types, addends, literals, imported unwind routine, cache state,
vtable entries and the exact 76-byte Once source path. It separately
checks the two display adapters, their write tables and the earlier
six rate helpers and eight file helpers. Supporting functions receive
no new coverage credit.

The reset in this projection reaches the expected monomorphization
but agrees on only 581 of 613 unmasked bytes. The clock, cadence,
argument initializer, loader, logger, opening routine and charging
caller still have different extents in this build. In particular,
the comparison logger is 38 bytes against 1,951. The real file store
carries a home and report callback, and adapts errors between two
separately resolved Anyhow packages. Its reified reload is 496 bytes.
The original generic probe gives 550. The earlier 344, 421 and 439
byte negatives remain in the earlier packets. These comparisons do
not establish single-build or complete transport identity.

## Reproduction

From the repository root, use Rust 1.95.0 with the locked offline
dependencies. GNU objdump 2.47 with
`-d -Mintel --no-show-raw-insn` was used on the selected FDEs.
The [replay](proof.py) reads the pinned ELF directly.

```bash
p=research/work-items/RE-012-node115-rate-reload
for dir in work/reload-a work/reload-b; do
  for bin in rate-reload rate-config ip-config-file; do
    CARGO_TARGET_DIR="$dir" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
      --release --offline --locked --bin "$bin" \
      --manifest-path "research/work-items/RE-012-node115-$bin/Cargo.toml"
  done
  python3 -B "$p/proof.py" "$dir"
done
for opts in '' '--features rate-files' '--features tokio-permits' '--features tcp-reports' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
```

The earlier scripts pin their pre-change callers. To replay their
original results, run the following with the same toolchain.

```bash
tree=$(mktemp -d work/prior-reload.XXXXXX)
mkdir -p "$tree/research/work-items" "$tree/src/net-utils"
for crate in "$PWD"/src/*; do
  if [ "${crate##*/}" != net-utils ]; then ln -s "$crate" "$tree/src/"; fi
done
cp -r src/net-utils/{src,Cargo.toml,Cargo.lock} "$tree/src/net-utils/"
c=research/work-items/RE-012-node115-rate-config
f=research/work-items/RE-012-node115-ip-config-file
dst=$tree/src/net-utils/src/rate_config
cp "$c/tracker-before-reload.txt" "$dst.rs"
cp "$f/file-before-reload.txt" "$dst/file.rs"
cp "$f/tests-before-reload.txt" "$dst/file_tests.rs"
for packet in "$c" "$f"; do
  cp -r "$packet" "$tree/research/work-items/"
  if [ "$packet" = "$c" ]; then bin=rate-config; script=replay; else bin=ip-config-file; script=routes; fi
  (cd "$tree" && CARGO_TARGET_DIR="$PWD/build" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
      --release --offline --locked --manifest-path "$packet/Cargo.toml" --bin "$bin")
  python3 -B "$packet/$script.py" "$tree/build"
done
```

## Evidence

- Change types: non-ui
- Test results: [Offline excerpts](validation.txt) cover the working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`. All 157 all-feature tests passed in debug and release. The [earlier repository-wide test](../RE-012-node115-admission-diagnostics/validation.txt) failed in 79 of 1,793 files and predates these changes.
- Proof of change: The earlier tracker failed the exact-limit warning test. The [updated tests](../../../src/net-utils/tests/rate_reload.rs) verify exhaustion, UTF-8 boundaries, retry, cache order, error replacement and unwind cleanup. Both rebuilds reject 518 single-byte instruction changes and 20 redirected operands on the reload.
- Runtime logs: [Synthetic tests and static comparisons](validation.txt) include isolated child processes that supply an invalid argument to observe initialization order. No captured binary, credentials, chain access or public network were used.
