# RE-002 · EIP-4895 withdrawal sequence readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Reconstruction

The [Alloy probe](../RE-002-node115-deps-wave-alloy-serde/)
already recorded these two candidates at json16 records 156
and 249. Two isolated Rust 1.95.0 ThinLTO builds with v0 symbols
identify the element type as `alloy_eips::eip4895::Withdrawal`
through `serde_json::read::StrRead`. Both reproduce the same 423-byte
unlinked compiler function and eight unchanged relocation fields as
the original Alloy probe. The [same-extent census](../RE-002-i3929-harness-same-extent-census/)
records 1050 and 1467 instead encode a four-byte name and two keys
at offsets 186 and 192. The fresh compiler emits lengths ten and four.
These are replacements of the two prior candidates under their existing
IDs. The matching Alloy archive rows have no separate credit.

| Visitor | Caller | Prior raw | Compiler raw | Outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x2689d40 | 0x1e396c0 | 389 | 391 | 391/391 |
| 0x38a8670 | 0x3fc3820 | 391 | 393 | 391/391 |

Both callers make their own direct call at operand 194. The
field tables are distinct. Absolute pointer relocations and lengths
recover `index`, `validatorIndex`, `address` and `amount` in
that order in both. Each also points to its own `Withdrawal`
string. Only these two of the 57 equal-size FDEs match outside
operands. The target guided selection. Domain scores record raw
equal counts and numbers of non-relocation differences.

## Independent checks and limits

Both 303-byte sequence helpers and the shared 100-byte growth
helper agree with the typed rebuild outside their fields. The
first struct reader at 0x1f49800 also agrees outside fields.
The second at 0x40d2900 has a 3058-byte extent against 2976
compiled bytes. The peer audit retains this mismatch. Eight
key references with explicit lengths and two diagnostic formats
independently corroborate each reader. The second uses different
cleanup code. A separate exploratory build retaining a JSON error
drop still produced the shorter reader.

The allocator in the harness is an ABI shim. The verifier checks
that both deallocations use the slot of the previously identified
[node jemalloc routine](../RE-002-node115-jemalloc-source-link/)
and validates the dynamic unwind import. It claims no equality for
the shim, helpers, callers, data or linked addresses. All 16 fields
remain unresolved. Two raw agreements within fields are zero bytes
that also occur in the native displacements. No bytes are placed or
substituted. Neither visitor is raw exact.

## Offline replay

The [log](offline.log) covers two separate target directories.
The first build resumed compilation after restoring the original
sibling allocator shim in the isolated source tree. The second
built from a fresh directory. No probe or captured target runs.

```sh
set -e
p=research/work-items/RE-002-node115-serde-alloy-withdrawals
prior=research/work-items/RE-002-node115-deps-wave-alloy-serde
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
export CARGO_HOME="$tmp/empty" CARGO_BUILD_JOBS=2 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$PWD=/src"
for i in 1 2
do
  cargo +1.95.0 rustc --locked --release --offline --manifest-path "$prior/Cargo.toml" \
    --features json-str --bin alloy_codecs --target-dir "$tmp/build-$i" -- -Clinker=true
  python3 -B "$p/rebuild.py" --objects "$tmp/build-$i/release/deps"
done
```

## Original census replay

Registering the two 423-byte readers blocked both original peer replay tests.
The old check required the active source hash to equal the failing candidate
even when replaying the matching archived Alloy body. The exceptions are
limited to Alloy rows 156 and 249. The verifier now requires the full original
HSE records 1050 and 1467 under `prior_candidate`, the unchanged Alloy bodies
and relocation tables, and the pinned typed comparisons. The two ID and
extent pairs cannot be interchanged. All original negative comparisons remain
in the census. No other peer is eligible for this substitution.
