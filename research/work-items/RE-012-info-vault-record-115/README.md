# RE-012 #3921 · Can the per-vault summary record be rebuilt as a whole?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on 6cd3e447ba. Static comparison at linked VAs with exclusive
ends. No captured executable or probe was run.

## Observations

The [cache read analysis](../RE-012-node115-vault-summaries-cache-read/README.md)
and [MIT response model](../../../src/info-api/src/response/vault_summaries.rs)
identify this projection. Both loop paths in 0x2382fa0 call through
0x64e5098 at 0x238308c and 0x2383409. The R_X86_64_RELATIVE addend
is 0x2ed78c0. This complete FDE ends at 0x2ed7b06.

| Output | Input and transformation |
|---|---|
| +0 relationship | Clone tag at +0. Tag 2 with children calls the recursive tree clone at 0x2f0be20. |
| +32 name | Fresh string from pointer +40 and length +48. Empty input skips allocation. |
| +56 TVL | Signed result of the call through 0x64e7920 to 0x44aad40, converted to f64 and divided by 1e6 at 0x4599a0. |
| +64 creation time | Date +128, seconds +132 and nanoseconds +136. Epoch milliseconds floored at zero by the signed conditional move at +0x183. |
| +72 and +92 addresses | 20 bytes each from +140 and +160. |
| +112 closed | Byte at +180 read before the equity call. |

The zero-child branch at +0x76 bypasses the clone. A nonzero length
with no root branches at +0x7f to the unwrap failure. The linked
location at 0x6461750 records btree/map.rs line 306 column 46.

## Interpretation and limits

[rows.rs](rows.rs) independently models the observed prefix and
120-byte output. Unused input words and three context words are
opaque. The equity function is an unresolved Rust dependency. There
is no stub result and no executable claim. A NaiveDateTime with
and_utc().timestamp_millis() matches. A same-layout DateTime<Utc>
control yields 572 bytes and loads the fractional field later.
This discriminates the compiled forms without proving the original
type spelling.

The builder matches **543/582 raw** and **582/582 placed**. The only
placement fields are ten four-byte ELF references using S + A - P.
One of 33 equal-length single-start FDEs matches outside those
fields. The recursive clone at 0x2f0be20..0x2f0c1e8 independently
places 968/968 bytes from 872 raw and 25 references. Both recursive
calls bind back to the same symbol. No additional clone credit.
CFI and LSDA sites agree for both bodies. A flipped entry opcode
and each shifted reference independently fail. [census.py](census.py)
checks dynamic slots, divisor, panic strings, source locations and
paths. Equity internals, tree drop 0x2f0c9d0, external runtimes,
linked unwind pointers and the wider cache remain outside the
comparison. No acceptance gate change.

## Reproduce

Use fresh directories from repo root with cached locked dependencies.
[build.sh](build.sh) uses the risk-question-entry allocator and
node-runtime num-traits with unwind and ThinLTO. It builds the
vendored Chrono 0.4.38 with the same Serde instance. Rustc 1.95.0
uses opt-level 3, overflow checks, 16 rlib codegen units and five
for ThinLTO. The allocator emits two cfg warnings. [offline.log](offline.log)
records both replays. [census.json](census.json) includes control bytes.

```sh
set -eu
p=research/work-items/RE-012-info-vault-record-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i33U work/i33V; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i33U/rows.sha256 work/i33V/rows.sha256
```
