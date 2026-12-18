# RE-002 · #3929 · MessagePack collection fields

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two complete 96-byte .text FDEs have the same negative two-byte-key
projection in the [third census](../RE-002-i3929-harness-same-extent-wave3/).
The mismatch at offset 26 is the length loaded into edx for a map key.
The [probe](typed.rs) compiles two distinct rmp-serde 1.3.0
SerializeStruct::serialize_field methods via serde 1.0.229 and rmp 0.8.14.
Both retain all four unmodified zero RELA operands. Each improves from
79 to 80 equal bytes, covering 80/80 outside those fields. The 32 operand
bytes across both records remain unresolved. No helpers earn credit.

| Prior index | FDE | Key at +18 | Two collect_seq branches at +6 and +70 |
| --- | --- | --- | --- |
| 104 | 0x260f920 | children at 0x459108 | 0x21f6dd0 |
| 131 | 0x282e020 | halted_assets at 0x5f6a93 | 0x225f810 |

Both direct calls at +43 reach 0x25e8750. The verifier compares complete
compiler sections and all 312 equal-size FDEs. It also checks compiler key
objects and section data, native key references, both conditional tails,
the common write_str destination and the callers. Three copies match the
halted_assets instructions and key text. The copies at 0x44fb810 and
0x5b6a250 have different key locations, collection writers and write_str
destinations. Only the original two census entries are considered here.
[Raw comparisons](comparison.json) preserve all scores and previous negatives.

## Callers and helpers

* At 0x25ddab0, the native writer passes its +48 field between triggerPx
  and isPositionTpsl. The typed Order projection places Vec<Order> at
  +48 and has stride 168. The collection writer at 0x21f6dd0 multiplies
  by 168 and calls 0x25ddab0 three times. Its 844-byte same-build section
  has 798 raw matches and agrees with the original [Wave 20 compiler
  output](../RE-005-node115-wave20-rmp-serde-a-census/). Changing the
  output writer yields 794 matches and four literal differences.
* At 0x27502f0 the +1224 field follows daily_exchange_scaled_and_raw_vlms
  and precedes override_max_signed_distances_from_oracle. The Risk
  projection uses a BTreeSet<u64> at that offset. The 589-byte
  [collection writer](../RE-002-i3929-rmp-seq-layouts/) calls 0x2386c70,
  loads eight bytes from the iterator result and reaches the two unsigned
  writers at 0x25e9c70 and 0x25e9f10. Its archived compiler projection
  agrees on 546 bytes and every literal. The [iterator
  census](../RE-002-node115-sysroot-residual-census/) has a qualifying
  Iter<u64, SetValZST>::next at 0x2386c70. Equivalent layouts remain
  possible. These witnesses support collection roles only.
* The probes model selected fields. Their type names and application
  layouts are inferences. The caller lengths are 874/1142 and 571/1561
  compiler/native bytes. The buffered Order writer has 1190/1401 bytes.
  The set collection helper inlines the iterator at 1035/589 bytes.
  Its unsigned helpers differ at 788/658 and 926/901 bytes. The common
  string and sequence-end methods differ at 1307/1184 and 436/446 bytes.
  The array-length helper matches the archived object. The verifier
  compares the original unlinked Wave 20 RMP methods separately.
* The same-length keys childrex and halted_assetx give identical
  instructions but fail data identity. Each swapped payload fails at
  +26. Every literal flip, omitted field and one-byte start shift fails.
  Each operand mutation preserves literal equality but changes the
  independently checked destination.

## Offline replay

Two independent Wave 13 builds supply locked dependencies. The probe
imports pinned Wave 20 contexts. Upstream crates retain their licenses.
The linker hook only copies compiler output. Neither the node nor the
probe runs. See [offline.log](offline.log) for the paired results.

```bash
set -eu
p=research/work-items/RE-002-node115-rmp-collection-fields
w=research/work-items/RE-002-node115-rmp-serde-json-monomorph-census/harness
d="$(mktemp -d)"
for i in 1 2; do
    CARGO_TARGET_DIR="$d/wave$i" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --release --locked --offline --target x86_64-unknown-linux-gnu --manifest-path "$w/Cargo.toml"
    python3 -B "$p/build.py" --wave-release "$d/wave$i/x86_64-unknown-linux-gnu/release" \
        --out "$d/clean$i"
    python3 -B "$p/rebuild.py" --objects "$d/clean$i"
done
for variant in actual control; do
    diff -rq "$d/clean1/$variant/objects" "$d/clean2/$variant/objects"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
