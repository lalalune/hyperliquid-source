# RE-012 | Which JSON feature reaches the LZ4 total report?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base `043140db1f03cf49f10d462436a5f385ad28abb3`.
The earlier [endpoint comparison](../RE-012-node115-report-endpoints/README.md)
left a 528-byte integer writer against 553 target bytes. This replay
holds the compiler, locked crate versions and original TCP report source
fixed while testing the two feature-dependent serializer variants.

## Observed

The [report poll and writer](../RE-012-node115-report-lines/README.md)
transfer at `0x47853bd` to `0x476f710`, then at `0x476f875` to
`0x4774800`. The latter loads the 64-bit values at +16 and +24.
Both calls at `0x47748e3` and `0x47748f1` enter `0x4776000`.
The helper tests tag 1 before writing a comma or any digits. The
branch at `0x477600e` goes to `0x47761b0`. Immediately after the second
call, the enclosing writer tests the same tag before the ratio.
Its branch at `0x47748fb` goes to `0x4774b12`.

Both cold blocks load the same 40-byte unreachable message, Location
`0x6496c18` and panic slot `0x64df730`. The Location identifies
`serde_json/src/ser.rs`, line 510, column 42. Inside the authenticated
1.0.154 archive, that arm is guarded by `raw_value`. The adjacent
`arbitrary_precision` arm has line 508, column 40. The helper also
references the full 200-byte decimal table at `0x7e14cc` and the
`itoa/src/lib.rs` overflow Location at `0x6496600`, line 224, column 1.

## Comparison

| Extra serde_json features | Complete field size | Location | Disposition |
| --- | ---: | --- | --- |
| [Neither](base.json) | 528 | Absent | Extent differs |
| [arbitrary_precision](number.json) | 553 | 508, 40 | Wrong source arm |
| [raw_value](records.json) | 553 | 510, 42 | All 13 operands bound |
| [Both](both.json) | 592 | Both locations | Extent differs |

The two single-feature builds have identical [field and reserve bytes](records.hex).
The [other build](number.hex) fails the source-location check at offset
442. The correct variant has 503 raw equal bytes and 501/501 equal
outside 13 four-byte ELF PC32, PLT32 or GOTPCREL fields with addend −4.
[Proof](proof.py) checks the call path through the actual LZ4 task vtable
and both fields, with individual byte mutations and operand redirections.
The 142-byte reserve helper is rechecked without additional credit.
[Default](base.hex) and [combined](both.hex) outputs retain both extent
mismatches. The object-file paths differ from target paths. The check
compares the crate and file suffix and exact line and column.

The best supported configuration in this locked comparison is
`raw_value` enabled and `arbitrary_precision` disabled. The feature may
have been unified elsewhere in the original build. The experiment places
it on the comparison root and leaves standalone net-utils defaults alone.
The tuple panic does not show that the application emitted arbitrary raw
JSON. Only 553 dependency bytes gain credit. The aggregate frame itself
is 1069 against 1103. The rebuilt peer array is 1463 against 2006 and
uses four tuple-element calls where #115 directly invokes `0x4779320`.
The evidence does not establish the complete dependency graph or ELF.

A fresh build inlined RecordWriter::write_record in the uncredited
frame. This moved the aggregate count operands from +245/+258 to
+248/+263 in the single-feature builds. The first replay failed at
these offsets. [The alternate trace](inlined.json) preserves the
second set of complete caller hashes and offsets in all four builds.
The replay requires the inlined writer, gate and flush edges and
checks the same full integer and reserve bodies and panic Locations.
The original records remain unchanged. A [separate comparison](../RE-012-node115-lz4-rows/README.md)
reproduces the peer array outside the linked report build.

## Reproduction

Use Linux x86-64, Rust 1.95.0, cached dependencies, Python 3.14.10 and
Bash from the root. [Cargo.toml](Cargo.toml) reuses the report driver.
[Cargo.lock](Cargo.lock) retains the earlier itoa 1.0.11 and serde_json
1.0.154 archives. GNU objdump 2.47 was used with Intel syntax and the
complete FDE ranges. The compiled executables are never run.

```bash
set -eu
p=research/work-items/RE-012-node115-report-json
export RUSTFLAGS=-Csave-temps
for pass in a b; do
    export CARGO_TARGET_DIR="$PWD/$(mktemp -d work/report-json-$pass.XXXXXX)"
    for mode in raw-value number base both; do
        args=()
        case "$mode" in
            raw-value|number) args=(--features "$mode") ;;
            both) args=(--features raw-value,number) ;;
        esac
        cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml" "${args[@]}"
        python3 -B "$p/proof.py" "$CARGO_TARGET_DIR" "$mode"
        if [ "$pass" = b ]; then break; fi
    done
done
cmp "$p/records.hex" "$p/number.hex"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types include non-UI static reconstruction and a dependency comparison.
- [Offline validation](validation.txt) records the positive replays,
  feature controls and repository checks. The preceding [source tests](../RE-012-node115-report-lines/validation.txt)
  document the Foundation failures and focused transport passes.
- No captured code execution, chain interaction, keys, public networking,
  hosted CI or containers.
