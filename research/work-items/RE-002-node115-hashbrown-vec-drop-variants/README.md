# RE-002. Vec drop stride comparisons

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [rebuild](rebuild.py) tests five compiler sections from three
[Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/) harnesses.
The same generic Vec destructor symbol appears in the [earlier
measurements](../RE-002-i3929-harness-same-extent-census/). The failures
are confined to the two pointer increments inside each function.
For all eight [comparisons](records.json), both the ordinary iteration
and unwind cleanup advance by the same positive stride and call the
same external .text FDE. Concrete element types remain unknown.

| Start | Stride | Callee | Probe |
| --- | ---: | --- | --- |
| 0x23251c0 | 40 | 0x22f9b80 | thinlto_sv1 |
| 0x2325490 | 152 | 0x22f9f70 | thinlto_sv2 |
| 0x2325510 | 288 | 0x2315540 | rt_cli_regex_par_crypto |
| 0x2325c40 | 152 | 0x230ff80 | thinlto_sv2 |
| 0x2326300 | 712 | 0x22feb40 | thinlto_sv2 |
| 0x2327450 | 288 | 0x22fb890 | rt_cli_regex_par_crypto |
| 0x2327940 | 160 | 0x22fa200 | rt_cli_regex_par_crypto |
| 0x2327c00 | 40 | 0x2310540 | thinlto_sv1 |

Raw agreement grows from 796 to 818 of 946 bytes. All 818 bytes
outside the 32 unresolved four-byte fields agree. Zero complete
FDEs are byte-for-byte equal. Callee observations only corroborate
the layout. No bytes are filled from node #115.

The [compiler bytes](bodies.bin) come directly from unmodified
STT_FUNC sections with complete FDE lengths. Field offsets, kinds,
widths and addends agree with each earlier comparison. The rebuild
verifies the input and archive hashes and repeats all prior measurements.
All 18 other same-length layout trials fail under their own masks.
The verifier flips each byte's low bit independently and drops each
field in turn. Every edit outside a relocation and every field omission
breaks qualification. No node or probe execution is required.

## Offline proof

The [log](offline.log) records two separate sets of compiler outputs.
Use Rust 1.95.0 on Linux x86-64 with Python 3.14 and pyelftools 0.33. Repeat the commands in a fresh directory per run.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-vec-drop-variants
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/vec-drop-variants.XXXXXXXX")
for h in rt_cli_regex_par_crypto thinlto_sv1 thinlto_sv2; do
    set --
    if [ "$h" != rt_cli_regex_par_crypto ]; then
        set -- --target x86_64-unknown-linux-gnu
    fi
    CARGO_TARGET_DIR="$build/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --manifest-path "$p/harness/$h/Cargo.toml" --release --locked --offline "$@"
done
python3 -B "$d/rebuild.py" "$build"
```
