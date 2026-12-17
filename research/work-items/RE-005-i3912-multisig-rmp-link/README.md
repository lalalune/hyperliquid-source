# RE-005 · #3912 · MultiSig MessagePack placement and signing bytes

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [nearest-pair rule](../RE-005-i3912-signature-rmp-link/README.md)
failed for the Signature writer at `0x2dd2be0`. Can the actual collection
callers identify its encoder family and predict the fields of the four
remaining MultiSig functions from the two Rust builds?

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, Python 3.14.10, pyelftools 0.33 and rustc 1.95.0 on `f41a7d36d4e8e6931162d3fd647294855c102d21` plus this packet and the accompanying tests. Both independent Rust harnesses reproduced twice. All 14 focused Python and 98 action-wire Rust tests passed. Clippy passed with warnings denied. See [offline output](validation.txt) and the commands below.
- Proof of change: [Raw comparisons and witness sites](comparison.json) show 1,494 matching bytes before placement and 1,662 after it. The registry retains the original candidates. The change adds no function coverage. [Encoder vectors](wrappers.tsv) compare the public Rust API with three tagged paths and the signing path.
- Runtime logs: [Static replay](validation.txt) and [short writes](growth.tsv). No captured executable, key material, chain actions or network inputs were used for the tests.

## Derivation

[multisig_objects.py](multisig_objects.py) extracts [symbols, roles and
fields](objects.json) from both offline builds of each of the existing
[signing](../RE-005-i3912-multisig-rmp-serializers/driver.rs) and
[tagged](../RE-005-i3912-multisig-tagged-rmp/driver.rs) harnesses. Their
archived Rust sections must reproduce exactly. The older five-function
self-test in the log includes **two withdrawn candidates**. Neither is
used here. Separate [Rust reconstructions](../RE-005-i3912-signature-rmp-callees/README.md)
account for those other two Signature writers.

[multisig_placement.py](multisig_placement.py) overwrites all four target
FDEs and both other Signature functions in a private ELF image before
deriving any fields. It rejects overlapping reads and repeats with both
zero and FF fills. The two predictions must be identical. The inputs
include established function starts and extents. For outside references
it checks the FDE, compiler body digest and non-relocation bytes in the
[peer archive](../RE-010-alt-action-serializers/README.md) or
[Action dispatcher](../RE-005-node115-action-serialize-dispatch/README.md).
It decodes each selected field from that outside body.

1. The dispatcher at `0x36b1600` directly calls the tagged writer.
   Its children supply 62 array-header calls agreeing on `0x3d50270`.
   Of five collection parents calling Signature, only `0x419f340`
   uses that header. The parent at `0x2272fc0` repeatedly calls
   `0x2dd2be0` and uses a different array header, `0x25e7940`.
2. Grouping by array header alone failed. Five collection loops mix
   string writers `0x25e8750` and `0x25e8bf0`. The field report retains
   these conflicts. Restrict witnesses to serializers referencing array,
   map, string, unsigned integer and U256 operations together. All 12
   Signature-family and 13 MultiSig-family witnesses agree within each
   group. Both 915-byte U256 helpers call the corresponding string
   writer twice and share the indirect hex slot `0x64e4d08` pointing
   to `0x2eabb50`.
3. Choose the nearest disjoint sibling serializers referencing the same
   compiler keys, checking the bytes in .rodata. Two siblings agree
   for the Signature fields and two for UnvalidatedCollection. One
   MultiSigAction and one MultiSigPayload sibling supply the other keys.
   The payload call is an internal binding to the previously established
   address. The embedded Action uses the dispatcher above.
4. Resolve 33 PLT32, 13 PC32 and two GOTPCREL fields, width four,
   addend −4. Compare [placed bytes](placed.hex) with the original ELF
   only after prediction. All 48 individual destination shifts of +8
   fail. The final comparison has no masks.

| FDE, exclusive end | Rust role | Fields | Raw before | Raw after |
| --- | --- | ---: | ---: | ---: |
| `0x2dd2be0..0x2dd2d65` | Signature | 11 | 345 | 389 |
| `0x3c26bf0..0x3c26dc3` | Tagged MultiSig | 12 | 428 | 467 |
| `0x3c27530..0x3c27681` | Bare MultiSig | 10 | 304 | 337 |
| `0x3d2fb50..0x3d2fd25` | Payload field | 15 | 417 | 469 |

## Wire behavior and limits

[writer_paths.py](writer_paths.py) uses the static integer interpreter
with a synthetic heap, modeled allocation and libc copies. In array and
map modes the three tagged paths at `0x2d45780`, `0x4d91dd0` and
`0x3c26bf0` agree on bytes and growth for 0, 1, 2, 15 and 16 signatures.
The bare writer drops the tag and decreases the container count by one.
The Rust test checks the named signing encoding, both tagged modes,
round trips and truncated inputs.

At two signatures, forcing the first growth to fail at every short
capacity and testing exact fits gives 3,973 probes including eight
exact fits. The 1,971 distinct short cases retain the prefix length,
requested size and three error words. The three tagged routes have the
same short cases. Take the specified prefix from the corresponding
two-signature vector. The third Signature writer also reproduces 512
earlier recovery-byte vectors and 602 buffer cases.

Only a nested noop is exercised here. The Rust harnesses use stand-in
Action variants. The grouping and key association are inferences.
This evidence does not reconstruct the historical link layout, all
called helpers or all nested Action behavior. The module identity gate
remains open.

## Reproduction

Run from the repository root with the pinned offline sv1 dependencies.

```sh
d=research/work-items/RE-005-i3912-multisig-rmp-link
out="$PWD/work/aw16/next115/canonical"
mkdir -p "$out"
export CARGO_TARGET_DIR="$PWD/work/action-wire-115/domain-proof/target"
for kind in action tagged
do
    src=research/work-items/RE-005-i3912-multisig-rmp-serializers
    if [ "$kind" = tagged ]; then src=research/work-items/RE-005-i3912-multisig-tagged-rmp; fi
    bash "$src/build.sh" "$out/$kind"
    python3 -B "$src/verify.py" --self-test --build-dir "$out/$kind"
done
unset CARGO_TARGET_DIR
uv run --offline --with pyelftools==0.33 python -B "$d/multisig_objects.py" "$out"
python3 -B "$d/multisig_placement.py"
python3 -B "$d/writer_paths.py"
python3 -B -m unittest -v tests/test_action_wire_multisig_rmp_link_115.py tests/test_action_wire_i3912_multisig_rmp_serializers_115.py tests/test_action_wire_i3912_multisig_tagged_rmp_115.py tests/test_action_wire_signature_rmp_link_115.py tests/test_action_wire_signature_rmp_callees_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo +1.95.0 clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
