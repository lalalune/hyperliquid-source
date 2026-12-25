# RE-005 #3912 · Buffered HIP-3 proxy serializers

Component `action-wire`, Linux x86-64 `artifacts/node/115/hl-node` #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b21ecf619e8f. Change type is non-UI. The two type-string rows in the
[function inventory](../RE-010-node115-action-wire-function-inventory/inventory.tsv)
name Hip3StarProxyOperation. Can one Rust enum reproduce both buffered
serializers and identify the fields passed through their three field writers?

## Evidence

[driver.rs](driver.rs) derives Serialize for the seven proxy variants. It
uses the existing order, user, decimal and collection types. The cancel
writer follows the [cancel buffer](../RE-005-hip3-cancel-250d8a0/README.md)
field order and omits false f. The error types below are inferred from the
corresponding newtype variant callees and confirmed by compiling both
specializations together. The return value is Serde Content before final
formatting. Addresses are half-open ELF virtual ranges.

| Error | Whole function | FDE | LSDA | Raw equal | Equal outside RELA |
| --- | --- | --- | --- | --- | --- |
| serde_json | 0x28c0b10..0x28c117d | 0x1155460 | 0x240730 | 1424/1645 | 1421/1421 |
| rmp_serde | 0x28c1180..0x28c183d | 0x11554a4 | 0x2407ac | 1504/1725 | 1501/1501 |

[comparison.json](comparison.json) preserves the raw differences, target
operands, compiled references and local helper bodies. [bodies.bin](bodies.bin)
holds two complete post-ThinLTO object functions. Each has 56 four-byte
PC32, PLT32 or GOTPCREL fields with addend −4. No other bytes are masked.
[check.py](check.py) checks both tables, all literal references, GOT slots
and direct destinations against the digest-bound image. The two 124-byte
exception tables match. The CIE comparison resolves the personality
pointer. The JSON object has four extra trailing DW_CFA_nop bytes, and
the MessagePack object's CFI has the same length as the target.

## What the field writers establish

* Tables 0x5fbdbc and 0x5fbdd8 both dispatch variant 4 to cancelAll.
  The assets calls at +359 and +368 reach 0x25c1d30 and 0x25c19c0.
  Subtracting the input word from zero overflows only for the high-bit-only
  value. That path writes Content tag 14 (None). The other path writes
  UnvalidatedVec around UnvalidatedCollection. This distinguishes a missing
  list from a present empty vector while retaining the assets field.
* Variant 6 passes destination at +32 and amount at +8 of the proxy.
  The destination writers 0x25c2440 and 0x25c0850 refer to Address and
  User. The amount writers 0x25c10e0 and 0x25c0cc0 refer to DecimalString
  and Unvalidated. Both names matter in the buffer even when the outer
  wrapper is invisible in the final MessagePack string.
* The six complete field writers and three cleanup bodies match outside
  their own relocations in this build. The [regression tests](../../../tests/test_action_wire_hip3_proxy_content_115.py)
  check the wrapper name operands, table order and corruptions at each
  of the 448 displacement bytes. The two-unit control gives 1643 and 1723
  bytes. Truncating either accepted body or flipping a bit at entry or
  any of the fourteen variant destinations fails replay.

## Verification and limits

[Offline log](offline.log) and [comparison log](comparison.log) cover two
fresh builds, independent object and target replay and the controls. Rust
tests compare the compact and named proxy suffixes for all sixteen
cancelAll and sendAsset cases from the
[perp wire records](../RE-005-node115-perp-wire/records.tsv), including
nil, empty, 15 and 16 assets, u32::MAX and UTF-8 amounts.

The local cancel bodies are 900 and 1107 bytes versus 842 and 916.
The local order bodies are 465 and 497 versus 675 and 755. The four
destinations are verified separately using the cancel packet and
[Action serializers](../RE-010-alt-action-serializers/README.md).
These are distinct compilations. No additional helper credit, target
link placement, parser acceptance, transitive equivalence or whole-module
identity is claimed. The captured node was only read as data.

## Reproduce

From the repository root with Python 3, pyelftools and Rust 1.95.0, using
fresh build directories. The locked offline build exposes ContentSerializer
and retains shared vector growth functions in a scratch copy of Serde
1.0.229. The original vendored sources stay unchanged.

```sh
p=research/work-items/RE-005-node115-hip3-proxy-content
for n in a b; do
    bash "$p/build.sh" "work/proxy-$n"
    python3 -B "$p/check.py" --build "work/proxy-$n" | cmp - "$p/comparison.log"
done
python3 -B "$p/check.py" | cmp - "$p/comparison.log"
python3 -B -m unittest -v tests/test_action_wire_hip3_proxy_content_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
