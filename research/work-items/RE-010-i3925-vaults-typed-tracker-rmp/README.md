# RE-010 #3925 | SubAccountTracker MessagePack collector selection

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2de79fe31a. Can the three existing ser5 tracker windows
be placed from independently rebuilt ordered maps and surrounding
call edges? Static only. No gate request or additional coverage.

## Reproduce

Use the same two Linux x86-64 Rust builds as the sibling typed JSON
packet. From repository root with rustc 1.95.0 (59807616e, LLVM 22.1.2),
cargo 1.95.0, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33
use fresh outputs or reuse e1/e2 from the documented build.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-typed-tracker-rmp
d=research/work-items/RE-010-i3925-vaults-typed-tracker
for dir in "$p" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
bash "$d/build.sh"
python3 "$p/check.py" >work/v26/rmp-replay.log
cmp "$p/offline.log" work/v26/rmp-replay.log
```

The MIT RE-002-node115-trading-state-encoders harness uses serde 1.0.229,
rmp-serde 1.3.0 and IndexMap 2.7.1, release ThinLTO with 16 codegen
units, overflow checks and saved objects. Both maps pass a borrowed
IndexMap to collect_seq. No executable is run. Use --write for the
records and placed binary and --register via tools/vaults_registry_i3925.py
then make catalogue. Both prior candidates are preserved at each address.

## Evidence

ELF VAs with exclusive ends. Each 92-byte sub_account_tracker field
wrapper jumps at +60 to a 301-byte writer. The two compiled STT_FUNC
variants have identical bodies and numeric relocation records, with
different function symbols. One variant calls 713-byte length writers,
the other 309-byte writers. Select the former for the comparison.
Cross-path replay ignores local symbol hashes. The original census body
digest must equal the typed object digest.

| Writer | Wrapper jump | First collector | Second collector | Raw before / after |
|---|---|---|---|---:|
| 0x274c780..0x274c8ad | 0x2cea8fc | 0x2248b10 | 0x21f9730 | 269 / 301 |
| 0x366bfa0..0x366c0cd | 0x3d3490c | 0x413fd30 | 0x415d040 | 275 / 301 |
| 0x4d6e720..0x4d6e84d | 0x5677f9c | 0x52962f0 | 0x52b5fc0 | 275 / 301 |

Mask only six PLT32 and two PC32 four-byte fields per writer. The
object has three hits, all 807 non-field bytes agree. The previous
partial placement already matched 859/903 raw. Here each zero operand
receives destination minus four minus field VA. All 903 bytes agree
and each placed body is unique. A 24-byte CIE and 68-byte FDE per
body agree after placing the CIE pointer and initial PC. No LSDA.

## Inference and controls

Zero all three writers simultaneously. Observed extents and site counts
motivate the following selection rules. SubAccount rows 0x274c270,
0x366b850 and 0x4d6df50 supply map length, array length and write_str.
The wrapper also references the same string helper. Of eight adjacent
key pairs choose the nearest to the row's n reference. The 20-byte
user_to_sub_accounts and 21-byte sub_account_to_master match both
object literals. No indirect calls or vtable placements in these writers.

For each region, five FDEs have the required first collector extent
(3639 or 3805). Only one calls the row three times and its paired row
(0x274bfc0, 0x366b9f0 or 0x4d6e440) five times. Among 13, 13 and 8
candidates of length 1270, 1270 and 1438, exactly one per region has
at least seven distinct direct callees all shared with the first
collector. Both start their direct calls at the array length writer.
records.json retains the selected call lists. The E8 comparison uses
linear decoding within FDEs. It does not cover indirect callers.

Swapping in any other region's complete binding set passes masking and
gives no raw hit. All shifted starts, mask shifts, truncations, wrong
operands and non-field low-bit flips fail. offline.log includes candidate
counts, raw comparisons and hashes.

## Limits

The two compiled collectors measure 2270 and 1005 bytes in each variant,
so neither matches the observed extents. No collector credit. All nine
length and string destinations compare raw using the separate RE-002
rmp-encode-link dependency builds. Same-build helper closure, transitive
calls, data, ABI and whole component identity remain open. Next compare
the six collectors with the Address newtype and both row writer paths.
