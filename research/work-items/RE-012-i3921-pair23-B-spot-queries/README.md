# RE-012-i3921-pair23-B-spot-queries

## Which requests share the spot reader and what does the flag change?

Component `info-api`, #3921. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source comparison base `979e2fa219541d989738686f494d3d5c00d0d557`. No captured
code executed. All addresses below are original ELF VAs, ends exclusive.
Static observations and bounded inferences only. No new identity window or gate.

## Evidence

The [earlier owner review](../RE-015-node115-info-api-core-owners/README.md)
left the defining module of `0x296a390` unsettled because two of its callers
looked like DEX and map helpers. [Raw observations](observations.txt) trace
**all five direct references** to four Info API query chains. Treat this
11,270-byte response constructor as an **info-api reconstruction responsibility**.
Its original Rust module is still uncertain. L1 balance, account and calculation
helpers need their own ownership decisions.

For each row, `check.py` reads the request name at `0x643a9e0 + 16*arm`, resolves
the service jump at `0x600060 + 4*arm`, and checks both boxed-future vtable
stores, the relocated poll slots at +24 and the direct calls below the polls.
The starting leads are the [dispatcher](../RE-015-node115-info-api-dispatcher-map/README.md)
and [query](../RE-015-node115-info-api-query-map/README.md) maps.

| Request arm | Service entry | Outer / inner poll | Locked wrapper through direct caller of `0x296a390` | ECX |
| --- | --- | --- | --- | --- |
| 1 webData2 | 0x29761c8 | 0x297dac0 / 0x2978c30 | 0x29bad40 → 0x2a56420 → 0x2b7d0a0 | 1 |
| 8 spotClearinghouseState | 0x29764d8 | 0x2982930 / 0x2979500 | 0x29bd320 → 0x2a3af70 | request byte |
| 18 subAccounts | 0x2976446 | 0x29800f0 / 0x29786d0 | 0x29c2890 → 0x2a4b590 → 0x297acc0 → 0x234e4a0 → 0x2cfa630 | 1 |
| 19 subAccounts2 | 0x2976739 | 0x297d860 / 0x2979d70 | 0x29bc9b0 → 0x2a35de0 → 0x236be20 → 0x2cfa800 | 0 |

The reverse scan of all `.text` E8/E9 candidates for the 11 entries downstream
of the wrappers finds only the sites in these chains, including the tail jump
at `0x29badc9`. Each hit aligns to a decoded instruction from the containing
FDE start. No R_X86_64_RELATIVE addend names these 11 entries. This does not
exclude computed indirect callers. `0x2b7d0a0` and `0x2cfa800` are absent from
the base [inventory](../RE-015-node115-info-api-mapped-inventory/inventory.tsv).
Review them as additional intermediate functions before fixing a denominator.
The primary reader is already listed there. No double counting is warranted.

### Deserialization and flag forwarding

- `0x273ebc0` dispatches via table `0x5f46ac` entry 8 to `0x273f176`.
  It calls object visitor `0x1fbeca0`. The 21 key bytes compared at
  `0x1fbf0c8..0x1fbf14d` spell `ignorePortfolioMargin`. Omission leaves the
  sentinel 2 in R14B at `0x1fbee76`. The successful map exit masks it with 1
  at `0x1fbf3da` and stores **false** at request +8 at `0x1fbf3fa`.
- A present field requires a Boolean. The tag test at `0x1fbf1bb` sends a
  non-Boolean, including explicit JSON null, to `0x1fbf981` and
  `ContentDeserializer::invalid_type` (`0x21df140`). Vtable `0x64278a8`
  slot +24 resolves to `0x26a16a0` with expectation "a boolean". A second
  occurrence branches at `0x1fbf17a` to the duplicate-field error. These
  are serde errors, [mapped to 422](../RE-012-i3929-info-request-body/README.md)
  with the 56-byte message at `0x45b9da`. The probe checks the public
  handler's status and body, excluding headers.
- Request serializer `0x273bf30`, table `0x5f45d0` entry 8, takes the user
  from +9 and the Boolean from +8. The service copies +8 to +0x68 and
  loads it at `0x29764f0`. Constructor `0x297c770` transfers it to outer
  future +0x2a. The outer poll transfers it to inner +0x19 and the inner
  poll to the closure at +0x10. `0x2a3af89` loads R15B. At `0x2a3b0bc`
  and `0x2a3b216` it is zero-extended into ECX before the calls.
  RDI points to output, RSI to the 20-byte user and RDX to state.

### Branch behavior

`0x296a390..0x296cf96`, FDE `0x115d354`, saves ECX in EBP. The lookup
at `0x296a4fd` supplies a class from result +0x3c. Class 4 tests state
+0x7b8. All other classes test +0x7b9. A nonzero tested flag forces class
1 and bypasses the calculation even when ECX is zero. The meanings of
these two state flags remain unassigned.

| Effective class | ECX zero | ECX one |
| --- | --- | --- |
| 0, 1, 2 | bypass | bypass |
| 3 | call `0x2c64870` with R9D zero | bypass |
| 4 | call `0x2c64870` with R9D one | bypass, still emit `portfolioMarginEnabled:true` |

This refines the class-only rule in the [subaccount packet](../RE-012-i11361-sub-accounts/README.md).
The checker evaluates a static transcription of the branch comparisons
against the table for all 40 combinations of class 0..4, two Boolean state
flags and ECX 0/1. Four combinations reach the calculation, 36 bypass it.
Nine single-byte corruptions of private copies of the selected instructions
are rejected by anchor checks or change decisions. No target helper runs.

On bypass, `0x296a6bc` clears the ratio tag and the three map slots
at `0x296a6d2`, `0x296a6fa`, `0x296a722` receive `0x8000000000000001`.
The return tail copies them to +0, +0x40, +0x60 and +0x80. The compare at
`0x296a9f7` tests for class 4 and `0x296aa62` stores its result at +0xa0.
The ready service result has tag 11 (`0x2974f7e`). Response dispatch
subtracts 2 and table `0x642598` entry 9 leads to `0x2f00fc9`, copying
168 bytes and calling `0x2efe550`. Its [writer](../RE-012-node115-spot-state-json-schema/README.md)
at `0x2f0eb30` omits the ratio and all three token maps on these sentinels.
The enabled flag is independent. Neither the balance rows nor escrows can be
reconstructed by deleting JSON keys from a precomputed enriched reply.

## Implementation and comparison

[decoder.tsv](decoder.tsv) retains nine baseline requests. Seven status/body
pairs agree with the inferred result for an empty synthetic account.
Explicit null returns 200 instead of 422. A duplicate flag returns 422 with a
different error body. [responses.tsv](responses.tsv) retains eight handler
responses. Columns are enabled, precomputed enrichment present, ignore, body.
For empty balances and escrows with ignore true, two of four bodies agree.
Two include all four suppressed fields. The other four cases are controls
without a target calculation comparison. The fixtures exercise the public
Rust snapshot API and do not establish reachability of these precomputed
snapshots from live state. The bugs refer to the pinned base.

## Reproduce

Use Python 3.12.14, Capstone 5.0.7 and rustc/cargo 1.95.0 from the repository
root. [Offline log](offline.log) records Darwin arm64 host builds using the
locked local dependency graph and a pre-existing unused-import warning.
The two small Rust probes invoke the source handler in process. No socket
is opened. The reader of ELF data verifies the full digest, checks actual
FDE extents via the frame header and PC-relative FDE records, and decodes
34 complete ranges for instruction boundaries. The printed selections
contain raw bytes and input body hashes. No relocation mask is used.

~~~sh
p=research/work-items/RE-012-i3921-pair23-B-spot-queries
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff - "$p/observations.txt"
# Replay the retained counterexamples on the source comparison base.
shasum -a 256 -c "$p/source.sha256"
sh "$p/probe.sh" | diff - "$p/responses.tsv"
sh "$p/probe.sh" decoder | diff - "$p/decoder.tsv"
~~~

## Results and limitations

The static check compares the saved baseline outputs and preserves differences.
It does not invoke the probes or certify a patched handler. No compiled Rust
body comparison, helper closure, real-state execution, or full-scope review
is claimed. The class 3/4 calculation, balance-row differences, cache
consistency, other requests, exception behavior and general indirect
reachability remain open. Next compare the same user's pre-calculation and
post-calculation balance rows before exposing the former through the handler.
