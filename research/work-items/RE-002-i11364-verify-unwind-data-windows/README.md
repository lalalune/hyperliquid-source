# RE-002 #11364 · Unwind data windows from the builds of verify.py packets, and the padding cases explained

- **Component ID**: per window, the owner of the function's registered `.text` window
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc 1.95.0 (59807616e 2026-04-14), LLVM 22.1.2, x86-64 Ubuntu 24.04, crates from the local cargo cache only
- **Claim status**: observation. Every registered record is what rustc emitted for a function whose code equals a registered
  window outside relocation fields. Link fields are computed from addresses, and every registered byte equals the node.
- **Static only**: the node is parsed, never executed.

## Question

[RE-002-i11364-unwind-join](../RE-002-i11364-unwind-join/README.md) had two groups of functions that were almost settled:

1. **382 `program-only`**: their packets' `verify.py` committed the call-frame program, the augmentation and the exception table, but not
   the padding at the end of the FDE and not the other CIE fields.
2. **268 `padding`**: the rebuilt record differs from the node only in padding.

## Result

### 1. Whole records from the packets' own builds

[extract.py](extract.py) runs the `rebuild()` of these packets again and keeps the whole records.

| Section | Records | Windows | Bytes | Filled link-field bytes |
| --- | ---: | ---: | ---: | ---: |
| `.eh_frame` | 494 | 439 | 39,288 | 5,280 |
| `.gcc_except_table` | 332 | 291 | 33,956 | 0 |
| `.eh_frame_hdr` | 494 | 438 | 3,952 | 3,952 (all computed) |

77,196 bytes in all, from 206 builds ([builds.tsv](builds.tsv)). 246 more records are left out, because another packet has
registered their bytes, 27 of them (19 functions) RE-006-i3915-orderbook-unwind-data. In the join, `program-only` falls from 470 to 138 functions with these windows, and `no-result` from 4,419 to 4,272.

**Filled bytes are not compiled content.** The windows have `relocations: null`, so the catalogue counts the filled bytes
as equal non-relocation bytes, as for the other unwind shards.

### 2. All 277 padding cases follow one rule

[position.py](position.py) takes the node's record, adds or removes four `DW_CFA_nop` bytes, and hashes it. For **277 of 277** records in the
committed ledgers this gives the hash of the compiled record. So the program, the CIE content, the personality and the table are equal.

LLVM and GNU `as` round only the last FDE of an object up to eight bytes
([RE-002-i11364-fde-object-boundaries](../RE-002-i11364-fde-object-boundaries/README.md)). The node agrees in every case:

| Case | Records | Mark in the node |
| --- | ---: | --- |
| last in the object of the rebuild only (+4 bytes) | 251 | none of them |
| last in an object of the node only (−4 bytes) | 26 | all of them are among the 457 marked records |

The difference comes from the place of the function in its object, not from its code. These records stay unregistered: their bytes
would need a build that puts the function at the other place. [position.tsv](position.tsv) lists them.

## Method

1. `extract.py` loads a packet's `verify.py` and calls its `rebuild()` for each build in `cases.json`, with one shared target folder and fewer
   cargo jobs. No compiler argument changes. Objects go through the matcher of
   [RE-002-i11364-sweep-unwind-data-windows](../RE-002-i11364-sweep-unwind-data-windows/README.md): the record has the window's hash, the size is the
   window's, the code is equal outside relocation fields, and at least 8 code bytes lie outside them. Every open window is
   looked for in every object, so a build also gives records for functions of other packets.
2. [register.py](register.py) and [hdr.py](hdr.py) run the scripts of that packet unchanged, with this packet's files and shards.

Nothing was downloaded. [copied-crates.tsv](copied-crates.tsv) lists 35 crate archives that this box lacked and that came from the caches of the
project's other build boxes; each has the checksum that a committed Cargo.lock names.

## Builds

276 packets were tried: 190 built completely. 78 have a `verify.py` of another form, without `builds()` or with another
`rebuild()`, and were not built. Eight gave an incomplete result:

| Packet | Reason |
| --- | --- |
| `RE-002-node115-hyper-server-units`, `RE-002-node115-hyper-server-axum` | serde_json 1.0.150 is not on the boxes |
| `RE-008-node115-register-validator` | ed25519-consensus is not found offline |
| `RE-002-node115-thinlto-std-vendor-census-units2` | clap_derive is not found offline |
| `RE-009-node115-archive-value-ownership-units` | the lock file of the harness does not fit its manifest |
| `RE-002-node115-timeout-verify-folders` | unresolved imports from `d1_base` |
| `RE-001-node115-chain-signer-sets`, `RE-008-node115-force-increase-epoch` | the build left no objects |

The builds ran with a scratch version of `extract.py` that had the same calls. The committed script was then run on five of these packets: 40 of 40 records came out the same.

## Controls

- `register.py --self-test`: a function start one byte later, another CIE, a table four bytes later, the record without filled fields,
  and a flipped call-frame byte are rejected.
- `hdr.py --self-test`: seven corruptions of its method are rejected.
- `position.py --self-test`: the unchanged record, eight bytes of padding, a changed first instruction, a changed last table byte, and
  the hash of another record are rejected. A mark in the node that contradicts the padding is an error.

Output: [offline.log](offline.log).

## Limits

- The binding is the code, not its call targets.
- The ledgers move on: `position.py` checks the rule for every padding record of the checkout and says how many rows of the list changed.
- 4,272 compared functions still have no unwind result. Most come from packets with other build scripts.

## Reproduce

```sh
p=research/work-items/RE-002-i11364-verify-unwind-data-windows
python3 $p/register.py --check && python3 $p/register.py --self-test
python3 $p/hdr.py --check && python3 $p/hdr.py --self-test
python3 $p/position.py && python3 $p/position.py --self-test
python3 -m unittest tests.test_verify_unwind_data_windows_11364
(cd $p && sha256sum -c MANIFEST.sha256)
# builds: hours, offline, rustc 1.95.0; records go to work/verify-unwind-data/extract
python3 $p/extract.py plan && python3 $p/extract.py packets work/verify-unwind-data/list.txt
python3 $p/register.py && python3 $p/hdr.py
```
