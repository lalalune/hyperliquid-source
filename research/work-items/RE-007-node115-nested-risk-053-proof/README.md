# RE-007 #3916 · Backstop caller placement on node #115

Linux x86-64 risk, base 9db3ecb8aeb997a60d0e196669550811521923cf.
Static input `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All coordinates are ELF virtual addresses. New MIT verifier and evidence only.

Can the compiled caller predict its mode-3 transfer to margin leaf B without
using that table entry or any caller operand to choose addresses?

## Observations

The [registered comparison](../RE-007-node115-position-summary/) establishes
the five arms and checks linked destinations. Its source.hex still equals
the current unplaced Rust body. The catalogue row
`node115-risk-position-summary-448b800` leaves nine fields open. The seed list
is empty. The [consumer proof](../RE-007-i3916-risk-rebuild-margin-operands/)
places fields inside the two callees. Here we place the caller and its table.

| Original range, end exclusive | Unplaced equal | After RELA | Fields |
|---|---:|---:|---:|
| .text 0x448b800..0x448b967 | 326/359 | 359/359 | 9 |
| .rodata 0x7cf4cc..0x7cf4e0 | 0/20 | 20/20 | 5 |

[Raw replay](offline.log) includes compiler hex, all differences, symbols,
addends, helper FDEs and controls. Two independent object builds agree.
The source symbol and unwind range agree with the target FDE. All 13 direct
branch targets and five arm entries land on decoded instruction boundaries.
The totals fold at 0x3bebbaf independently reaches the caller via 0x64e95d8.

* Scan aligned .rodata for a base whose signed words 0, 1, 2 and 4 added
  to that base all land anywhere inside the caller FDE. Only one base survives.
  The scan ignores word 3 and needs no expected arm offsets. Thus the four
  sibling words constrain placement. Only word 3 is fully withheld.
* The compiler's table PC32 relocation at +12 has addend 0xeb. Subtracting
  the field offset gives caller +0xdf. The predicted word 0x03cbc413 leads
  to 0x448b8df. CL indexes the signed table. This arm loads +0x38, resolves
  into stack storage and passes that storage and R15 to the backstop call.
* For each established helper FDE, select the unique .got RELATIVE relocation
  by addend. In particular the Rust backstop symbol predicts slot 0x64e9508
  at call 0x448b8f9. The destination 0x38b5300..0x38b54a9 matches the
  [child](../../../src/node115-margin-range/margin-leaf-b/) digest and
  calls the inclusive tier range at 0x38b532d.
* The unwrap Location is unique by relocated path, length and 204:57.
  Ten records match impl_ntl.rs 70:1. The independent addition reporter
  at 0x44a9765 / 0x44a9771 selects one copy. The hypothesis that this
  caller shares it passes the full comparison. Compiler Location payloads
  themselves differ from node source coordinates and are excluded.

The verifier compares each field to S + A - P using the slot for GOTPCREL
(type 9) and symbol for PC32 (type 2). All other bytes compare directly.
No masks, copied operands, target execution or code rewriting.

## Interpretation and limits

The established helper identities and Location roles are inputs. This binds
the caller's magnitude argument to the native backstop path. The no_std child
models arithmetic after selection. Its parent manifest declares no child
dependency. The library probe imports independent clearinghouse modules and
does not establish production Cargo wiring, helper identity by compilation,
a full link, runtime behavior or a new FDE. Coordinator candidate for data
review is the 20-byte table above, absent from data-coverage at this base.
Keep the existing caller membership. No registry or gate changes.

## Evidence

Change types: non-ui

Proof of change: 33 additional caller bytes and 20 table bytes agree after
placement. Swapped modes 2/3, a flipped call-slot bit and a short body fail.

Test results: Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0.
Six child tests passed. Repeated replay matched. Before edits make doctor
passed and make verify failed at verify_packets.py on the digest of
../../../src/exchange/src/perp_trade_limits.rs. The prior position-summary
verify.py also reports records.json drift. Its recorded margin_resolver.rs
and margin_tiers.rs hashes differ from this checkout. Current inputs are
logged independently. Online PR checks and full integration remain with
the reviewer.

Runtime logs: [offline.log](offline.log) records static checks only.

```sh
p=research/work-items/RE-007-node115-nested-risk-053-proof
b=src/node115-margin-range/margin-leaf-b
CARGO_TARGET_DIR=$PWD/work/n053-target cargo +1.95.0 test --locked --offline -j2 --manifest-path "$b/Cargo.toml"
python3 -B "$p/verify.py" > work/n053-replay
cmp "$p/offline.log" work/n053-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
