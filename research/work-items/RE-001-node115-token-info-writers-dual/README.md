# RE-001 #3929 · TokenInfo MessagePack writers and frozen users

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4898211e5. Which spot token record do the two serializer
arms at 0x52fbca0 write, and what happens to the freeze privilege?

## Evidence

Three complete .text FDEs with empty attribution in the S3 residual.
Addresses are ELF VAs with exclusive ends. The counts come from the
raw post-ThinLTO bodies in objects.bin, in table order.

| Start | End | Sink | Bytes | Raw equal | Fixed equal | Fields | CFI rows |
|---|---|---|---:|---:|---:|---:|---:|
| 0x5a29060 | 0x5a2951b | owned Vec | 1211 | 1110 | 1099 | 28 | 16 |
| 0x5a28c40 | 0x5a2905c | fallible writer | 1052 | 947 | 936 | 29 | 16 |
| 0x5ab08e0 | 0x5ab0a1f | fallible frozen_users | 319 | 299 | 299 | 5 | 18 |

The common parent calls the first at 0x52fbefb and the second at
0x52fbd8b, 0x52fbdc9 and 0x52fbecd. The second calls the third at
0x5a28f35. The probe resolves the latter relocation to the actual
field symbol in the same build. The third loads frozen_users from
0x93a355, tests the dword at the field base for 1 at 0x5ab0920
and tail jumps at 0x5ab0937 to 0x52ca1d0 for the set at +8. The
other path writes MessagePack nil. The owned counterpart 0x5ab05b0
has the same tag test at 0x5ab0603.

The fallible parent references deployer, spec, spots, deploy_time and
deploy_gas_wei. The owned parent has inline deployer and spec bytes.
Both reach the same hex formatting slot at 0x64e4d08 in .got with
R_X86_64_RELATIVE addend 0x2eabb50. Their last eight calls correspond to
deploy_gas_token, evm_contract, full_name, seeded_usdc,
non_circulating_users, deployer_trading_fee_share, frozen_users and
annotation. Annotation is omitted when absent. These calls, offsets and
keys tie all three windows to assets through the
[TokenInfo fields](../RE-004-node115-token-info-writers/) and
[owned serializers](../RE-004-i3908-assets-token-info-serializers-wave1/).
The count is 12 or 13. It does not depend on whether the set is present.

## Reconstruction

replies.rs adapts the repository's RE-004-node115-token-info-writers
types. An unconditional BTreeSet placed annotation at +0x60, versus
+0x80 in both targets, and shared the writer of non_circulating_users.
A separate optional set resolved those offsets. To keep both non-set
tags valid in this model the final source uses the three cases from
[the freeze reconstruction](../RE-004-i3908-b11-spendable-freeze-and-collect/)
with explicit field order and a checked 0x158 stride. The names of the
non-set states are inferred. These writers alone distinguish only tag 1.
The comparison establishes neither the original source representation
nor the validity of any other tag. A separate hex_text rlib retains the
GOT call. Dynamic newtype roots retain the Time name and length in
both specializations. Only the eight final fields use an out-of-line
generic field writer.

## Replay

From the repository root with rustc 1.95.0, pyelftools, Capstone,
GNU readelf and the locked offline dependencies of the RE-006 TWAP probe.

```sh
p=research/work-items/RE-001-node115-token-info-writers-dual
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/check.py" --check work/token64a >work/token64a.out
python3 "$p/check.py" --check work/token64b >work/token64b.out
diff -u "$p/offline.log" work/token64a.out
diff -u work/token64a.out work/token64b.out
```

Initial capture used --record in two build directories and compared
both objects.bin and records.json before --register. build.sh builds
the existing harness, compiles the repository hex_text source separately
and retains compiler objects with no final link of the probe. No target
execution. check.py checks the target hash, ledger, full FDEs, callers,
symbol lengths and 50 interpreted unwind rows after normalizing row PCs
and whitespace. No LSDA for the three entries. It flips one bit at
each byte position in each native body and rejects a one-byte truncation
of each, for 2,585 rejected controls. Only the 62 compiler PC32, PLT32
and GOTPCREL operands of width four with addend -4 are excluded. Every
linked destination is checked, including the GOT slot and its pointee.

## Limits

2,356 of 2,582 bytes agree raw, and 2,334 of 2,334 agree outside
relocations. No raw-equal whole body. Helpers in records.json are
diagnostic only. All 15 other terminal field calls agree outside their
own relocation sites. The helper at 0x5aaf370 has a PC32 addend of
6 at +61. Helper destination closure remains open. In particular the
local set collector is 1,204 versus 701 bytes, and both Time helpers
are 189 versus 172. The other size gaps are in offline.log. No extra
credit for those callees, the GOT pointee, the common parent, other
monomorphizations, raw unwind bytes, data or whole-ELF identity.
