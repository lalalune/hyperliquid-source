# RE-007 #3920 — two callers of the #115 deployer check

Static non-UI evidence for dex-registry on Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `28fec5fc4fa3db95c0c5cdac9c0c523482d140f4`. Only this packet changes.

## Boundary

`src/dex-registry/identity/clearinghouses_names/Cargo.toml` defines an
identity workspace. Its app is a link probe with synthetic inputs. The ext
types support layout reconstruction. The relevant l1 body is
`check_one_dex_per_deployer` in `l1/src/clearinghouses.rs`.
The [identity packet](../RE-007-node115-dex-registry-clearinghouses-identity/README.md)
already compares its 373 bytes and lists two references at 0x55aa86f and
0x55ab93f. Those VAs point into disp32 fields. This proof recovers the
surrounding caller decisions and data flow outside the harness.
The seed catalogue was empty. Of the five FDE starts checked here only
0x446b170 had a byte-coverage window on the base.

## Observed caller contract

| Caller FDE start | Class load | Registry in RSI | Call start | Error copy | Zero join | Nonzero helper |
|---|---|---|---|---|---|---|
| 0x55aa140 | 0x55aa5ef | rbp+0x7c0 | 0x55aa86d | 0x55aa935 | 0x55aa8fa | 0x55cf5d0 |
| 0x55ab210 | 0x55ab6bf | rbp+0x1330 | 0x55ab93d | 0x55aba05 | 0x55ab9ca | 0x55cfa30 |

1. Read unsigned byte c at [rax+0x3c]. For c=4, a zero byte at
   [rbp+0x7b8] rejects. For c other than 4, rejection requires both
   c>=2 and a zero byte at [rbp+0x7b9]. Rejection stores 0x180 at
   [r12] and jumps past the check. The two flag offsets stay fixed even
   though the registry moves by 0xb70.
2. Both permitted paths load RDX from [rsp+0x10]. RDI points to
   rsp+0x30. Both RIP-relative calls resolve through 0x64e7c58, whose
   unique RELATIVE relocation names 0x446b170. The child reads 16+4
   bytes through RDX. Its observed tags include 0xf0 and 0x1a2.
3. Any result word other than 0x1a2 transfers seven 16-byte lanes
   from rsp+0x30 to r12, including the tag, then joins the same exit
   as 0x180. This is a 112-byte storage copy, without any claim that
   every byte is initialized payload.
4. Only on success does the caller compare the same address against
   zero. MOVD clears the high 12 bytes of the tail vector. Two PCMPEQB
   results ANDed together give mask 0xffff exactly when all 20 bytes
   are zero. Zero skips the next helper only. Otherwise the caller
   copies 16+4 bytes to rsp+0x140 and calls the indicated helper with
   (rsp+0x30, rbp, rsp+0x140, 0). Its 0x1a2 path joins the zero case.
   Its other result takes a distinct branch.

## Replay and limits

From the repository root with Capstone 5.0.7 and pyelftools 0.32, run

```sh
make doctor
make verify
python3 research/work-items/RE-007-node115-dex-registry-clearinghouses-identity/verify.py
p=research/work-items/RE-007-node115-nested-dex-registry-007-proof
python3 "$p/verify.py" > work/n7-replay.log
diff -u "$p/offline.log" work/n7-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Raw log](offline.log) includes Python version, FDE ranges, full body
digests, call bytes and six single-bit corruptions tested after target
authentication. Version changes may alter the first line. No masks.
FDE locations from work/index/node-115-fde.tsv are checked against the
CIE encoding and PC-relative FDE records in the ELF. Capstone decodes
both callers completely. Reachability follows direct jumps and fallthrough
from entry, assuming calls return. Exact instructions are checked in
[0x55aa5ef,0x55aa612) and [0x55aa843,0x55aa994) and at +0x10d0
in the second caller. This proves structural paths only.

Registry and deployer are inferred from the prior child comparison.
Class is a local name for the selector byte. Flag meanings, incoming
object provenance, feasibility of individual classes, subsequent helper
semantics and unwind behavior remain open. The caller starts are candidates
for coordinator follow-up only. No new byte matches, membership, gates,
runtime execution or whole-function equivalence are claimed.
