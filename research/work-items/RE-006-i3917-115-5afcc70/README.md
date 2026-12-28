# RE-006 · #3917 · Two receiver paths to the USD JSON writer

Static evidence for Bridge on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. All addresses are ELF VAs.
The new result is the offset and stride relationship between both fields of
one parent and the same USD row writer, plus the distinct decimal data
references of the nonce and USD writers.

## Observations

[Offline trace](offline.log) records instructions from twelve complete FDE
decodes. Let P be incoming RDI at 0x536bf30, saved in RBX at 0x536bf4c.

* The three bytes at 0x924e9b are `qst`. At 0x536bfd4/da the writer passes
  P unchanged to 0x5364df0. A dword of 1 at P selects `N`. The other
  branch saves P at rsp+16, writes `Q` from 0x9249fd, restores P and
  adds 8 at 0x5364f5e before calling 0x5afcc70 at 0x5364f96.
  Thus the scalar starts at P+8 and the 20-byte field at P+16.
* The next three bytes at 0x924e9e are `vts`. At 0x536bfed and
  0x536c002/05 the writer passes P+40 in RCX to 0x5099250. On its
  mode-2 path, 0x5099300..0x509930c forms B + 96*i from B = [P+48]
  and i in RDX. The pair (2, cursor) at rsp+8 is copied by 0x5027500
  to its rsp+16. On the nonempty first-span path the next cursor is
  row+96 at 0x5027635. The current row, distinct from row+32 in RDX,
  is saved at rsp+96 and restored to RDI at 0x5027800 for the call at
  0x502780d. This gives the same scalar and 20-byte field at row+0/+8.
  The alternate iterator and empty paths are outside this result.

Both leaves open an object and pass row+8 with lengths 20 and 42 to
0x4e1c140, which writes quotes. Each passes the original row in RCX for
the second field. The entry helper loads its first qword into RDI.

| Leaf | Complete field set | Entry → decimal helper → 200-byte digit-pair table |
|---|---|---|
| 0x5afcc70 | user, usd | 0x507d670 → 0x50fc010 → 0x91b2fc |
| 0x5afd6b0 | u, n | 0x506b0f0 → 0x4dfe400 → 0x91721d |

Three RIP references in each decimal helper resolve to its respective
table. Both tables contain every pair from 00 through 99 in order.
Both serializers use pretty JSON formatting. The store of 0x203a writes
colon-space. The close call passes serializer+8 and [serializer] to
0x5b56530, which decrements depth, conditionally emits LF using the flag
at serializer+32, and writes the closing brace.

## Inference and limits

Under [R1](../RE-001-node115-ownership-rules/rules.md) these are probable
Bridge writers of UserAndUsd and UserAndNonce respectively. Each body
writes its whole field set. Neither names the source type. The
[type decisions](../RE-001-node115-ownership-rules/types.tsv) give T4
for USD and T3 for nonce. The [USD ruling](../RE-001-node115-ownership-rules/answers-round-3.tsv)
already identifies the generic holders, inferred here as UniqueKeyState
and QuorumStatus. R6 gives no ownership credit for calls. The
[existing nonce paths](../RE-001-i3917-bridge-row-placement/paths.log)
supply separate Bridge2 context. Leave the peer decision and registry
unchanged pending review.

## Replay and comparison

From the repository root, tested with CPython 3.12.14 and Capstone 5.0.7
on Darwin arm64, Intel syntax. The replay reads the pinned ELF and two
archived Rust comparison files, checks the header and actual CIE/FDE
encoding, compares the trace verbatim and mutates only local code copies.
The four controls change the Q offset, cursor stride, nonce literal and
USD entry destination. Each must change the specified decoded observation
independently of the body hash.

```sh
p=research/work-items/RE-006-i3917-115-5afcc70
python3 -I -B "$p/replay.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The live residual-unit-sweep.json rows retain foundation/vendored-crates.
For each 402-byte FDE, the original unit sweep has 355 raw equal bytes
and 47 unequal bytes across 13 relocation fields. The existing
[target-assisted placement](../RE-001-i3917-bridge-row-placement/README.md)
has 402 raw equal bytes each. No masks here. The log preserves source and
target hashes and all unequal offsets. No new Rust build, matched bytes,
independent link placement, exhaustive holder proof, indirect helper or
vtable closure, runtime result, whole-ELF equivalence or gate change.
Next check whether the alternate iterator at 0x5136700 returns the same
row projection on its nonempty path.
