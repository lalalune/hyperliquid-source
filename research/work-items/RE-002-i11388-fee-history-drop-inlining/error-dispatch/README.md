# RE-002 #11388 · Fee-history error cleanup by discriminant

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
evm-rpc, private reth-rpc-eth-types integration. Base
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. MIT static analysis.
The parent comparison counted two calls to an inferred error drop in the
unmatched poll. Which payloads can they actually release?

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 (x86-64 Intel syntax) and pyelftools 0.33, run

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/error-dispatch
python3 "$d/replay.py" >work/11388-dispatch.log
cmp "$d/offline.log" work/11388-dispatch.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

[Offline log](offline.log) includes original ELF VAs, raw FDE headers,
body digests, caller excerpts, complete helper instructions and exception
call-site tables. Both FDEs use CIE 0x103d604 and PC-relative signed
four-byte start and LSDA references. The replay decodes all 8,013 and
388 bytes respectively. No execution, Rust change or normalization.

* On the edge from 0x2a1fef5 through the taken increment branch at
  0x2a1ff00, the byte at rsp+0xb0 is 9. The call at 0x2a200bc passes
  that address. Entry 9 in the signed relative table at 0x600f64
  resolves to 0x29ef352, just three pops and a return. This path needs
  no payload release, even though the compiler retained the call.
* At 0x2a21121 equality to 37 bypasses the call at 0x2a21138. The
  helper itself uses an unsigned upper bound of 35. Above it the
  machine code takes the indirect cleanup arm at 0x29ef428. This
  observation says nothing about validity of arbitrary discriminants.
* All 36 slots resolve to instruction starts. 28 return directly.
  Tags 21/27/29/30 use size/pointer +8/+16, tag 31 uses +16/+24.
  Tag 34 tests the +48 optional size before the +24 discriminator
  and +40 size. Tags 3 and 15 use distinct paths to nested cleanup.
  Field roles are inferred from register flow, with no variant names assumed.
* The two poll call ranges have distinct cleanup pads 0x2a218d4 and
  0x2a2188b. Inside the helper, indirect calls at 0x29ef3be and
  0x29ef43b have pads 0x29ef47d and 0x29ef47f converging at the latter.
  The first poll edge's LSDA coverage alone does not imply it throws.

## Results and limitations

The replay rejects redirecting tag 9 to a real freeing arm, losing the
final slot and shortening the poll by one byte. This closes dispatch
data for the two call sites. Dynamic destructor identities, the nested
0x29f1c10 contract, complete poll equivalence and fork integration remain
open. No window or gate requested. Next compare the two nested tail paths.
