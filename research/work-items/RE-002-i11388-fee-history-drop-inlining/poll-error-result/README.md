# RE-002 #11388 fee-history tag 9 result propagation

evm-rpc, reth-rpc-eth-types, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6b7d68d08c7f0cd913a24068f20782d5cd715fdd. MIT.

## Reproduce

From project root on Linux x86-64 with work/ present

```sh
p=research/work-items/RE-002-i11388-fee-history-drop-inlining/poll-error-result
python3 "$p/replay.py" >work/result.log && cmp work/result.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Versions and raw ELF VA records in offline.log. Uses tip-overflow-exit
and poll-owner-transfer replays including their independent builds.
Only probes run. result.rs builds twice via rustc +1.95.0 --edition=2021
-O -C overflow-checks=yes -C lto=thin without Cargo.

## Evidence

Previously poll-return-guard assumed staged input and RE-011-i3922-api-error-convert
stopped the delegated comparison at the call. Poll FDE 0x2a1fd20 (8013
bytes) passes rsp+0x208 to 0x1705060 at 0x2a2093b. The converter preserves
this pointer through the delegation to 0x5bdbf30. For tag 9, successful
formatting falls through 0x5bdbfa4. The constructor writes a 24-byte
message representation and packed (5,-32602) at offsets 24 and 48
relative to that pointer. The shared tail at 0x5bdc8ce also stores
words 2 and 0 at offsets 0 and 8. Bit 9 is clear in the cleanup mask.
Assume returning cleanup without aliasing and unchanged input tag.
The outer comparison at 0x17050d5 then skips its own drop.

## Implementation and comparison

Independent Rust models the resulting 128 bytes. Static move interpretation
joins the two constructor blocks, poll sentinel write at 0x2a20941
and copy at 0x2a20a60, taking the flag != 1 path. Staging starts
at rsp+0x200. Only [0,24) and [32,64) change. Remaining bytes reflect
prior stack contents with no inferred logical meaning. Fixtures XOR each
staged index with the seed and add seed to message bytes 160..183 modulo
256. Two builds agree, all 256 results match bytewise, and five mutations
of code, kind, message placement, header and copy destination disagree.

## Results and limitations

Assumes disjoint regions, normal SysV preservation and opaque formatter
output. Excludes failure, unwind, serialization and other variants.
No compiled byte comparison, masks, registration or gate. Next resolve
the inner cleanup at 0x5bdd8a0 for this delegated arm.
