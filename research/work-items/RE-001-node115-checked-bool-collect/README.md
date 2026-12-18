# RE-001 #3929 · Fallible collection of boolean rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b3cb0dcbab. Exchange allocation following the S3 attribution of
caller 0x50faf90. Only the rust-alloc dependency collector is registered.
What ends collection on the owning map iterator?

## Evidence

Addresses are ELF VAs. The caller initializes a 16-bit tag to 0x1a2
at 0x50faf9b, passes a pointer to that slot at iterator offset 80,
calls 0x5b9e440 at 0x50fafe2, passes the resulting vector to 0x4dbfbb0
and tests the tag again at 0x50faff7. The verifier decodes the direct
call from the caller FDE and checks the full S3 collector extent
0x5b9e440..0x5b9e69f. The collector stops on dl=2. Otherwise it stores
a word and a boolean per 16-byte row. Initial allocation is 64 bytes.

Its two calls to 0x4fea5c0 reach the same key test through different
storage paths. With tag 2 the iterator removes a 16-byte ring row.
The other path gets a tree handle via 0x51db260 and reads the key
at +8+8i and flag at +100+i. Both compare the unsigned key to a
word at +184 from the pointer at iterator +72. Equality fails.
The error path overwrites the residual with tag 250 and key at +8,
then returns dl=2. It calls 0x5630000 before overwriting an occupied
residual. Exhaustion also returns dl=2 but leaves the residual alone.

## Implementation and comparison

[checked.rs](checked.rs) uses Result collection over a mapped owned
iterator. The error layout adapts the MIT [exchange probe](../RE-010-i3919-exchange-l1map-try-collect/probe/exch/src/lib.rs)
with a key payload for variant 250 and a boxed value to permit unwinding.
These types, field names and the business meaning of the limit are
inferences. The code models the collector and next function only.

| Symbol | FDE start | Raw equal | Equal outside fields | Equal LSDA |
| --- | --- | --- | --- | --- |
| Vec SpecFromIter | 0x5b9e440 | 555/607 | 547/547 | 64 at 0x3fa68c |
| GenericShunt next | 0x4fea5c0 | 210/220 | 208/208 | 20 at 0x388af0 |
| Iterator drop | 0x5b1ba50 | 83/90 | 82/82 | absent |
| Reserve | 0x5963a10 | 132/142 | 130/130 | absent |

[records.json](records.json) preserves the compiled bytes or their
offsets, symbols, raw differences and resolved fields. Only four-byte
PLT32 and GOTPCREL fields with addend -4 are excluded. Each displacement,
allocator and cleanup GOT addend and the resume import are checked.
[offline.log](offline.log) includes all 18 rejected collector mutations
(opcode, extent, LSDA and 15 destinations). A separately compiled
inclusive bound changes the helper branches at +105 (jae to ja) and
+158 (jb to jbe). That helper fails the comparison even though the
collector alone cannot distinguish the boundary.

The earlier non-unwinding error stand-in produced a 211-byte next
function. Local dying_next is 850 versus 834 bytes. The verifier checks
the target against [Wave 20](../RE-002-node115-wave20-mono-link/linked-code.bin)
at offset 278736. Error drop internals, transitive allocation, CFI and
final placement remain open. The sibling at 0x5b9f8a0 agrees with
the same compiler body, all destinations and the LSDA. It already
has rust-alloc attribution in S3. Neither sibling nor helpers receive
window credit here. No gate change. Next trace the caller's bound
source and variant 250 consumer.

## Reproduce

Linux AMD64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. [build.sh](build.sh) uses the
locked genesis probe for tikv-jemallocator and saves ThinLTO objects
for both boundaries. No captured or probe executable runs. Generation
used --record then --register before make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-checked-bool-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/checked-bool-a work/checked-bool-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
objdump -d -Mintel --start-address=0x50faf90 --stop-address=0x50fb0d4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4fea5c0 --stop-address=0x4fea69c artifacts/node/115/hl-node
```
