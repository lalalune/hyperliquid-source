# RE-004 #3908 — Do both spot TWAP views fit the removal signal caller?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 3049e6d1c9. Static ELF virtual addresses, exclusive ends.
This joins the MIT [signal model](../RE-004-node115-spot-signal/)
to the [view reconstruction](../RE-004-node115-spot-twap-placement/)
in one ThinLTO object. The earlier caller used two opaque conversion
probes. This build checks the concrete types and actual callees together.
The function-owner inventory lists both foundation and assets leads
for the signal. This packet leaves its attribution unresolved.
No new byte credit or gate requested.

## Evidence

| Function | Target FDE | Object bytes | Raw equal positions | Result |
| --- | --- | ---: | ---: | --- |
| Signal | 0x2d32af0..0x2d32dde | 748 | 112 of 750 | Unqualified |
| Running | 0x2a81550..0x2a81a68 | 1304 | 1154 | 38 relocation fields |
| Trigger | 0x2a80cb0..0x2a8113f | 1167 | 1039 | 32 relocation fields |

Six E8 sites in five surrounding FDEs call the signal at 0x2d2ec26,
0x2d31455, 0x2d3265b, 0x2d329a5, 0x2d34731 and 0x2d34f45.
After the removal call at 0x2d32b38, the success path copies 112 bytes
from rsp+8 to rsp+256. Tag 1 selects 0x2d32c50 (running), otherwise
0x2d32c5f (trigger). Both calls pass rsp+136 as output, rsp+264 as
state and the incoming context +144 as metadata. The caller moves
120 bytes from that output and 24 from the reason into the 144-byte
detail copied at 0x2d32d45. The final 712-byte event contains the detail
at +8 and a separate outer address at +172. The two views write their
own user fields at view +96, hence event +104. Those addresses can
come from distinct inputs. The test rows deliberately supply different
addresses. No claim that the node normally receives distinct values.

## Implementation and comparison

The source deltas apply in a fresh directory to the pinned view crate
and the non-test part of the signal probe. The removed enum now carries
the 88-byte trigger or 104-byte running state. The context embeds the
view metadata prefix and the detail owns a view with a vector key.
The lookup and removal probes are still opaque boundaries.

Keeping the public view entry points in a scratch build gave a 750-byte
caller with indirect GOT calls. Removing the public exports without
retaining address uses gave direct calls but 1164 and 1301-byte views.
A non-inlined address anchor for both private functions and the signal
keeps both direct E8 calls and all three prior source bodies. These
experiments constrain linkage in this probe only.

`join.py` follows each signal PLT32 relocation with addend -4 to its
local section and STT_FUNC in the same object. It reruns the caller
checker on the new object, including all twelve outgoing calls, copy
operations, cleanup paths and seven mutations. The additional negative
control swaps the two ELF symbol indices in memory, leaving the entire
machine code unchanged. The checker rejects the first misdirected call.
The view checker redoes the full placement, data, CFI, LSDA, twin and
corruption checks for the reached functions. Its only permitted changes
are the four-byte compiler displacements recorded in the placement
packet. All 2471 single-byte flips, 70 moved bindings and both truncated
symbols fail. The same source symbols must have consistent bindings.
The caller has no mask or registration. Its register exchange, two
copy schedules and two-byte epilogue CFI difference remain.

## Reproduce

From the repository root on Linux x86-64, with the pinned Rust 1.95.0
toolchain and vendored dependencies, run

```sh
p=research/work-items/RE-004-node115-spot-signal-views
bash "$p/check.sh" >work/signal-views.log
cmp work/signal-views.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2d32af0 --stop-address=0x2d32dde artifacts/node/115/hl-node
```

Pass --generate to check.sh to refresh comparison.json. It contains
the raw caller bodies, relocation targets, rejected controls and frame
records. The view bytes are checked against the existing bodies.bin in
the placement packet. The offline log records input hashes, compiler
and parser versions, two clean builds and the Rust test result. Only
the synthetic Rust tests execute.

## Results and limitations

Three tests check layout, eighteen appends across both view variants
and three suppressed appends with an invalid pair index. Cases include
literal, pair and outcome keys, zero and present limits, distinct base
and quote precisions, rounding across a minute boundary, vector growth
and preservation of nested and outer addresses. This demonstrates
compatibility of the proposed types under these fixtures. The symbolic
copy check accounts for storage movement, including padding. It does
not identify which padding bytes are initialized. Indirect callers,
removal at 0x2d2d020, lookup, event and error drops, allocator and
dynamic bindings, source locations, personality and component identity
remain open. No local vtable operand observed. Next check the producer
of the 112-byte removal result against these typed variants.
