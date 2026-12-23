# RE-002 #3929 · Distinguishing repeated tracing callsites in linked Rust builds

RR04 ELF integration, foundation allocation, vendored-crates dependency.
Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3fc756412f. Static analysis only. No gate request.

## Evidence

Can we separate the copies of a tracing event with identical payloads?
The [unlinked comparison](../RE-002-i3929-elf-tracing-metadata/) left
eight ambiguous h2 groups. Six have three copies each and two have four.
Every one of the 26 objects now has a distinct linked source static
identified by its complete caller's field offsets. Substituting any
other copy within its group retains the event contents and breaks the
xref comparison in **60 of 60** directed substitutions.

| h2 source | Node FDE, end exclusive | Probe FDE | Copies | Raw bytes equal |
|---|---|---|---:|---:|
| frame/headers.rs lines 913–918 | 0x1778e90–0x177b31f | 0xebfe0 | 18 | 8,215 / 9,359 |
| codec/framed_read.rs lines 240, 257 | 0x17855e0–0x17895ed | 0xf8730 | 8 | 14,774 / 16,397 |

For example 0x6413260 and 0x64132d8 both record line 257. In the
second FDE their sites are addressed at fields +10394, +10416, +10445,
+15552 and +9457, +9479, +9508, +15490 respectively. These correspond
to metadata at 0x2d3dd8 and 0x2d3b80 in the HTTP build. The yield build
independently selects the copies at 0x2d38b8 and 0x2d3660. See the
twin and distinguished rows of [offline.log](offline.log).
These are static assignments within the tested builds. No inference
of original expansion hashes or runtime registration order.

## Linked data

The [paths study](../RE-002-i3929-elf-tracing-paths/) established 568
payload matches with unlinked objects and a patched Hyper fork. We
reproduce those 568 of 571 cycles in linked optimized PIEs and register
the following disjoint storage once. The earlier counts overlap completely.

| Object | Windows | File bytes | Same bounds in historical partition | Of those, zero previously compared |
|---|---:|---:|---:|---:|
| Metadata | 568 | 68,160 | 568 | 326 |
| Mutable DefaultCallsite | 568 | 13,632 | 328 | 254 |
| Ordered field names | 91 | 2,816 | 91 | 46 |
| Callsite vtable | 37 | 1,776 | 37 | 16 |
| Total | 1,264 | 86,384 | 1,024 | 642 |

The last two columns use the [historical object audit](../RE-002-node115-data-objects/).
The other 240 callsites cannot be counted against that partition individually.
All 86,384 bytes agree raw, including 38,496 zero bytes in 4,812
R_X86_64_RELATIVE slots. This leaves 47,888 nonpointer bytes. Each
[record](records.json) identifies its [source excerpt](probe.bin),
linked VA, resolved slots, target addends and all using metadata.
D rows give both VAs and source bytes. Addresses are ELF VAs, obtained
from section virtual addresses and file offsets in each image.
The packet registers neither .rodata nor code nor GOT storage.

Start at every target RELATIVE edge from .data.rel.ro to .data.
Subtract 64 to find the 120-byte metadata. Require the writable 24-byte
object to point back to the metadata and have initial interest 0xff.
Match the four resolved strings, ordered field names, complete raw
storage and relocation sets. At +48, an empty list has word 8 without
a relocation. Otherwise its length at +56 determines the 16-byte slices.
At +72 require a 48-byte vtable with size 24, alignment 8 and three
methods at FDE starts. The probe statics also require absolute
R_X86_64_64 symbol plus addend agreement with every dynamic slot.
Compiler symbol names are used only on the probe side.

The 37 tables have 48 source/target pairings across builds. Both
set_interest and metadata agree raw in every pairing. The 14-byte
private_type_id matches outside the PC32 field at +6. All three distinct
probe TypeId constants **differ** from the 16 bytes at 0x453670.
V and type rows retain these comparisons. The raw windows establish
storage and slot structure. The TypeId dependency remains open.

## Caller and relocation comparison

Recheck the pinned static registration paths against the target FDEs,
instruction bytes and resolved RIP operands. Search the linked probes
by contents first. Require the same set of direct PC32 or GOTPCREL
references at the same field offsets per site, including the +16 interest
loads, and the call through the register slot at the same offset.
Intersect candidates over all sites of each FDE. Require equal extents
and equality outside the four-byte fields of the probe's .rela.text.
Select the first passing build and start in sorted order. For objects
without such a caller use a distinct matching static with a code xref.

F rows give build, source, target, target end, size, raw count, unwind
comparison, hashes, decimal offset/type masks and symbol. P rows give
metadata addresses, source register slot, registration field offset
and site field offsets. Of 432 target FDEs, 255 pass with 349,242 of
389,493 bytes equal raw. The masks comprise 4,227 PC32, 1,694 PLT32
and 4,790 GOTPCREL fields. Unwind records agree in 253, two differ by
padding. These callers cover 546 of 1,241 paths and 333 distinct sites.
The 1,565 site references split into 779 direct and 786 via 142 GOT
slots. The four selected builds agree with 0x64df768 → 0x5d000d0
outside the 236-byte registrar's own relocation fields. Unrelated
relocation destinations and the other 177 FDEs remain open.

## Build controls

The initial HTTP, fork, trie and JSON-RPC builds cover 383, 158, 23
and one target site respectively. The following changes add three.

* Allowing the Hyper 0.14.29 service to yield once retains the reset
  event on the Pending path in server.rs line 472. The original service
  returns a response immediately. All 463 original metadata payloads
  remain, with one addition. In 0x2b716f0 the load at 0x2b72863 reaches
  0x64e7758 → 0x64f2908 → 0x64582d8. Probe 0x1a2d42 reaches
  0x2f5420 → 0x2f97a8 → 0x2e9788. The adjacent failure block in
  each image references the same 34-byte FieldSet message and Location
  472:33 (0x6448c78 and 0x2e0088). The 52-byte expect_failed helper at
  0x1680bd0 agrees outside three fields. The cold rows keep the two
  instruction sequences. No fallthrough between blocks is implied.
  Full caller extents differ, 5,306 target versus 5,618 source bytes.
* Retaining the jsonrpsee-core 0.26.1 parse error functions adds
  metadata 0x6461a50 and 0x6461b00. The complete log_fail_parse caller
  at 0x2f1dfe0 matches 438/498 raw, log_fail_parse_as_object at
  0x2f1e1e0 matches 298/351. All remaining bytes are in recorded fields.

The three misses are the base/src/lu.rs span 0x6401378 and fork events
0x645a180 and 0x645ccc0. The earlier fork comparison found differing
line numbers. No adjustment to event names or line numbers here.
The [worker handoff comparison](../RE-001-node115-foundation-handoff/)
already confirms module, path and line drift in the private span.
Next check the TLS addressing difference in the HTTP probe's
Condvar::wait_until_internal at 0x5bb4670.

## Ping caller and GOT control

The [alternate lock](../RE-002-node115-tokio-h2-atomic-waker/) changes
futures-channel and futures-core together from 0.3.34 to 0.3.31.
The 463 HTTP payloads are unchanged. [ping.log](ping.log) tests
the 177 remaining FDEs with this build and adds **one** paired caller.
At 0x17a5b10 recv_ping, previously compared for its wakeup, now
binds the three registered records 0x641b438, 0x641b3c0 and 0x641b348
at twelve fields. Both builds together with the other probes cover
256/432 FDEs, 549/1,241 paths and 336/571 sites.

The send path explains a helper mismatch left in the
[HTTP stack](../RE-002-i3929-elf-http-stack-locations/) comparison.
Both builds match the 807-byte Hyper caller 0x2e67120 outside its
relocation fields. Follow field +25 through 0x64e2540 to 0x17a61a0.
For h2 0.3.26 send_ping the six bytes at +84 change from a zeroing
exchange to f048836128fd, a locked AND clearing the wake bit. The
same change occurs at +276 in recv_ping. Send improves from 281
to 287 of 295 raw bytes. The two remaining fields are GOTPCREL.

| Field | Node slot and destination | Helper raw bytes equal in both builds |
|---|---|---:|
| +117 | 0x64e0758 → 0x17a25c0 | 599 / 641 |
| +284 | 0x64e05b8 → 0x5cf57b0 | 165 / 198 |

Both helpers agree outside the listed fields. Their nested calls and
the dynamic waker callback at 0x17a61ff remain open. This supports
the earlier atomic release implementation without uniquely identifying
crate versions. No additional data or code registration.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc and Cargo 1.95.0. Use the cached locked harnesses with their
release profiles, ThinLTO, overflow checks, remapped paths and retained
link relocations. The [fork build](build.sh) uses the existing p01
client patch to Hyper 0.14.16. The original HTTP and trie probes use
h2 0.3.26 and alloy-trie 0.9.5 respectively. No probe or capture runs.

```sh
p=research/work-items/RE-002-i3929-elf-tracing-cycles
h=research/work-items/RE-002-i3929-elf-http-stack-locations
t=research/work-items/RE-002-i3929-elf-trie-locations
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/cycles-a work/cycles-b; do
  bash "$h/build.sh" "$d/http"
  bash "$t/build.sh" "$d/trie"
  bash "$p/build.sh" "$d"
  bash "$p/yield.sh" "$d/pending"
  python3 -B "$p/check.py" "$d" "$d/http" "$d/trie" >"$d/log"
  cmp "$p/offline.log" "$d/log"
  bash "$p/ping.sh" "$d/ping"
  python3 -B "$p/ping.py" "$d" "$d/http" "$d/trie" "$d/ping" >"$d/ping.log"
  cmp "$p/ping.log" "$d/ping.log"
done
for name in http/base trie/base fork.elf rpc.elf errors.elf pending/base ping/base; do
  cmp "work/cycles-a/$name" "work/cycles-b/$name"
done
```

Two independent builds and reports agreed. Append --register to the
checker arguments to regenerate the data using the repository RELATIVE
window emitter. Tests reject truncated records, omitted slots, shifted
addresses and addends, bit flips at every nonpointer byte, broken cycle
edges, truncated code and first-byte mutations. Exact production flags,
full relocation closure and whole-ELF identity remain unresolved.

## Rebuild on 2026-12-22

The probes were built again in another checkout and on another machine
before registration on current main. The checkout path is part of the
probe's strings, so its file digest and link addresses differ from the
first build described above. The checker therefore prints the probe
digest without requiring one, finds probe functions through their pairs
instead of fixed probe addresses, and no longer requires an exact number
of raw-equal bytes in relocation fields. The logs hold this rebuild, so
raw counts in the text above can differ from them by accidental matches
inside relocation fields. All object bytes, pointer slots, nonrelocation
comparisons, helper results and controls are unchanged.
A second checkout at a different path will print other probe addresses,
so compare its log with these in the target columns only.
