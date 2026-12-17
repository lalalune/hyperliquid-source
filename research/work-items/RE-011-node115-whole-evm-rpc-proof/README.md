# RE-011 #3922 · Node #115 core RPC dispatch, resume and cancellation

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Only this packet changes.

## Evidence

Change types: non-ui

Proof of change: [Static verifier](verify.py) joins the 26 core registrations to the
router's actual callback slot. It binds both entry paths of each of 15 async
handler calls to the same saved data and table offsets used on cancellation.
This resolves indirect edges left open by the [direct branch inventory](../RE-011-node115-evm-rpc-mapped-inventory/README.md).
It extends the [selected permit paths](../RE-011-evm-permit-routing-115/README.md)
and [cleanup comparisons](../RE-011-node115-evm-rpc-identity-batch-6/README.md).
No implementation bytes claimed or gates changed.

Runtime logs: [Raw offline replay](offline.log). Hex VAs and offsets, decimal
frame sizes, alignments, byte totals and raw difference offsets. No target execution.

Test results: Boat Linux AMD64, Python 3.12.3, Capstone 5.0.7. On the base,
make doctor, make verify and make reproduce passed. Replay from repository root
with the submitted files follows. The catalogue tail describes this revision
and can change after new registrations.

```sh
p=research/work-items/RE-011-node115-whole-evm-rpc-proof
python3 -B "$p/verify.py" > work/whole-rpc-replay.log
diff -u "$p/offline.log" work/whole-rpc-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

The script decodes actual .eh_frame ranges with the repository parser, then
uses x86-64 instruction boundaries, direct calls, RIP operands and ELF64
RELATIVE addends. Offsets are fixed to the authenticated image. At 0x2a05f60
the literal/length pairs and per-callee descriptor tags agree with
src/evm-rpc/src/{method_router,registration}.rs. Each descriptor goes via
0x64e2198 to 0x2f1bce0. For an entry selected by lookup, tag zero reaches
the +40 call at 0x2e39044 and tag one the +40 call at 0x2e3913b.
Both +32 and +40 point to the same callback for each of these tables.
The async return pair is saved at +192/+200 and jumps into the poll at
0x2e38715. This assumes the selected descriptor survives insertion and merges.

Each request poll has two signed relative jump tables. The verifier checks
all four targets of each against decoded instruction starts. Outer state 3
enters the nested switch. Nested state 3 reloads the data/table pair and
branches into the initial path just before the same +24 call. For a 136-byte
request the pair is at +104/+112, nested state +120 and outer state +128.
For 144 bytes all four offsets increase by eight. On the two state-3
fallthroughs the outer destructor passes frame+72 to its child, whose pair
loads resolve to those exact offsets. It calls non-null table slot zero on
the saved data. The log records the resulting handler drop target per route.
These are conditional CFG joins, without proof of every state transition.

### Shared lookup missing from the mapped set

13 of 15 async handlers call 0x2a06530..0x2a06707 (471 bytes). The two
exceptions are eth_call and eth_estimateGas. After 0x232ae70, null or empty
input branches to 0x2a066bc. The helper probes 16 controls at a time for
0x53 (16 bytes at 0x4557f0, matching the upper seven bits of the high key
word). Candidates use masked indices and backwards 32-byte buckets. Both
key words must match. Exhausted groups stop on 0xff, otherwise the probe
advances by 16, 32, 48 and so on before masking. The hit calls slots +40
then +24 and checks the returned key again. Success copies 17 payload bytes
at stack +120 before a 144-byte transfer. Failure stores 0x25 at output
+16 and 0x8000000000000000 at +0 and calls 0x29e4c10. Twelve callers
test the first word via NEG/JNO (only signed minimum overflows), feeHistory
uses CMP/JNE. A typed extension lookup is inferred. The concrete type and
meaning of 0x25 remain unresolved.

The negative control rewrites the in-memory RELATIVE addend at slot
0x6445618 from the block-by-hash handler to the count-by-hash handler.
Both frames are 552 bytes aligned to eight. The substitute passes the FDE
and layout checks but lacks the direct call to 0x2a0b330. The original
addend is restored and rechecked. This distinguishes these two families,
leaving substitutions within the same family outside this control.

### Comparison scope and coordinator leads

The mapped set has 206 ranges, 180 with current exact-extent comparisons.
The independently traced subset and dependencies span 130 ranges, 81 in
that set. Of 130, 60 have evm-rpc comparisons, 27 foundation comparisons
and 43 lack comparisons. The live registry and generated window starts
agree for the checked extents. Target hashes are checked for these window
hits. This does not rerun their source rebuilds.

22 ranges (13,570 bytes) lie outside both sets of prior evidence, including
11 synchronous callbacks (10,590 bytes), six handler destructors, the shared
lookup and four other dependencies. The combined 255 leads include shared
code and do not define a module denominator. Registration wrappers assigned
to foundation retain that attribution.

Prioritize eth_blockNumber (0x2d00810), eth_gasPrice (0x2d011b0) and
eth_bigBlockGasPrice (0x2d016d0) for one compiler harness. Each 479-byte
target sibling differs from the first only inside twelve four-byte call
displacements (E8 and FF 15). All 431 remaining bytes agree. Eleven
destinations or GOT slots agree. The call at +0x39 selects 0x2a21c70,
0x2a2f0d0 or 0x2a25e50 respectively. The log retains raw differences and
every destination. No other masks. This target-to-target result needs an
independent Rust rebuild before registration.

The full identity gate stays open. The trace excludes extra registrations,
transaction forwarding, complete synchronous bodies, proprietary type
identities, proving all external calls, unwind cleanup equivalence and
whole-ELF closure. In particular the four two-argument poll landing-pad
differences reported by identity batch 7 remain unresolved. No new
registerable source comparison is claimed.
