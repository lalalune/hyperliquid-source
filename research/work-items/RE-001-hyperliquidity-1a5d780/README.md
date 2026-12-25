# RE-001 #3914 · Hyperliquidity readers and the missing BucketGuard

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
L1-shared, base cde5699ddc. The [owner table](../RE-001-i3914-l1-shared-denominator/inventory.tsv)
records five uncompared readers by type. Can one Rust declaration reproduce
both codecs, including the behavior when the second field is absent?

## Evidence

All ranges below are ELF virtual addresses with exclusive ends. Direct
calls into the readers, field names and the branch destinations below are
checked against the digest-bound ELF. The [field visitor](../RE-010-node115-trigger-guard-field-visitors/)
and [range arms](../RE-001-node115-spot-range-27f36d0/) previously established
the two keys and optional 40-byte map rows.

| Reader FDE | Calls into this FDE | Raw equal | Equal outside fields | LSDA bytes |
|---|---|---:|---:|---:|
| [0x1a5d780,0x1a5f035) | 0x1852459, 0x18b9eea | 5933/6325 | 5925/5925 | 204 |
| [0x1eeb790,0x1eecc89) | 0x1d72bc2, 0x1d825fb | 5027/5369 | 5005/5005 | 212 |
| [0x402f2f0,0x4030809) | 0x3eeee82, 0x3efe00e | 5045/5401 | 5033/5033 | 212 |
| [0x3090750,0x3092005) | 0x2fd90c5, 0x3040c3a | 5939/6325 | 5925/5925 | 204 |
| [0x4a22f10,0x4a247c5) | 0x4829cc9, 0x488d8da | 5942/6325 | 5925/5925 | 204 |

The first three rows supply 17,095 bytes of new comparisons, 16,005 raw
equal positions and 15,963 equal outside 283 four-byte relocation fields.
Main registers the two JSON extents 0x1eeb790 and 0x402f2f0 from RE-010
work that landed first, so this packet registers only 0x1a5d780.
The last two reuse the first row's compiler body and get no registration.
The five FDE programs after pointers and the five LSDA payloads agree.
All three jump tables in each MessagePack reader have equal arm offsets.

At 0x1a5e26a the sequence path compares the count with one. Equality
falls through to 0x1a5e274. The map path at 0x1a5e7ab tests the saved
guard word and falls through on zero to 0x1a5e7b8. Both load 0x464984,
call through 0x64e1268 to 0x1567990, multiply the result by
0xaec33e1f671529a5 and shift the high half right by eleven. Both set
the other word to 0xbb8. The JSON reader contains the same defaults at
0x1eec1cd and 0x1eec2a5. The 12 bytes `1b60f6000000000000000000`
match Chrono 0.4.38's constant for 1971-01-01 00:00:00. The separate
[time conversion](../RE-001-node115-epoch-millis-identity/) and the
[probe export](guard.rs) both reproduce all 168 bytes of 0x1567990.

## Implementation and comparison

The best explanation is a Serde field default for
`ensure_order_bucket_guard`. Missing values use 3,000 ms and a last bucket
of 10,512,000 (31,536,000,000 Unix milliseconds divided by 3,000).
This is a fixed timestamp. The map check uses a zero niche for absence.
The [named writer](../RE-009-node115-rmp-exchange-bucket-guards/) independently
identifies bucket_millis at +0 and last_bucket at +8. The exact Rust types,
the reason for choosing 1971 and the semantics of every invalid input
remain inferred. The missing-field formatting for spot_to_range survives.

[h.rs](h.rs) adapts the MIT range, Spot, quantity and BucketGuard probes.
The RE-008 L1Map chooses deserialize_any for human-readable inputs and
deserialize_seq otherwise. A SmallMap experiment calling deserialize_any
unconditionally gave the same MessagePack extent, but passed a constant
one twice instead of reading the flag at +0x24. The two differences
began at offsets 747 and 2188. The required-field control in [build.sh](build.sh)
removes the default and gives 6,621 and 5,445 bytes. Neither emits a
timestamp call. The required-field build is the same control for both JSON comparisons.
The retained IgnoredAny sequence use follows the
[AgentTracker build](../RE-001-agent-seq-180fd00/).

The second build variant adds two functions that own and drop one and
two I/O errors. [cleanup.rs](cleanup.rs) follows the io-drop-value
experiment in the RE-008 harness. The driver retains both function
addresses. This changes the JSON cleanup code and matches the larger
0x402f2f0 body. It leaves the MessagePack body unchanged. The extra
users constrain code generation without identifying the original callers.
The short form calls ErrorCode drop at 0x1eec3d1. In the long form the
tag comparison at 0x402fe6c is inline. Tag one loads the payload at +8
and calls the I/O error drop at 0x402fe84. Both callees agree outside
fields with the respective builds.

[verify.py](verify.py) compares two complete sets of post-ThinLTO object
symbols. [census.json](census.json) preserves raw differences, masks,
targets, helper comparisons, CFI, LSDA and both default sites per body.
Only PC32, PLT32 and GOTPCREL fields are excluded. The checker rejects
ordinary-byte mutations, missing fields, adjacent timestamp addresses
and both shorter and longer bodies. A changed masked call passes byte
comparison but fails the independent GOT binding. The probes are compiled
with a no-op linker. Neither the target nor the probes run.

## Results and limitations

The first MessagePack reader agrees outside fields on all 21 distinct
direct or address-taken helper bodies checked here, including 0x1923450.
So does 0x4a22f10. At 0x3090750 the two equal-length error cleanups
0x30273d0 and 0x3003e70 differ. For each JSON reader, 15 of 17 helpers agree.
The peek_error at 0x1d75420 gives 207 versus 102 bytes, and map reader
0x2d88950 gives 2,522 versus 1,809. For the second JSON reader
the corresponding helpers are 0x3ef1a90 (207 versus 102) and
0x3c86df0 (2,522 versus 1,803). No helper credit. GOT bindings
are checked to named slots and FDE starts, with a full body check for
the timestamp conversion. The five references to the shared Expected method at 0x5c4f180
are checked by layout and address. Both JSON-specific Expected methods
are compared as compiled bodies. The Location records agree on source
suffix and column. The JSON read.rs check finds line 597 in the source
and 570 in the target. Vendor path lengths differ. Other GOT bodies,
transitive helpers, the shared method body, full path identity, personality
linkage, final layout and the component denominator remain open.
No gate changes. The JSON map and peek_error bodies have separate
foundation comparisons. Next determine whether their matching forms can
be retained in the same build as these callers.

## Reproduce

Run at the repository root on Linux x86-64 with Rust and Cargo 1.95.0,
Python 3.12.3, pyelftools 0.33 and GNU binutils. Use fresh build names.
The scripts use locked offline dependencies, optimization level 3,
overflow checks, sixteen library codegen units and two driver units.

```sh
set -e
D=research/work-items/RE-001-hyperliquidity-1a5d780
(cd "$D" && sha256sum -c MANIFEST.sha256)
for out in l1visit84a l1visit84b; do
    bash research/work-items/RE-001-agent-seq-180fd00/build.sh "$out"
    bash "$D/build.sh" "$out"
done
python3 -B "$D/verify.py" work/l1visit84a work/l1visit84b >work/hyper90.log
cmp "$D/offline.log" work/hyper90.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$D" --verify
readelf -Wwf artifacts/node/115/hl-node | grep -E 'pc=000000000(1a5d780|1eeb790|3090750|4a22f10|402f2f0|1567990)'
objdump -d -Mintel --start-address=0x1a5d780 --stop-address=0x1a5f035 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1eeb790 --stop-address=0x1eecc89 artifacts/node/115/hl-node
```

To regenerate the evidence append --write to verify.py, refresh the
manifest, use --register in place of --verify and run make catalogue.
