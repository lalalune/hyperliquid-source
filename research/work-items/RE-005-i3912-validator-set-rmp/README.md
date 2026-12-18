# RE-005 #3912 · ValidatorSet profile encoding

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f92be44fba. Static analysis only. The question is which
element writer each arm of the MessagePack set serializer calls and
what it sends to the string encoder. No gate change.

## Evidence

All bounds are ELF virtual addresses with exclusive ends. [offline.log](offline.log)
records the calls and unwind comparison. The checker replays the unplaced
[owned](../RE-010-i3912-action-serializers-rmp0814/) and
[borrowed](../RE-010-alt-action-serializers/) ValidatorSet compiler
excerpts, including the collect_seq symbol at each call. The former uses
the code basis and is supporting evidence, with no parent credit here.

* 0x518b5e0 calls 0x52871c0 at 0x518b677. Both element calls, at
  0x528731b and 0x528734b, go to 0x57cb520. The loop tests the iterator
  result at 0x5287332 and ends on null. The buffered arm checks success
  before incrementing its 32-bit count. At 0x528735b, 0xffffffff
  branches to 0x5287418 and the overflow panic through 0x64df520.
  Both Location records point to encode.rs line 525 column 17. Their
  path prefixes, version spelling and lengths differ.
* 0x518b900 calls the already registered 0x52e4550 at 0x518b9a1.
  Its direct element call at 0x52e46ab goes to 0x57cb780, while
  0x52e46db uses 0x57cb520 for the owned buffer. The two sequences
  share 0x513d260 (B-tree next). No reuse credit for 0x52e4550.
* At 0x57cb532..0x57cb559 the writer copies one word and two
  20-byte fields from offsets 0, 8 and 28. The format callbacks
  through 0x64e61c0 and 0x64e61c8 are distinct despite the same
  51-byte forwarding shape. The former reaches decimal u64 formatting
  at 0x1689420. The latter is used twice and reaches 0x150d0c0,
  0x5bb78a0, 0x5bb77d0 and 0x5bb7fe0 (alternate lower hex).
  The format bytes at 0x447160 are `c0012dc0012dc000`.
* After write_str at 0x57cb5bf the owned specialization stores
  0x8000000000000004. After the call at 0x57cb81f the other
  specialization checks rax against 2 and propagates the error
  words at 0x57cb847 if unequal. Both have normal and unwind cleanup.

## Implementation and comparison

[set.rs](set.rs) uses the field names and set model of
[src/types.rs](../../../src/node115-alt-trading-action-serialize/src/types.rs).
The evidence supports a copied power-validator-signer triple, with
decimal power and two 0x-prefixed, full-width lowercase addresses.
Names and the distinction between the two addresses follow that model.
Neither their business meaning nor the ordering comparator follows
from these bytes. [display.rs](display.rs) models forwarding using
the [RE-008 format adapters](../RE-008-node115-consensus-referenced-helpers/).
The other sequence and iterator uses are compilation context only.

| FDE | Allocation | Raw equal | Equal outside fields | Fields | CFI rows | Raw LSDA bytes |
|---|---|---:|---:|---:|---:|---:|
| 0x52871c0..0x528745b | foundation / vendored-crates | 624/667 | 619/619 | 12 | 16 | 32 |
| 0x57cb520..0x57cb616 | action-wire | 222/246 | 214/214 | 8 | 10 | 20 |
| 0x57cb780..0x57cb897 | action-wire | 255/279 | 247/247 | 8 | 10 | 20 |

Three distinct complete STT_FUNC sections, three relocation-qualified
matches, zero raw-identical and zero unmatched. [census.json](census.json)
records 1,101/1,192 raw bytes equal and all 1,080 fixed bytes equal.
Masks cover only four-byte PC32, PLT32 or GOTPCREL fields with
addend -4. Destinations are checked against the ELF, including relative
GOT bindings and the unwind jump slot. These are measured bindings,
not a linker prediction. Two builds agree on the selected objects and
records. One-byte extent changes and a bit flip at every position,
including each masked byte, are rejected.

Borrowing instead of copying gives 217 and 250 bytes. Four codegen
units instead of three give two 279-byte writers. Both controls still
match the 667-byte code outside relocations but fail the callee check.
Keeping the profile impl and auxiliary set serializers in sibling modules
lets the three-unit build reproduce both the loop and its element writer.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, binutils 2.42 and rustc 1.95.0 (59807616e).
Use fresh output directories. The liquidate control builds the locked
offline dependencies with the unmodified rmp-serde 1.3.0 encoder.
[build.sh](build.sh) records the rustc flags. No produced ELF is run.

```sh
p=research/work-items/RE-005-i3912-validator-set-rmp
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/fresh23-control --build --control
for i in first second; do bash "$p/build.sh" work/fresh23-control work/fresh23-$i full; done
for i in borrow split; do bash "$p/build.sh" work/fresh23-control work/fresh23-$i "$i"; done
python3 -B "$p/census.py" work/fresh23-{first,second,borrow,split} >work/replay23.log
diff -u "$p/offline.log" work/replay23.log
objdump -d -Mintel --start-address=0x52871c0 --stop-address=0x528745b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x57cb520 --stop-address=0x57cb897 artifacts/node/115/hl-node
```

Use `--write` to refresh the comparison and `--register` to route the
registrar's delta to the two owning shards. Then run make catalogue.

## Results and limitations

The same build qualifies the array length writer, iterator, owned
write_str, format_inner, forwarding chain through the LowerHex reference
adapter, decimal formatter, panic and allocation error helpers outside
their own fields. The sequence end is 289 vs 298 bytes, borrowed
write_str 1,184 vs 1,201 and lower hex 1,097 vs 1,088. The checker
replays separate RE-002 excerpts for those three and both jemalloc
calls. No additional helper credit. Parent identity, complete transitive
relocations, path data, whole unwind sections and integrated identity
remain open. No vtable dispatch was needed for these three bodies.
Next isolate the borrowed serializer's write_str and sequence end
specializations in the same build.
