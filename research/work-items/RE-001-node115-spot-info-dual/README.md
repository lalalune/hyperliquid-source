# RE-001 #3929 · SpotInfo writers under two SpotMeta parents

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 669267a1a0. Static analysis only. Two empty-attribution
rows in S3. All addresses are node ELF VAs with exclusive ends.

## Evidence and allocation

* Assets [0x5a27a60, 0x5a27d15). The registered assets SpotMeta
  writer 0x5a28080 loads spot_infos at 0x5a280d1 and calls
  0x50864d0 at 0x5a280e3. The element call is 0x508666f.
  The writer passes tokens to 0x509ffa0 and deploy_time to
  0x510d230, then adds 16 to the record pointer at 0x5a27b03.
  The tokens helper calls decimal conversion 0x4dfe400 twice.
* ABCI [0x5a27d20, 0x5a27f24). The registered ABCI SpotMeta
  writer 0x5a28380 loads the same ten-byte key at 0x5a28401 and
  calls 0x52dba50 at 0x5a2842a. Its element call is 0x52dbc7b.
  In named mode the immediate stores spell tokens and deploy_time.
  The first call passes SideMap and the record base. The second
  passes Time and the address 16 bytes later. At 0x52f9940 and
  0x52f9959 the SideMap adapter loads words at +0 and +8 for
  0x5320d20, followed by the tuple end at 0x52f997b.

This supports a pair of machine-word indices and a time wrapper.
Allocation follows each parent. The defining module and exact
Rust names remain inferred. Text file offsets equal VA minus 0x1000.

## Reproduce

From the repository root, Linux x86-64, Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Use fresh output directories.

```sh
p=research/work-items/RE-001-node115-spot-info-dual
for out in work/spot-a work/spot-b; do
    bash "$p"/build.sh "$out"
    python3 "$p"/check.py "$out"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5a27a60 --stop-address=0x5a27f24 artifacts/node/115/hl-node
```

The probe combines the [separate first field](../RE-001-node115-residual-pretty-pairs/)
and [dynamic newtype root](../RE-001-node115-residual-spot-infos/)
from the earlier RE-001 studies. [replies.rs](replies.rs) uses
one model in two builds. JSON holds the first field out of line.
MessagePack allows it to inline. [build.sh](build.sh) uses the locked
RE-006 orderbook TWAP harness and a scratch copy of rmp-serde 1.3.0
with inline(never) on serialize_newtype_struct and the tuple element
and end methods to model the observed calls. These are probe choices.
The other build gives 748 bytes for JSON and 362 for MessagePack.
Wrapping each index separately also produced a 373-byte adapter
passing pointers instead of the two direct word loads.

## Comparison

Two independent builds agree on [object bytes](bodies.bin).
[check.py](check.py) extends the earlier comparators to check both
caller chains, three serde_json panic locations, GOT slots, all
literal values and all displacement destinations here. The [raw
records](comparison.json) retain the initial symbol names. Replay
allows compiler symbol hash suffixes, anonymous object hashes and
the object CIE distance to vary. FDE bytes after the 12-byte prefix
agree with no padding adjustment. Neither writer has an LSDA.

| Writer | Size | Raw equal | Four-byte RELA fields | Outside fields |
| --- | ---: | ---: | ---: | ---: |
| Pretty JSON | 693 | 625 | 19 | 617/617 |
| MessagePack | 516 | 480 | 9 | 480/480 |

Two relocation-qualified windows, zero raw-equal. Shifted starts,
one-byte truncations and low-bit mutations at every position fail.
The unplaced shapes recur in the earlier packets. Neither previous
placement is counted here. These builds have their own object
references and each is compared only at its own FDE. Initial capture
uses --record, registration uses --register. See [output](offline.log).

## Remaining gaps

The reserve, JSON key and Time helpers match outside relocations.
The first JSON field is 264 versus 1,143 bytes and collect_str is
306 versus 316. SideMap has equal length 370, but only 317/338
bytes agree outside object relocations. Stores on the extension
error path move relative to the literal load, so even the literal
relocation site differs. No credit for these helpers, secondary
data, complete unwind or linked placement. No gate requested.
Next resolve the first JSON field's two integer conversions and
the SideMap error ordering.
