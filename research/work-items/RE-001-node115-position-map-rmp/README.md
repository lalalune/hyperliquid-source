# RE-001 #3929 · PositionMap MessagePack writer at 0x517c850

Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8faabd0d99. This packet covers one empty-attribution S3 residual
in the risk shard. The question is whether the outer user-state field
`p` writes a default-elided map and a second, independently optional word.

## Observations

The .text FDE at 0x1327904 spans [0x517c850, 0x517cb85). Its LSDA starts
at 0x392914. The [fee-volume caller](../RE-001-node115-fee-volume-writers/)
at 0x4d70b50 tests its leading map via 0x4e05fe0 at 0x4d70b99 and 0x4d70d05.
It writes key p at 0x4d70d52 and passes the original state pointer through
0x4d70d62 to the call at 0x4d70d68. The same caller writes S and calls
the scaled/raw pair writer 0x4d77290 at 0x4d70fc2. These are decoded
instruction boundaries. The outer state also carries fee volumes.

Two [trading-state encoders](../RE-002-node115-trading-state-encoders/)
identify the leading field more specifically. Both PositionMap siblings
use the same equality and drop destinations as this writer. The checker
decodes equality calls at 0x517cbc5, 0x517cc4a, 0x517ce53 and 0x517cef2,
and cleanup calls at 0x517cdf7, 0x517ce0a, 0x517d131 and 0x517d146. The
prior PerpUserState model has the same p and S fields. I follow its
components.json assignment of PositionMap to risk. Neither sibling
receives additional credit.

| Site | Operation |
| --- | --- |
| 0x517c885, 0x517c90a | Compare the leading 32 bytes with a default map using 0x4e05fe0 |
| 0x517c88f | Read the independent word at +0x20 |
| 0x517c8a8, 0x517c8dc | Emit map or array length for zero, one or two included fields |
| 0x517c950, 0x517ca22 | Named key p and sequence collector 0x52b7da0 on unequal map |
| 0x517ca66, 0x517ca7a | Named key n and unsigned writer 0x57cfd20 on nonzero word |

The serializer byte at +0x1b controls key emission. The deque branch
scales indices by 9 then by 8. The collector advances one entry by 0x48
at 0x52b7f79 and calls 0x5313140 at 0x52b7f1b. The same stride was
[compared independently](../RE-001-i3914-l1-map-eq-and-cmp-wave2/) for
the equality helper. Both the deque and tree cases feed a single iterator.

## Reconstruction and controls

[replies.rs](replies.rs) adapts the MIT iterator and map from
[the token price probe](../RE-009-node115-abci-rmp-l1map-token-pxs-serialize-field/).
The prior model suggests a perp-to-position map and a count of open
positions. The probe uses layout models for the key and value of a
72-byte entry and usize for n. The wire semantics of the nested values,
whether n counts open positions, and original type names remain open.

[build.sh](build.sh) extracts the existing conditional key write into an
inline method in a scratch copy of vendored rmp-serde 1.3.0. The same
method applies to all fields. It preserves the named predicate, write,
error propagation and value order. With the stock dependency, 16 CGUs
gave 803 bytes. Six CGUs gave 821 with two differences outside relocations
in the p flag comparison. The extracted helper produced 821 with those
differences resolved. The extraction and build profile are probe choices.

Two builds agree on [objects.bin](objects.bin). [records.json](records.json)
retains hashes, raw differences, operand roles, destinations, caller edges,
CFI and helper comparisons. 769/821 bytes match raw. All 761 bytes outside
13 PLT32 and two GOTPCREL four-byte operands match. Every addend is −4.
Both GOT references resolve to panic_in_cleanup at 0x1680cab. The unwind
PLT import is checked by name. All 14 decoded CFI rows agree after relative
PC and whitespace normalization. The 52 unrelocated exception-table bytes
agree exactly. The checker rejects a bit flip at every body and table byte
and a one-byte truncation, 874 controls in all.

The reserve and drop helpers agree outside their own operands. Equality,
map and array lengths, sequence collection and integer emission still differ
in extent as shown in [offline.log](offline.log). Helper identity, underlying
data, linked relocations, physical unwind encoding and whole-ELF identity
remain open. No vtable dispatch was observed here. No helper or gate credit.

## Replay

Linux x86-64, rustc 1.95.0 (59807616e), ThinLTO, six CGUs, checked
overflow, opt-level 3, LLVM import limit 100. The locked RE-006 TWAP
harness supplies offline dependencies. Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and GNU readelf 2.42. Initial capture used --record then
--register and make catalogue. The checker adapts the Annotation writer
and nested user-map checkers. Symbol hash suffixes are ignored on replay.
No target or probe execution.

```sh
set -e
p=research/work-items/RE-001-node115-position-map-rmp
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/fee-a work/fee-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
