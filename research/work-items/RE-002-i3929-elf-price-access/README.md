# RE-002 #3929 · Which price does each sequence access read?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Static only. Base a6783258bb. Allocation
assets, dependency vendored-crates. No first-party, data or gate credit.

## Observations

The three complete 69-byte FDEs match the same serde_core 1.0.229
SeqAccess::next_element specialization outside two PLT32 calls.
They check whether an element remains and otherwise return an error
or an empty option. All five observed caller FDEs have an independent
direct call to the price payload as well. The [log](offline.log)
gives both sites per caller, FDEs, table loads, source symbol, masks,
placed bytes and hashes. Only direct five-byte E8 calls on decoded
instruction boundaries in the indexed .text FDEs were searched.

| Access | Caller starts | Payload | Expected table |
|---|---|---|---|
| 0x3eeca10 | 0x40ca950 | 0x3f10130 | 0x6474bb8 |
| 0x3eecd90 | 0x4068410, 0x4095ef0 | 0x3f0fac0 | 0x6474938 |
| 0x3eeedf0 | 0x3fe29b0, 0x41177d0 | 0x3f0f350 | 0x6474ed8 |

Each payload loads the indicated table twice, at fields +835 and
+1262. The [quantity packet](../RE-002-i3929-elf-quantity-tables/)
matches those tables and the slot method to independent Rust.
[check.py](check.py) rechecks their four words, the single RELATIVE
at +24 and the exact NonZeroU64 for PxPriv template. The table
selects 0x3c4cea0 for all three. Neither the common format string nor
the access body identifies the public wrapper.

## Placement and controls

[build.sh](build.sh) adds [series.rs](series.rs) to the
[price probe](../RE-002-i3929-elf-price-readers/) before compilation.
This takes the address of two price specializations. The other
wrapper keeps an independent use of the generic code. Rust 1.95.0,
O3, overflow checks, ThinLTO, offline locked serde_json 1.0.152.
At 16 units the access was 72 bytes with an extra and eax,1 after
the second call. One unit gave 69 bytes. The harness grouping is a
probe choice. No linked program or captured artifact is run.

The checker matches complete STT_FUNC bytes to all equal-sized FDEs,
ignoring only four-byte fields at +15 and +59. It predicts both
destinations before comparing the placed bytes. As in the earlier
[visitor comparison](../RE-002-node115-json-access-visitors-link/),
the only matching lookahead in a one MiB radius is 0x3f4cb30.
Its 303 bytes agree outside +104, +293 and +299. Its frame matches.
For the payload, each outside caller has exactly one distinct direct
callee with two price-table LEAs. Where there are two callers their
results agree. These rules were developed with knowledge of #115.

Each field receives S + A − P with A = −4. The unplaced count is
189/207 raw and 183/183 outside the six fields. Placed comparison
is 207/207, three equal frames. Shifting either destination by eight,
using either other price candidate or flipping the low bit of any
byte fails full equality. Only the 24 operand-byte flips pass masking.
[records.json](records.json) preserves the shared compiler body and
every binding. [linked-code.bin](linked-code.bin) stores the three
placed results.

The build's payload is 1,693 bytes versus 1,638 in #115. Neither
the larger payloads nor the caller, lookahead or table objects get
additional windows here. The lookahead's own call and data fields,
transitive helpers and integrated link remain separate. Next isolate
the two number-dispatch paths at 0x3f0f350.

## Replay

From repository root with Python 3.12 and Capstone 5 on Linux x86-64,
two fresh paths reproduced identical records and logs.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-price-access
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/accessA work/accessB; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "$d" --check >"$d.log"
    cmp "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
```
