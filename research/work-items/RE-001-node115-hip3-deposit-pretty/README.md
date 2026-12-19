# RE-001 #3929 · HIP-3 backstop deposits in pretty JSON

Component dex-registry. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 0c49ae0447. One blank-attribution S3 .text FDE at
[0x5360b00, 0x5360d5f). ELF virtual addresses throughout. Static only.

## Evidence and inference

The field wrapper 0x567b020 loads the 30-byte name
`hip3_backstop_liquidator_state` from 0x928e56 at 0x567b030. It calls
0x510d230 to emit the key and 0x5360b00 at 0x567b076 to emit the value.
The latter writes an opening brace, passes `user_to_deposit` at 0x924e2c
to the same key routine, stores colon and space at 0x5360b92 and calls
the sequence collector at 0x5360ba6. It sets the nonempty flag after
success and checks the nesting depth before writing the newline and
indentation. This extends the [MessagePack comparisons](../RE-001-node115-hip3-backstop-writers/).
[replies.rs](replies.rs) uses their MIT insertion-ordered user and u64
pair model. The writer fixes the field and sink. The element types
remain inferred from the earlier packet and the reader evidence there.

## Implementation and limits

[build.sh](build.sh) uses locked dependencies of the RE-007 DEX harnesses.
It copies serde_json 1.0.154 to the build directory and changes the inline
hint on SerializeMap::serialize_key to inline(never). This keeps the shared
key writer out of line. It remaps the scratch path to serde_json/src.
The same roots with the original dependency gave a 518-byte body. The
earlier 516/518-byte failures remain recorded. With the scratch hint and
the key and sequence roots, 4 codegen units yielded 607 bytes with 116
fixed differences. 16 yielded a full match outside the compiler fields.
Neither the hint nor the codegen partition is a claim about upstream source.

Two builds agree on [objects.bin](objects.bin). Of 607 bytes 548 agree raw
and all 543 outside 16 four-byte PC32, GOTPCREL and PLT32 fields agree.
[records.json](records.json) records offsets, -4 addends, destinations,
source and target hashes, raw differences and 16 interpreted CFI rows.
Only whitespace and PC origin are normalized in CFI. Neither body has an
LSDA. [check.py](check.py) follows the panic slots and memcpy dynamic
symbol, checks both literal contents and compares the ser.rs suffix and
line/column of all three panic Locations (664:42, 2022:9, 2032:9).
Absolute build paths differ. Flipping the low bit in each byte and
truncating the body rejects 608 controls.

The 142-byte reserve helper agrees outside its compiler fields. Key
serialization is 380 versus 520 bytes and collect_seq 1,641 versus
1,749. No helper credit. The complete call graph, linked data and
physical unwind records remain open. No gate change. Next compare
the tuple writer called from 0x504df00 with the pair model.

## Replay

Use the repository root on Linux x86-64, rustc 1.95.0, Python 3.12.3,
GNU readelf 2.42, Capstone 5.0.7 and pyelftools 0.33. ThinLTO, opt-level
3, overflow checks, 16 codegen units, import limit 100. Only saved
compiler objects are inspected. Neither compiled probes nor node run.
Initial capture used --record, then --register and make catalogue.

```sh
set -e
p=research/work-items/RE-001-node115-hip3-deposit-pretty
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/hip3-pretty-a work/hip3-pretty-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
