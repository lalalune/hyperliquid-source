# RE-001 #3929 · Latest stream values

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 669267a1a0. Static node ELF VAs, exclusive ends. Which
value types are behind these two previously unassigned S3 writers?

## Evidence

Both records use t followed by v and pass +8 for Time. The compiler
places the value at zero. The [records](records.json) check key
loads and direct calls decoded from enclosing FDE starts.

* ABCI [0x5a02460, 0x5a025a0). At 0x4d7d921 the registered
  ABCI writer loads risk_free_rate. It calls 0x5a03320 at
  0x4d7d944. The latter loads v at 0x5a03397 and calls 0x52888f0
  at 0x5a0348f. Its element call at 0x5288c9a reaches this
  writer. At 0x5a02516 the double is loaded before the optional
  key write and spilled across it. 0x5a0254b calls write_f64.
* Risk [0x5a02860, 0x5a02a5b). Key loads at 0x5aecbf5, 0x5180b34
  and 0x50bba97 read oracle, ror and ktm. Their calls lead to
  0x528e010, then 0x5315f60, 0x5a02f70 and 0x52e64d0.
  Two calls from that sequence target 0x53185b0. Its call at
  0x53186e8 reaches this writer. In named mode 0x5a028cc and
  0x5a02930 emit t and v. Only after writing v does 0x5a0293b
  load the word for write_uint at 0x5a02946.

The [trading state model](../RE-002-node115-trading-state-encoders/harness/l/src/oracle_hip3.rs)
independently describes MedianStreamTracker with f64 for risk_free_rate
and Px for ReferenceOracle.ktm. The latter allocation follows the
risk oracle scope. The exact type names and price scale remain inferred.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, binutils
2.42 and Rust 1.95.0. From the repository root with locked offline
RE-006 TWAP dependencies (serde 1.0.229, rmp-serde 1.3.0,
rmp 0.8.14 and chrono 0.4.38).

```sh
p=research/work-items/RE-001-node115-stream-latest
python3 "$p"/replay.py --check work/stream-a
python3 "$p"/replay.py --check work/stream-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5a02460 --stop-address=0x5a025a0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a02860 --stop-address=0x5a02a5b artifacts/node/115/hl-node
```

## Comparison

[replies.rs](replies.rs) derives two specializations and exposes a
dynamic-name root for the outlined time call. [build.sh](build.sh)
keeps post-ThinLTO objects. [replay.py](replay.py) adapts the RE-001
SubDeployerAllow checks. Initial capture used --record and --register
in separate build directories. No captured code ran.

Two builds agree on [compiler bytes](objects.bin) and metadata.
Both FDEs qualify outside the four-byte ELF RELA fields. Zero raw-equal
bodies. All key and time literals and destinations are checked.
The double writer has 284/320 raw bytes and 284/284 outside nine
fields. The integer writer has 475/507 and 475/475 outside eight
fields. Decoded CFI matches for 13 and 14 rows by relative PC.
No LSDA. Each low-bit flip and truncating each body by one failed
comparison. See [offline output](offline.log).

Without a dynamic key for the fallible sink the double writer was
308 bytes. A plain u64 with the newtype helper held out of line
gave 519 bytes, loading v before the key. The local time helpers
are 189 and 183 bytes against 172 each. No helper credit. Nested
calls, error paths inside adapters, complete unwind and linked
placements remain open. No gate change. Next compare the Time
adapters with the outlined rmp-serde specialization in the SpotInfo
probe and check both collect_str destinations.
