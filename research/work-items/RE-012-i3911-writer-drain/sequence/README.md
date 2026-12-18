# RE-012 #3911 | Which JSON shape follows the writer timestamp?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base e3a5aed7f5 with the parent drain and delay-table packets.
All target addresses are ELF VAs. Static reads only.

## Evidence

The drain at 0x47718a0 calls 0x47744e0 at 0x4771af3. After the timestamp
and comma, the frame passes a borrowed iterator to 0x4776230 at 0x4774634.
The complete callee FDE is [0x4776230, 0x4776ddc). This connects the
[earlier pair traversal](../../transport-peer-json-115/README.md) to the
[writer frame](../../RE-012-i3911-a-delay/README.md).

* At 0x477625d tag 2 selects the two-span length calculation. The other
  branch takes the remaining count at +64. At 0x47762a7 the writer emits
  an opening bracket. The zero-length path closes it at 0x4776318.
* The span cursor can switch spans at 0x47762c6. It advances 48 bytes at
  0x47762eb and takes the value at +24. The other path at 0x477636c uses
  B-tree traversal. Its panic sites bind to alloc/src/collections/btree/navigate.rs
  at 534:47 three times and 161:36 once. The file bytes, lengths and
  positions agree in both images.
* At 0x47765d5 the inner item starts with another opening bracket. Calls
  at 0x47765fe and 0x4776915 escape the key between quotes. The comma
  at 0x4776631 precedes the shared payload call at 0x4776656. A successful
  item closes at 0x4776680. Later items have a leading comma at 0x47768d0.

These stores identify the second element of the line as an array of
two-element arrays. Each pair holds the key and an object with fields
`n`, `total`, `max`. The current net-utils rw_lock/report.rs uses
`collect_map`, which emits an object. Three earlier packet manifests
pin that source. This [Rust reconstruction](sequence.rs) is isolated
so their evidence and the existing production tests remain reproducible
at their recorded revisions. Integration and migration of the historical
build inputs remain open.

## Implementation and comparison

[build.py](build.py) reuses the JSON framing roots, WriterDelay fields,
its Serialize implementation, and the two iterator methods from node115-base.
Emitting the iterator locally without the two inline hints keeps the empty
traversal separate. With both hints, the 16-unit build gave 2,455 bytes.
The prior packet's locked serde_json 1.0.154 conflicts with the current
net-utils 1.0.152 pin. Both new links use the current locked graph with
raw_value and the parent allocator. No captured executable is invoked.

[records.json](records.json) retains full source and native collector bytes,
the field inventory, helper bytes, table data, unwind and control results.
[check.py](check.py) follows the first typed root through its tail jump and
resolves the collector call in that compiled frame.
Both links reproduce all records. Only 25 four-byte displacements present
in .rela.text are masked, all with addend −4. Seventeen PLT32 edges
reach string escaping twice, the stats payload once and reserve fourteen
times. Four PC32 fields locate panic records and four GOTPCREL fields
resolve to unwrap_failed. The checker rejects one bit flip at every byte,
including each masked byte, and both one-byte extent changes.

| Target | Bytes | Raw equal | Equal outside fields |
| --- | ---: | ---: | ---: |
| 0x4776230 sequence | 2988 | 2906 | 2888/2888 |
| 0x4778320 escape | 552 | 520 | 512/512 |
| 0x4771750 payload | 326 | 292 | 290/290 |
| 0x4787e90 reserve | 142 | 134 | 130/130 |
| 0x1680c10 unwrap failure | 25 | 18 | 17/17 |

CFI agrees under the parent CIE personality displacement exclusion.
All 32 bytes of the sequence LSDA match, including five call-site rows.
The escape map, hex digits, memcpy import, three field names and the
two distinct numeric entry targets are checked. The numeric entry bodies
at 0x4777ad0 and 0x47781a0 still differ (393 vs 492 and 610 vs 384).

The one-change control replaces collect_seq with collect_map over the
same borrowed entries. Its callee is 2,861 bytes. Both rebuilt frames
are 773 bytes, with 770 raw bytes and all 721 non-relocation bytes equal
to each other. Comparing just the callers therefore misses this schema
error. Neither rebuilt frame reaches the native 791 bytes. The original
frame registration is unchanged. No separate first-party registration for
the serde_core specialization or its shared helpers. Remaining work includes
the frame's timestamp and error cleanup, transitive helper bindings, unwind placement
and the full transport denominator. No identity gate requested.

## Offline replay

From the repository root with Linux x86-64, Rust 1.95.0, LLVM 22.1.2,
Python 3.12.3 and GNU objdump 2.42. The driver uses ThinLTO, opt-level 3,
overflow checks, 16 units and --emit-relocs. Only [cases.rs](cases.rs)
runs as a test harness. It exercises empty, escaped, wrapped and tree
inputs in the reconstruction. The two comparison links and control
are compile-only. See [offline.log](offline.log).

~~~sh
p=research/work-items/RE-012-i3911-writer-drain/sequence
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4776230 --stop-address=0x4776ddc artifacts/node/115/hl-node
python3 -B "$p/build.py"
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
