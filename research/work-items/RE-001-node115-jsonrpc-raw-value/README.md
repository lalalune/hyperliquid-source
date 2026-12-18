# RE-001 #3929 · Owned JSON-RPC error data

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bc73f0ef69. Foundation allocation, dependency vendored-crates.
Can a published JSON-RPC implementation reproduce the two unattributed S3
bodies downstream of the [transaction error converter](../RE-001-node115-reth-rpc-errors/)?

## Observations

All ranges are half-open ELF virtual addresses. The [records](records.json)
bind the parsed FDEs, complete rustc symbols, object offsets, digests,
relocation fields, dispatch targets and exception tables. The call at
0x5bdaa0f in [0x5bda990,0x5bdaabd) goes to 0x5bdbdd0. A RIP-relative
reference at 0x5bdaa39 leads through 0x64bee70 to
`z_forks/reth-rpc-server-types/src/result.rs` at 0x43804f.

* [0x5bdbdd0,0x5bdbf2f) tests the optional data pointer. When present,
  the pair goes through 0x5bda160 at 0x5bdbe07. A zero first result word
  reaches the Result destructor at 0x5bdbe20. Nonempty input storage is
  released at 0x5bdbe32. The signed code plus 32603, taken unsigned,
  indexes four branches at 0x941af8 for codes -32603 through -32600.
  The tags in order are 6, 5, 3, 2. Other codes test -32700 and -32007
  separately, with default tag 7. The 24-byte message starts at output
  +24, followed by tag and code at +48 and +52.
* [0x5bda160,0x5bda2c3) allocates 128 bytes. Zero length skips memcpy,
  1 through 128 fit directly and 129 or greater reaches 0x5bdac70.
  The below-capacity path distinguishes shrinking to nonzero length from
  releasing the allocation for zero. These are static branch observations,
  including the zero case, without assuming zero bytes are valid JSON.

## Comparison and inference

The [compiler roots](raw_rpc.rs) retain owned and borrowed data variants
and a vector reserve operation. The 351-byte owned constructor calls the
355-byte serializer and the 293-byte drop in the same compiler unit.
The second constructor is 607 bytes and the additional drop is 264 bytes.
The object relocations select the matching symbols, including the exact
instance of the drop. The behavior and byte matches support
`jsonrpsee_types::ErrorObject::owned` with String and Box<RawValue> and
`serde_json::value::to_raw_value` for that box. They do not uniquely
identify source versions or distinguish every equivalent generic type.

| Function | Bytes | Raw equal | Equal outside relocations | LSDA |
| --- | ---: | ---: | ---: | ---: |
| 0x5bda160 serializer | 355 | 326 | 315/315 | 28/28 |
| 0x5bdbdd0 constructor | 351 | 326 | 319/319 | 16/16 |
| 0x5bdd700 Result drop | 293 | 275 | 269/269 | 16/16 |
| 0x5bdac70 reserve | 111 | 101 | 99/99 | absent |
| 0x5bdabf0 finish_grow | 120 | 114 | 112/112 | absent |

Only the first two rows are registered here. Neither is raw-equal.
The drop falls outside the empty-attribution lane. The two vector helpers
already have comparisons. [Object bytes](objects.bin) are concatenated
unchanged in table order. Only the four-byte object PC32, PLT32 and
GOTPCREL fields with addend -4 are masked. Each original operand must
resolve to its recorded target. The replay checks GOT relative addends,
the memcpy dynamic import, symbol links between the five bodies and all
four jump offsets independently. The unwind resume PLT address is pinned.
One changed opcode and a one-byte truncation per function, each of 29
redirected operands, three LSDA mutations and four dispatch mutations
are rejected in the [offline log](offline.log).

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7. From the
repository root with cached locked dependencies, [build.sh](build.sh)
builds the existing [locked harness](../RE-002-i3929-jsonrpsee-itoa-census/harness/)
with serde_json/std, then compiles the roots with rustc +1.95.0 -O,
overflow checks, ThinLTO, three codegen units, saved objects and a no-op
linker. Inputs include jsonrpsee-types 0.26.1, serde_json 1.0.154 and
tikv-jemallocator 0.6.0. No captured binary or probe is run.

```sh
p=research/work-items/RE-001-node115-jsonrpc-raw-value
for d in work/i7a work/i7b; do
  python3 -B "$p/replay.py" --check "$d" > "$d.check"
  diff -u "$p/offline.log" "$d.check"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial capture used --record work/i7a followed by --register work/i7b.
Both builds must agree on every byte and record. Earlier one-unit and
four-unit probes produced 340 and 366 serializer bytes respectively.
Three units is a probe setting. Original crate revisions, allocator
internals, dynamic binding, complete unwind metadata, exceptional trait
destruction and whole-image identity remain open. No gate requested.
Next trace the adjacent 0x5bdbf30 converter's error arms.
