# RE-001 #3929 · 41-byte SmallMap row cleanup

Static Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One rust-core placement in foundation. No first-party body credit.

## Observations

The residual S3 ledger has empty attribution for [0x2de5620,0x2de56cd).
The complete 173-byte FDE has LSDA at 0x284254. The wave4 SmallMap JSON
reader at 0x2d5b830 compares again against its stored object. Its four
drop Result fields are direct calls at 0x2d5beb8, 0x2d5bec7, 0x2d5bed6
and 0x2d5bee5 to this FDE. Offset +96 begins the two scaled adds for a
41-byte stride. The earlier result-drop grid tested strides divisible
by eight and missed this case.

Two independent locked builds of the RE-002 map and vendored serde_json
1.0.154 with the existing drop harness give 150/173 raw equality and
149/149 outside six four-byte object RELA fields. The two build directories
must be fresh. The symbol, unlinked bytes, target bytes, field types and
destinations, CIE, CFA, LSDA and negative model are in comparison.json.
Unwind comparison uses the repository personality normalization.
The sdallocx GOT slot 0x64df4a0 (three uses), io::Error drop 0x2df7230
and resume PLT 0x63f0a50 also occur in the canonical 0x2de44b0 glue.
The BTreeMap drop goes to 0x2479680, already separately registered.
The compiled 845-byte helper shares its instruction multiset with that
target using the prior packet's branch and RIP normalization. It has
807 raw equal bytes and fails relocation qualification in this build.
Instruction order and control flow are outside that multiset test.

## Interpretation and limits

These calls and the Result discriminants support compiler drop glue of
Result<SmallMap<K,V>, serde_json::Error>. The 20+21 and 21+20 byte
array layouts generate identical parent bytes. Neither proves concrete
types or ordering. Only one extent is counted. A 20+22 control gives
169 bytes and fails the tree multiset check. Flipping the low bit
at each byte position fails comparison or the destination checks.
A shortened FDE fails independently. The linked destinations are
observations, not predicted relocations. No helper, data, allocator,
whole-image, twin or gate credit is taken.

## Replay from repository root

Rust 1.95.0 (59807616e, LLVM 22.1.2), Capstone 5.0.7. build.sh
specializes the existing MIT harness with three plain layouts and a
nested layout probe. It builds objects only with the locked dependency
graph, ThinLTO, 16 codegen units, overflow checks and by-reference
io::Error drop. The nested probe produced a 198-byte drop, short of
the 302 bytes at 0x2df3bf0. That placement is excluded.

```sh
d=research/work-items/RE-001-node115-smallmap-drop41
bash "$d/build.sh" work/drop41-a
bash "$d/build.sh" work/drop41-b
python3 "$d/check.py" work/drop41-a work/drop41-b | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

For registration append `--register` to check.py's arguments and run
`make catalogue`. No node code runs.
