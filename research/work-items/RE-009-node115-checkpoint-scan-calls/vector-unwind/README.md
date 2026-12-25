# RE-009 #3910 · Owning vector cleanup in three checkpoint readers

Storage, Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 60ec7a248f7f44130c846f712942d8bd621179e3. Static only.

## Evidence

The [caller map](../README.md) gives landing pad edges. The catalogue
uses Id32 at 0x25f8fd0 and a clap_lex stand-in at 0x25fa380. Here Rust
emits the owning vector destructors suggested by the actual scan.

| Scan | Append | Accepted cleanup | Paths cleanup | Raw equal before placement |
|---|---|---|---|---|
| 0x25d3f20 | 0x25d41f7 | 0x25f8fd0 | 0x25fa380 | 112/120, 116/124 |
| 0x59ffa30 | 0x59ffd07 | 0x5a3ce60 | 0x5a51480 | 114/120, 118/124 |
| 0x4468e30 | 0x44690d5 | 0x44ddae0 | 0x44e2d50 | 112/120, 116/124 |

The append indexes by 32, stores three words and r13 at +24, then
increments the count. Its buffer and count are at +8 and +16 relative
to the first cleanup argument (rsp+0x60 in the twins, rsp+0x68 in the
standalone scan). The next call takes rsp+0x90. The release loops
advance by 32 and 24 respectively, skip zero string capacities and
release the outer allocation only for nonzero capacity. This supports
Vec<(String,u64)> and Vec<String> at these callers. Other types can
share the layout and glue.

## Reproduce

From the repository root with Linux x86-64, rustc 1.95.0, GNU binutils,
Python 3.12 and cached dependencies from home-error-cleanup/Cargo.lock

```sh
bash research/work-items/RE-009-node115-checkpoint-scan-calls/vector-unwind/build.sh
```

## Implementation and comparison

Change types: non-ui
Test results: Two ThinLTO builds agree on complete .eh_frame extents,
bodies and linker records. A default allocator control gives 108 bytes each.
Proof of change: 688/732 raw bytes agree before placement. All 732 agree
after resolving 12 retained GOTPCREL fields to 0x64df4a0. Source slots
resolve to _rjem_sdallocx and the target RELATIVE addend is 0x635de30
(node115-native-w3-tls-0320). No masks. A bit flip at every individual
position breaks equality including the displacement fields.
Runtime logs: [Offline output](offline.log) includes source and target
bytes, exclusive ends, caller arguments, E8 sites and hashes.
Base make doctor and make verify passed. Base make catalogue-check failed
with stale research/catalogue/byte-coverage.json before this packet was added.

## Limits

No new windows or gate requested. The controller can refine the two
stand-in labels with these caller-specific candidates. Allocator internals,
exception tables and full reader identity remain open here. Next follow
the directory set cleanup through its destructive iterator.
