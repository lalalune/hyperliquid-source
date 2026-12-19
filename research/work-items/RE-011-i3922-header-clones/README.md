# RE-011 #3922 · What does the RPC header extractor clone?

Component evm-rpc, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5b75fa47b9. All addresses are ELF virtual addresses, end exclusive.
Two new rust-alloc dependency windows. No first-party credit or gate change.

## Evidence

- Change types: non-ui
- Proof of change: [unplaced compiler bytes](clones.bin) and [comparison](records.json)
  with hashes, complete FDE bounds, raw differences, object relocations,
  linked destinations, CFA, LSDA and both negative bodies.
- Runtime logs: [offline compilation and comparison](offline.log). No captured or compiled executable ran.
- Test results: two clean Rust probe builds agree. Truncation, an opcode
  flip and omission of each relocation fail. Moving each reference by 8
  individually passes masking but fails placement.

### Observations

The [outer request probe](../RE-011-i3922-outer-cancel/) checks the
0x2e3cb60 poll's table load at 0x2e3ce28, indirect call at 0x2e3ce48
and Pending state 4 at 0x2e3ce5d. The 16-byte future uses table
0x644ae98, whose +24 slot resolves to 0x2b77ef0. The
[axum-core comparison](../RE-002-i3929-http-crypto-vendor-wave1/)
registered this poll. Here its unmodified library build is a witness
for the two calls. The compiled poll has the same unplaced SHA-256
34efdee3205d6101e9448024e982db297c9249aadba2c1ebd08c839673781631.
It copies four-byte index entries before the calls below. Its two
PLT32 references select distinct Vec::clone symbols. Their exception
paths reference Vec destructors whose names include Bucket or ExtraValue
of HeaderValue, respectively.

| Call | Input | Clone FDE | Stride | Raw | Outside RELA | Fields | LSDA sites |
|---|---|---|---:|---:|---:|---:|---:|
| 0x2b77fa6 | +0x18 | 0x2321560..0x23217e7 | 104 | 623/647 | 623/623 | 6 | 6 |
| 0x2b77fb8 | +0x30 | 0x2323950..0x2323aa9 | 72 | 325/345 | 325/325 | 5 | 4 |

Both read the element count at +16, branch on zero before allocation,
and use the pointer at +8 on nonempty input. At 0x2321587 the multiply
uses 0x68. At 0x2323974 and 0x232397c two LEAs form 8n and then 72n.
The first loop has two indirect clone calls (0x23216bd and 0x232172f),
the second one (0x23239ce). The indirect targets depend on the input.
Both use allocation slot 0x64df480 and failure slot 0x64df498.

The two complete STT_FUNC bodies each match one FDE under the mask,
among 31 and 188 equal-length candidates respectively. Only four-byte
PLT32 and GOTPCREL fields with addend -4 are masked. Substituting
reference VA minus 4 minus field VA reproduces all 992 bytes. The
checker verifies the GOT destinations separately. It checks frame
ranges, CFA programs, LSDA sites and filters.

### Cleanup and limits

On unwind the bucket clone calls 0x22fb5f0 at 0x23217ce. The poll
itself calls 0x2a96730 at 0x2b78085. The same 86-byte object matches
both and both call 0x23249b0. That 180-byte vector drop in turn calls
the 102-byte bucket drop at 0x2312a10. The extra-value clone calls
0x22fc8e0 at 0x2323a96. The checker follows compiled symbol references
through all five placements and compares the complete bodies and
exception paths. All five are excluded, including the two copies.
This identifies the two short wrappers in this call chain more
specifically than matching a masked destructor template alone.

The stock caller build reproduces the 478-byte poll (422 raw) but its
clone bodies are 677 and 377 bytes, with additional capacity guards.
The poll's panic Location at 0x644aeb8 points to the vendored axum-core
request_parts.rs at 0x432c62. The relative file suffix and line 69
agree, but the path prefix and column (target 92, compiled 5) differ.
Placing the reference does not reproduce the data. No poll credit.
The original codegen partition, cause of the location difference,
dynamic byte-storage callbacks, allocator and unwind implementations,
remaining router code and whole-image linkage remain open.

## Reproduce

Linux x86-64, Python 3.12 with Capstone 5 and pyelftools, GNU binutils,
rustc 1.95.0. Run at repository root. The locked fetch is optional
with the crates already cached.

```sh
set -eu
p=research/work-items/RE-011-i3922-header-clones
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-i3929-http-crypto-vendor-wave1/harness/Cargo.toml
python3 -B "$p/replay.py" >work/header-clones.log
cmp "$p/offline.log" work/header-clones.log
for span in '0x2b77ef0 0x2b780ce' '0x2321560 0x23217e7' '0x2323950 0x2323aa9'; do
    set -- $span
    objdump -d -Mintel --start-address="$1" --stop-address="$2" artifacts/node/115/hl-node
done
```

[replay.py](replay.py) builds the existing locked vendor harness
offline. [headers.rs](headers.rs) uses stock axum 0.6.20 and
http 0.2.12 with 16 codegen units. [real.rs](real.rs) uses the
same locked http sources (Hyperium, MIT OR Apache-2.0) in a temporary
copy. The checker hashes all src/**/*.rs inputs and exposes just the
two row types via visibility changes and a re-export. The fields and
Clone implementations are unchanged. No registry source is edited.
Both probes use -O, overflow checks, ThinLTO, save-temps, linker=true
and tikv-jemallocator 0.6.0. Following the
[Vec clone probe](../RE-001-node115-alloc-vec-clone/), the second
probe retains both slice and vector users with two codegen units.
That is a compilation hypothesis. It does not establish what other
callers the node has. Use --write for regeneration and --register
for the evm-rpc shard. Next test whether the same header layout and
ownership reproduce the handoff to the body extractor in 0x2e3cb60.
