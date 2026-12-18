# RE-009 #3923 · Keys collected before replay vote insertion

ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout b3639b395e. Static only. Which keys does the replay
recorder's prior-vote lookup return on the path to the first tag report?

## Observations

The addresses below are ELF VAs. The first two columns are callers,
with the call instruction offsets shown. The third column contains the
complete collector FDEs, with exclusive ends.

| Recorder +0x26f | Lookup +0x26c | Collector | Tag at recorder +0x293 |
|---|---|---|---|
| 0x5afadd0 | 0x57c96c0 | 0x5b71f70..0x5b722b8 | 11 |
| 0x5afa7f0 | 0x57c9430 | 0x5ba1640..0x5ba1988 | 10 |

The 651-byte lookups read the map at +0x18 and call height searches
0x4d380a0 or 0x57f7210. In the first lookup, 0x57c9730 scales the
tree position by nine before addressing eight-byte words at bias 0x60.
The ring at 0x57c977e scales by five then by sixteen and adds eight.
Both paths read the inner count at +0x18 in that 72-byte value.

At 0x57c979b a count of one takes a special path. Equality on the
32-byte tree comparison branches to the sentinel store at 0x57c9933.
On the ring the search at 0x57c9890 branches there for a zero result tag.
Missing height and empty inner map also reach this store. A larger count
skips membership testing. The remaining path passes the complete iterator
to the collector. In the recorder the negation overflow test skips the
report on the high-bit-only sentinel. Otherwise it reports via 0x64e4ea8
and releases nonempty storage with capacity multiplied by 32.

The collector advances the deque by 96 and copies its first 32 bytes.
The shared tree next at 0x513cef0 returns addresses computed with key
stride 32, bias 0x2c0 and value stride 64. The collector copies from RAX,
the key. No predicate removes a matching digest from a multi-key row.
This supports interpreting the first diagnostic as an existing different
digest at that height. The actual 64-byte value type remains unknown.

## Implementation and comparison

[keys.rs](keys.rs) uses the project's L1Map iterator, a 32-byte key and
an opaque value. The separate step and reserve uses keep helper calls
visible. The compiled collect wrapper itself calls the specific alloc
SpecFromIterNested symbol extracted by [verify_keys.py](verify_keys.py).
The comparison covers that symbol only. Two object builds give identical
symbol, code, relocations and unwind records. Both FDEs match 813/840 raw
positions and all 808 non-relocation bytes. Zero raw-equal, two qualified,
zero unmatched among these two. One canonical 840-byte rust-alloc window
at 0x5b71f70, zero first-party bytes. No additional credit for the twin,
callers, helpers or unwind metadata.

[census.json](census.json) retains the eight four-byte PLT32 or GOTPCREL
fields with addend -4, unmodified object body hash, native hashes and
raw differences. Both targets have the same destinations, including
two calls to tree next, reserve at 0x5963a10, three allocator slots
and the unwind import. The verifier checks each operand and follows
the slots and PLT. It compares CIE, CFI, range, LSDA and types through
tools/unwind_compare_115.py, which separates address fields from the
programs. The personality symbol corresponds to the registered
rust_eh_personality at 0x5cad7b0. The LSDA protects offsets [528,682)
with cleanup at +802. There is no vtable edge in either collector.

An opcode change fails the byte check. Each of eight displacement changes
passes masking and fails binding. A changed LSDA landing pad fails the
unwind check. In an earlier probe, mapping directly to *k instead of
using copied() still produced 840 bytes but reserved 0xb8 stack bytes
instead of 0x98 and moved the first allocation operands from +0xf1
and +0xff to +0xf4 and +0x102. Neither the adaptor nor the ThinLTO
import limit is uniquely established by the match.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, rustc 1.95.0, LLVM 22.1.2.
From the repository root, fetch locked dependencies only on a cold cache.
The verifier uses the existing maintenance probe for tikv-jemallocator
0.6.0 and compiles the independent Rust probe without running it.

```sh
d=research/work-items/RE-009-abci-replay-digest-keys
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-abci-maintenance-identity/probe/Cargo.toml
python3 -B "$d/verify_keys.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) retains the tool invocations and results.
Use --write only to regenerate the packet. Registration uses
`bash "$d/register.sh"` then `make catalogue`. The repository census
registrar checks overlaps in a staging copy and only the new dependency
row goes to dep-rust-alloc-02.json.

## Limits

The 1,491-byte replay recorders and 651-byte lookups remain open.
With the earlier transition model the ABCI recorder matched length
but loaded the limits pointer early and used different registers.
A lookup probe with 16 codegen units and ThinLTO import limit 50
outlined both tree searches (504 bytes). Limit 60 inlined both (779).
Next isolate the outer search while retaining the inner tree scan.
No claim about linked addresses, complete helper identity, tracker
behavior on live input or any full ABCI gate.
