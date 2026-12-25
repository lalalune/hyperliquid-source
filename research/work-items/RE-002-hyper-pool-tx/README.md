# RE-002 #3929 #11387 · Hyper PoolTx and two sender cleanup paths

Foundation allocation, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a44190eb13. Does the TLS client produce a PoolTx drop with all
fixed bytes and the right cleanup destinations at both partial windows?

## Evidence

The call at ELF VA 0x22fd967 (caller 0x22fd8d0) reaches
0x2311d60..0x2311f50. The call at 0x24b6507 (caller 0x24b6470)
reaches 0x24b6150..0x24b6340. These are disjoint complete FDEs of
496 bytes each. They share a single compiled source body. Of 14
PC-relative or GOT references, only the fields at +397 and +420
resolve differently. Both lead to the local UnboundedSender cleanup
at 0x2306a70 for the first function and 0x24b1490 for the second.

| Rebuilt definition referenced by PoolTx | #115 destination | Raw | Fixed |
| --- | --- | ---: | ---: |
| Arc::drop_slow through 0x64dfde0 | 0x2e8a590 | 95/107 | 95/95 |
| Tokio list::Tx::find_block | 0x2ccfad0 | 418/434 | 418/418 |
| Arc::drop_slow through 0x64dfde8 | 0x2e8a390 | 146/164 | 144/144 |
| Local UnboundedSender drop | 0x2306a70 | 194/213 | 193/193 |
| Same object, second target | 0x24b1490 | 194/213 | 193/193 |

Only the sender definition from the referring object qualifies as the
local reference. The verifier selects it by section name and object
identity. It follows the other three definitions by their relocation
symbols. All four definitions match both their target CFI after
trailing zero padding and their LSDA where present. The remaining
panic and unwind sites resolve to 0x1680cab and 0x63f0a50. No helper
windows or caller bodies are added.

[Caller replay](parents.json) gives an independent limit on this result.
The two 170-byte PoolClient drops agree at 146/146 fixed bytes, with
148 and 146 raw matches respectively. The targets both have a normal
tail jump at +96 and a cleanup call at +151 to their 496-byte PoolTx.
The rebuilt callers instead reference a 283-byte ThinLTO clone of that
Rust symbol. The 496-byte definition has a different LLVM suffix.
This build therefore reproduces each body separately and leaves the
caller-to-callee link unresolved.

## Implementation and comparison

The [client driver](../RE-002-hyper-task-cells/driver.rs) uses the
[locked TLS graph](../RE-002-tls-shutdown-conversion/Cargo.lock),
including Hyper 0.14.16 with stream, hyper-tls 0.5.0 and Tokio 1.53.1.
Two independent rustc 1.95.0 release builds with overflow checks,
ThinLTO and seven driver codegen units emit identical records. Each
post-LTO PoolTx<Body> STT_FUNC compares at 442/496 raw and 440/440
fixed. The prior wave-2 candidates compare at 424/496 with 18 fixed
differences each. Two replacements add 36 raw-equal bytes across
992 aligned target bytes. Count each target once.

[records.json](records.json) contains the calls, measured FDEs, source
symbols, relocations and all mismatch offsets. [bodies.bin](bodies.bin)
stores the raw objects' function bodies at source_offset for source_length
bytes. Only four-byte object PLT32 and GOTPCREL fields are excluded.
Shifting the start, flipping any individual fixed byte and omitting
any one field all fail qualification. With 16 codegen units the same
symbol stem and Rust hash yield eight definitions from 15 to 218 bytes,
none of the required extent. All eight are retained as negatives.

## Reproduce

From the repository root using Linux x86-64, Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and an offline Cargo cache. No captured or built binary
is executed.

```sh
set -e
p=research/work-items/RE-002-hyper-pool-tx
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-002-tls-shutdown-conversion/build.sh
bash "$p/build.sh"
python3 "$p/pool.py" >work/hyper-pool-tx-115/replay
diff -u "$p/offline.log" work/hyper-pool-tx-115/replay
python3 "$p/parents.py"
python3 "$p/register.py"
```

[Offline log](offline.log). Shared body and direct callee evidence
support the PoolTx attribution. They leave the private changes,
original codegen partition, transitive cleanup, caller semantics
and final placement unresolved. No gate change. Next test whether a different
partition puts the 496-byte definition on both PoolClient edges.
