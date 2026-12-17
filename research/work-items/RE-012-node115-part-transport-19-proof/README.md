# RE-012 #3911 · First collision in the transport lock report

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and catalogue base `b7afab26968638c5f50e58fd5f8796fe725a398a`.
All coordinates are ELF virtual addresses. Only this packet changes.

The [earlier study](../RE-012-node115-lock-report-collisions/README.md)
reported 476 versus 450 bytes for an opaque payload. How far does the actual
`src/net-utils/src/rw_lock.rs` implementation match through its first duplicate?

## Observations

[Offline output](offline.log) includes complete raw bodies, relocations and selected
Capstone x86-64 disassembly. The verifier checks the two indexed FDEs directly
against .eh_frame and their CIE encodings. Caller 0x476be20 passes rsp+8 at
0x476be78, calls 0x477c6b0 at 0x476be7d, then loads the length and compares
it with 64. The 450-byte callee has 118 reachable instructions and two padding
NOPs following direct branches and call fallthroughs. The return ends at 0x477c872.

The verifier extracts WriterDelay and collapse_report_runs verbatim, adds an
export attribute for isolation and builds unlinked objects with rustc 1.95.0
`--edition=2024 -O --crate-type=lib --emit=obj`. The ordinary build still has
476 bytes and passes alignment 1 to Rust deallocation. It already matches
[0x477c71c,0x477c77d) through the last payload store except for bcmp disp32.
The second build adds a compile-only GlobalAlloc adapter using log2 alignment
flags for sized release. Its 473 bytes include the observed zero in edx.

* Coordinator candidate [0x477c71c,0x477c78d), object offset 0x6c,
  113 bytes. 105 literal bytes agree. The only exceptions are RIP-relative
  disp32 at object offsets 0x89 and 0xd9. Object GOTPCREL addends are -4.
  Target slots 0x64df9f8 and 0x64df4a0 resolve to imported bcmp and local
  0x635de30 respectively. No catalogue window overlapped this FDE on the base.
* Including setup, the 221-byte prefix also requires comparing rel32 at
  offsets 0x21 and 0x68 by destination. Both exit to the identical final
  15 bytes in each build. Ten prefix bytes differ literally. No other masks.
  The 113-byte range is a subset. No full FDE match.
* Independent in-memory flips corrupt the short-input exit displacement,
  both call displacements and the 0x477c769 store displacement (-72 to -71).
  All four are rejected after the original digest check.

## Interpretation and limits

Equal lengths plus equal bytes select the incoming string and all three
payload words. A nonzero displaced capacity triggers sized release. The
local helper tests rsi against 4096 and edx against zero. Its identification
as sdallocx-like is inferred. The adapter models that call boundary only.
No allocator implementation, symbol identity or runtime ownership proof.

The 214-byte target middle starting at 0x477c78d remains unmatched against
237 bytes starting at object offset 0xdd. The retained index uses r12 versus
rdx. Next compare the second swap's length reloads and spills. Exploratory
opt-level 2 (489 bytes), thin LTO library (489), new GVN (412) and no_std
fat LTO staticlib (465) also missed the extent. No whole-crate identity,
execution of captured code, new registry entry or gate credit.

## Evidence

Change types: non-ui

Test results: [14 default-feature lock tests](tests.log) passed on the base.
The crate uses std locks by default, local Cadence and node115-base time
support. The isolated Vec/String operation needs only std. Optional profiled-lock
(parking_lot 0.12.3, rand 0.8.5, Tokio 1.53.1) was outside this run.
Doctor reported analysis ready and exact rebuild unavailable. Base verify passed.

Proof of change: Replay from the repository root with the versions in offline.log.
Only the ordinary crate tests execute Rust. Neither probe is linked.

~~~sh
make doctor
make verify
p=research/work-items/RE-012-node115-part-transport-19-proof
mkdir -p work
python3 "$p/verify.py" > work/19replay
diff -u "$p/offline.log" work/19replay
cargo +1.95.0 test -j2 --locked --offline --manifest-path src/net-utils/Cargo.toml --lib rw_lock:: -- --test-threads=1 > work/19serial
sed '/^$/d' work/19serial
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Test times may vary. The seed catalogue supplies no inferred addresses.
The FDE index and prior study guided selection only.
