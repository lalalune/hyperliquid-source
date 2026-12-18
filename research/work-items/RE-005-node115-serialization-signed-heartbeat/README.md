# RE-005 #3929 serialization, signed heartbeat at 0x2706b60

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against 9f757598e4 with the lane's signed-rows packet.
Can the complete tag 5 reader reproduce the distinct timestamp failure
edges after the [earlier 1,178-byte build](../RE-005-node115-serialization-signed-rows/)?

## Evidence

The call at ELF VA 0x2b6b2d1 in [Msg](../RE-005-node115-serialization-msg/)
reaches 0x2706b60. The indexed FDE at 0xd46f8c covers
[0x2706b60, 0x2706f91). [Records](records.json) give the disassembly,
field coordinates and symbolic paths. No captured code runs.

| Call VA | Target VA | Inferred role | Success offset | Bytes |
| --- | --- | --- | ---: | ---: |
| 0x2706b7c | 0x2cd7830 | signature | 168 | 65 |
| 0x2706c14 | 0x2cd7d20 | address | 144 | 20 |
| 0x2706c5e | 0x2cd7ac0 | first u64 | 120 | 8 |
| 0x2706c85 | 0x2cd79c0 | u32 | 164 | 4 |
| 0x2706cf2 | 0x2935ae0 | signed timestamp | 128 | 8 |
| 0x2706d19 | 0x2cd7ac0 | second u64 | 136 | 8 |
| 0x2706d3c | 0x232b210 | optional snapshot | 0 | 120 |

Offsets are decimal bytes in the result. Failure sets its first word
to 3. Helper failures propagate 32 bytes to +8, potentially including
inactive storage. The inline meter at 0x2706c9b charges 8 only when
enabled. A count above u64::MAX - 8 fails before the store. An
over-limit sum fails after the store. Both write error tag 2 at +8
and skip the signed scalar call. For that call the reader is decoder+16
and edx is zero. The [path checker](../RE-005-node115-serialization-signed-rows/flow.py)
checks success, each first failure and three metered cases in both
instruction streams using opaque helper result labels.

## Implementation and comparison

[heartbeat.rs](heartbeat.rs) groups the timestamp and next integer,
with [i64 decoding](signed.rs) in the separate fork rlib. Taking the
signed reader's address preserves the endian argument. Without it the
parent is 1,071 bytes. These are compiler observations. Original source
types and names remain inferred. The unlinked [body](bodies.bin) has
1,051/1,073 raw bytes equal, 1,045/1,045 outside seven four-byte PLT32
fields with addend -4. All destinations checked, including both u64 calls.
Only one same-size indexed FDE qualifies. The zR CIE and 63 CFA bytes
match. No LSDA, indirect call, vtable or data reference in this parent.

Five distinct direct callees qualify in the same objects. The option
reader refers to the 0x5eb0c5 type name and 0x451270 range, both compared
bytewise. Its nested snapshot decoder is an ABI boundary here. See
[0x2702800](../RE-005-node115-serialization-heartbeat-snapshot/).
The 359-byte signed reader misses the 357-byte target. The replay checks
the separate [upstream probe](../RE-005-node115-serialization-upstream-seq-varint/)
against this target and its three references, without crediting a second
copy. See signed-rows for helper tables, GOT and panic location differences.
No new helper credit, linked placement, original graph, signature validation,
live behavior or gate change. Next compare these payloads in the dispatch
build together.

## Reproduce

From repository root on Linux x86-64 with Python 3, pyelftools, Capstone
and rustc 1.95.0, run the commands below. [rebuild.py](rebuild.py) uses
the signed-rows MIT fork builder and its vendored bincode inputs, edition
2021, optimization level 3, overflow checks, v0 symbols, one bitcode rlib
CGU and 16 ThinLTO consumer CGUs. No Cargo graph or link step.

```sh
p=research/work-items/RE-005-node115-serialization-signed-heartbeat
python3 -B "$p/rebuild.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_signed_heartbeat_115
# For registration
python3 -B "$p/rebuild.py" --register
make catalogue
make verify catalogue-check
```

[Offline log](offline.log) records two builds, 1,073 single-bit changes,
truncation and CIE and CFA mutations. Charging four bytes retains the
extent and all seven calls but changes offsets 330 and 340. The path
checker also rejects the altered overflow comparison.
