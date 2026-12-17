# RE-005 / #3929 · Decode the seven Msg arms at 0x2b6aea0

Serialization, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `68bbd634978151624b67891122271bb1e9c5c59e`.
Static comparison of the decoder called at ELF VA 0x27006cc. No gate change.

## Evidence

The [transport caller](../RE-012-node115-transport-consensus-decode/README.md)
used an opaque body for each valid tag. Can a typed decoder reproduce the
entire dispatch, including the mixed niche and explicit-tag error paths?
The input address is read at 0x2b6aec6, then a u32 at 0x2b6af16. For each,
a leading byte other than 18 propagates a DecodeError. At 0x2b6af30 the
unsigned comparison admits 0 through 6. Larger values reach 0x2b6b1f0,
forming variant 5 with the found value, three bytes at 0x606c77 (`Msg`) and
the range at 0x451c60. Errors set word zero to 0x8000000000000007.

[records.json](records.json) retains all instructions with bytes, the
20 text fields, the seven PC32 table relocations and original signed
displacements at 0x604ba4. For index i the compiler's entry points at
function start + addend − 4i, compared with table base + signed word i.
The jump at 0x2b6af48 selects the following paths. Names are layout inferences.

| Tag | Jump VA | Calls in order (hex) | Inferred payload bytes |
| --- | --- | --- | ---: |
| 0 | 0x2b6af4a | 232bd60 with 232b1b0, then allocator | 8 |
| 1 | 0x2b6b20c | 2e3c6c0 | 144 |
| 2 | 0x2b6b104 | 2cd7830 then 2cdc130 | 304 + 72 |
| 3 | 0x2b6b1b2 | 2cd7830 then 2e41660 | 96 + 72 |
| 4 | 0x2b6b06d | 2cd7830 then 2e41ae0 | 152 + 72 |
| 5 | 0x2b6b2c9 | 2706b60 | 240 |
| 6 | 0x2b6b30f | 2706fa0 | 128 |

The raw signature is read first on arms 2 through 4. The layout puts it
after the decoded record. Arm 2 carries the header vector capacity at +0.
Other successes use its high-bit niches. The shared store sequence at
0x2b6b8d7 places the sender at +376. Some paths write unused padding.
Tag 0 allocates 40 bytes, initializing two counters to one before the
three vector words. The landing at 0x2b6bacb conditionally releases the
buffer and resumes unwinding. This supports an Arc over a byte vector.

The 296-byte tag 6 stand-in in the transport probe is unnecessary here.
At 0x2b6b330 a zero byte selects success. From the result at rsp+64,
the code loads +8 through +135, ending with a qword at rsp+192 at
0x2b6b582. It forwards those 128 bytes to output +8 through +135.
This agrees with the [signed pair stores](../RE-005-node115-serialization-signed-rows/README.md)
including the final u32 at +128. It does not recover a source type name.

## Reproduce

Run from the repository root on Linux x86-64, Python 3.12, Capstone 5.0.7,
pyelftools 0.33, rustc +1.95.0. The MIT probe uses rustc directly with
the signed-rows fork builder, the jemalloc ABI shim and signed_wrap.
No Cargo dependencies or link step. [rebuild.py](rebuild.py) records the
exact commands, including opt-level 3, overflow checks, v0 names, one CGU
per rlib and ThinLTO with 16 CGUs for the object probe. Only compiler
outputs in temporary work/ directories are read. No captured execution.

```sh
p=research/work-items/RE-005-node115-serialization-msg
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest tests/test_serialization_msg_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For regeneration use `python3 -B "$p/rebuild.py" --write --controls --register`
and `make catalogue`. [offline.log](offline.log) retains the comparison
and negative controls. [bodies.bin](bodies.bin) is unlinked compiler output.

## Implementation and comparison

[Independent Rust probe](msg.rs), one formerly unregistered .eh_frame FDE
[0x2b6aea0, 0x2b6bae9). Two builds agree. 3,074/3,145 raw, 3,065/3,065
outside 20 disjoint four-byte fields (PC32, PLT32, GOTPCREL, addend −4).
All destinations checked. No placement. One qualifying FDE across all
same-size target frames. CIE, 63 bytes of CFA program and the 20-byte
LSDA at 0x2693c0 agree. The harness rejects every single low-bit flip
across the body, truncation, seven altered table addends, three unwind
mutations, swapped tags 5/6 and an incorrect maximum with identical text.
Using ? for the signature conversion gives 11 differences outside fields.
Explicit error propagation in the probe resolves all 11. This is a codegen
observation, not evidence of the original source spelling.

## Results and limitations

Four distinct helpers agree outside their fields (address, u32, byte,
signature). No helper or twin credit. The current [probe](msg.rs) compiles both signed payload
readers in the same build as the measured caller. The previous trial with
six external readers also matched the caller. Its two signed boundary
functions were six-byte forwarding stubs. In this build the symbol reached
for tag 5 is 987 vs 1,073 bytes, and tag 6 is 826 vs 1,086. Neither earns
a window. For each body the [byte provenance checker](../RE-005-node115-serialization-signed-rows/flow.py)
follows the exact seven or five call sites. It checks the success stores,
each failed field and the three additional metering paths for the signed
timestamp, 11 + 6 paths in both object and target. It labels helper
results without executing them. The shortened snapshot type name in this
probe does not reproduce the downstream option error literal.
The remaining four payload readers and the nested snapshot boundary
are ABI probes only. The byte-vector helper here is 251 vs 295 bytes,
see the [separate comparison](../RE-005-node115-serialization-vec-u8-decode-232bd60/README.md).
The GOT and unwind bindings do not establish allocator or runtime identity.
No vtable call in this extent. Type names, complete payload implementations,
cross-object placement, whole ELF and behavior remain open. Next resolve
the signed row decoders at 0x2706b60 and 0x2706fa0 in this caller context.
