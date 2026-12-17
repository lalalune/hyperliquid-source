# RE-015 #3909 • MessagePack chain visitor ownership

Component constants, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `54c4f519809f9e7a1abfc5ca6f993586f4aeef36`. Previously rejection
ended at a borrowed spelling with a Display implementation. Independent
MIT Rust TaggedChain in src/node115-chain-name-codec now represents both
observed outcomes and keeps a rejection alive after the input is dropped.

## Reproduce

From root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0

```sh
p=research/work-items/RE-015-chain-codec-115/tagged-owned-error
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

check.sh records locked offline tests, formatting, Clippy and two identical
optimized probe builds. offline.log has input hashes, test output, raw bytes,
linked ELF VAs, FDEs, data, relocation records and comparison results.
Only source tests and probe run. No capture execution.

## Evidence

| Visitor | Nonempty helper | Custom sink FDE [start,end) |
|---|---|---|
| 0x14be010 | 0x14a1970 | 0x14a9620..0x14a96ba |
| 0x2690cd0 | 0x17fbba0 | 0x18be120..0x18be1ba |
| 0x4682610 | 0x2f7fef0 | 0x3046740..0x30467da |

The parent visitor-error-handoff packet stopped at these calls. Each helper
passes its aligned stack arguments at rsp+16 in rdx and the visitor output
in rdi. With low bit clear each sink calls through 0x64df6e8 (RELATIVE
0x141e3a0) into stack storage. At sink+0x63 the three words at +16, +0,
+8 transfer to output +24, +8, +16. The final c60306 stores byte 6.
Existing node115-ser-w14 registrations identify rmp-serde custom errors.

## Implementation and comparison

The offline visitor interpreter supplies success words and rejection arguments.
The packet traces the three returned words symbolically from the format call
and uses the prior linked-template interpretation for content. The optimized
probe compares the repr(u8) discriminant, field address, success tag or owned
UTF-8 bytes. The 32-byte Rust size covers the observed writes. The success
field begins at +1 and the error payload begins at +8. No padding reads.

## Results and limitations

10,050/10,050 comparisons agree including 12 successes. Each copy uses
valid UTF-8 from visitor_inputs plus NUL, accented text with newline and
backtick, and 65536 ASCII bytes. Flips to the first error discriminant,
offset and content independently fail. No masks or new window or gate.
Successful formatting assumed. No allocator identity, inner String ABI,
unwind, invalid UTF-8 reachability or other decoder variants claimed.
Next trace both JSON paths into the shared location parser.
