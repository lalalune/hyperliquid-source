# RE-002 · Resolve three Rust OpenSSL TypeId loads in node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [earlier OpenSSL proof](../RE-002-node115-openssl-error-link/)
placed the error tables and left three complete 14-byte FDEs open.
The [constant search](../RE-002-node115-openssl-typeid-survey/) still
stands. Neither OpenSSL TypeId value emitted by the Rust probe occurs
in the target's read-only data. The address of each original constant,
however, can be predicted from a different Error table elsewhere in the
image. The comparison covers instructions and alignment only. Both
original TypeId values and the original package metadata remain unresolved.

| FDE start | Source method section | Outside methods | Predicted destination |
| --- | ---: | ---: | --- |
| 0x5d00fa0 | 39 | 4 | 0x454c50 |
| 0x5d01470 | 39 | 4 | 0x454c50 |
| 0x5d01480 | 43 | 1 | 0x453010 |

## Independent placement

The [verifier](rebuild.py) clears all three measured bodies before
recovering the previously linked table sequence. The locked Rust
1.95.0 native-tls probe emits a 32-byte Display table followed by an
88-byte Error table. A relocation at offset 40 points back to the
Display table. Offset 56 names the TypeId method. The method contains
one R_X86_64_PC32 field at offset six with addend −4.

Scan the other dynamic relative relocations for a matching Display
destination, the same table layouts and identical drop pointers in
both tables. Require the correct back pointer, valid FDE starts at
the eight method and drop slots, and a full source-shaped TypeId
method. Exclude every table overlapping the original sequence.
All four ErrorStack witnesses agree. Only one other SSL Error method
qualifies, at 0x14c5b00. The shared Display identity is an inference
about the concrete type. This rule was developed on this image.

The [comparison](linked-comparison.json) records every witness, both
sets of data hashes and all 12 failing controls. The positive control
uses 11 external std::io::Error witnesses to place two previously
matched methods, also verifying the compiler's own constant at
0x451540. Those methods receive no further credit.

Apply S + A − P to the probe sections. Each output must equal all 14
bytes over its authenticated FDE. Shifts of ±16 and substitution of each
other group's constant address must independently fail. No mask, copied
target operand, or original TypeId data contributes to the output.
The [42 bytes](linked-code.bin) are the only new method credit.

GNU as and rust-lld supply the six alignment bytes. Joining with both
[earlier intervals](../RE-002-node115-openssl-io-link/) gives
[3,536 continuous bytes](linked-text.bin) from 0x5d006c0 up to 0x5d01490.
The [next interval](../RE-002-node115-openssl-drop-link/) starts at the
same exclusive end. No coverage is added twice.

## Offline replay

Use the [locked compile step](../RE-002-node115-openssl-error-link/README.md#reproduction)
and its Rust 1.95.0, GNU binutils, OpenSSL headers, licensed probe and
pyelftools inputs. Keep CARGO_TARGET_DIR set to the same absolute target
directory. The [offline log](offline.log) records both replays. No
captured program or probe was executed.

```sh
p=research/work-items/RE-002-node115-openssl-typeid-link
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
