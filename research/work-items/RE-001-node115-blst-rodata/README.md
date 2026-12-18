# RE-001 #3929 · BLST C and assembly constant blocks

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, native-libraries. Discovery base f8fdf917c3. Which compiled
blocks supply the constants read by the registered BLST functions?

## Observations

The [server.c source link](../RE-002-node115-blst-server-link/README.md)
and [portable assembly](../RE-002-node115-blst-portable-link/README.md)
identify the layout. The [replay](replay.py) reproduces both of the server
packet's outputs and re-links the clean objects at the recovered VAs.
[Compiled bytes](compiled.bin) concatenate the two complete outputs.

| Input | .rodata extent | Bytes | Registered consumers | RIP references |
| --- | --- | ---: | ---: | ---: |
| server.c | [0x954e00, 0x956d50) | 8016 | 91 | 186 |
| assembly.S | [0x956d80, 0x956eea) | 362 | 3 | 4 |

These VAs equal file offsets. There are 45 sized C symbols covering
7,784 distinct bytes. The comparison includes the other 232 bytes in
the linked C output and excludes all 48 bytes between the outputs.
For example the first 192-byte symbol, infinity.0, has a LEA at
0x5d18cbc inside the registered function at 0x5d18c70. The assembly
LEAs at 0x5d20162 and 0x5d21604 both reach the start of the second
block. Each complete block is counted once without masks.

The [records](records.json) give the symbol extents and each registered
FDE start, instruction VA, raw encoding and effective VA. The rebuilt
function bytes must agree with both registered hashes. GNU objdump and
Capstone agree on all 190 effective addresses. One decoder detail matters.
For the MOVDQA at 0x5d215e0, Capstone 5.0.7 reports disp_size 2. Reading the
four encoded bytes 98 58 c3 fa at its displacement offset as signed little
endian gives -87861096. Adding the next instruction address 0x5d215e8
gives 0x956e80. Require the encoded displacement, Capstone displacement
and GNU destination to agree for every operand.

Each block fails one-byte shifts in both directions. Mutating one bit in
the first, middle and last byte separately produces only the expected
mismatch. The underlying server replay moves the C block by -32 bytes
and finds 203 C code mismatches. The [log](offline.log) records the two
data hashes. No additional text, relocation or unwind credit.

## Reproduce

From the repository root with the locked blst 0.3.17 archive cached,
GCC 13.3.0 on Ubuntu x86-64, rust-lld from rustc 1.95.0, GNU binutils
2.42, Python 3.12.3, pyelftools and Capstone 5.0.7. The [Apache
license](../RE-002-node115-blst-server-link/LICENSE-Apache-2.0)
covers the BLST material. No execution of the node or linked images.

```sh
p=research/work-items/RE-001-node115-blst-rodata
lld="$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
python3 -B "$p/replay.py" ~/.cargo/registry/cache/*/blst-0.3.17.crate \
  --cc "$(command -v gcc)" --lld "$lld" >work/blst-data.log
cmp "$p/offline.log" work/blst-data.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

Registration uses --register and make catalogue. The original build,
inter-block alignment owner and whole-node identity remain unproven.
