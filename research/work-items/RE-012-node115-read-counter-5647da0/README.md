# RE-012 #3927 | UTC conversion and read counter inside 0x5647da0

Node-runtime, Linux x86-64 artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b469267b51. MIT. Static partial comparison. No new window or gate.

## Evidence

The [replay loader](../RE-012-node115-replay-load-5a6d760/README.md)
calls this function at ELF VA 0x5a6d8fc. An E8 rel32 scan of .text found
only this site, confirmed by disassembling the caller from its FDE start.
No R_X86_64_RELATIVE addend in the image reader equals 0x5647da0.
This leaves tail jumps, computed references and other relocations open.
The unique overlapping FDE 0x13671a0 covers [0x5647da0, 0x56483fe).
[Instructions and raw bytes](comparison.json) cover all 1,630 bytes.

At 0x5647df1 the wrapper calls 0x4e45700 with a pointer to rsp+0xc0,
a pointer to a five-word argument block and edx=1. The block contains
two copies of the context pointer, the configuration and flag pointers
and the address of the label slice. The success path at 0x564825e
copies 88 bytes from rsp+0xc0 to the output. A byte compare-exchange
at context+0xb50 guards the intervening counter work.

The clock call at 0x5647e15 uses 0x64e0990, which relocates to
[Utc::now at 0x1629690](../RE-002-node115-utc-millis-seed/README.md).
After three loads the conversion starts at 0x5647e27 and ends after
the signed positive clamp at 0x5647ec6, exclusive. The machine code
divides the result by the word at +0xb58, selecting 32-bit division
if both operands fit. A strictly greater quotient replaces the word at
+0xb60. The update arm loads the 31-byte label
`slow_abci_engine_read_increment` at 0x92a7f5, calls 0x5c842e0 twice
around the zero store to +0xb68, then calls 0x5c84210. The metric path
uses 0x51eaff0 and slot 0x64e1010. Both paths converge at 0x564822f,
where inc and cmovne clamp an overflowing count to u64::MAX. Thus a
successful roll leaves a count of one. A clock rollback does not
move the stored bucket backwards on this path.

## Comparison and limits

[Build](build.sh) reuses the repository's locked chrono 0.4.41
millisecond probe and adds [a counter model](increment.rs). Two fresh
rustc 1.95.0 release builds, ThinLTO, overflow checks and one codegen
unit yield identical 283-byte increment symbols. From offset 36
through 195 exclusive, all 159 bytes match the node with zero masks.
The start follows three result loads in each function and the end
follows cmovg. [Replay](check.py) rejects every individual low-bit
flip, truncation, extension and a one-byte slide.

The division, gate and count interpretation follows the disassembly.
NonZeroU64 is an inference from the unguarded divide. The model omits
the lock, result and timing machinery. Its callback represents the
observation boundary. The optimizer folds the post-reset increment to
a constant and lays out the divide branches differently. 124 probe and
1,471 target bytes remain outside this comparison. No ABI, relocation,
vtable, data or unwind closure is claimed. Next recover the value drop
at 0x562a660 on the wrapper's unwind paths and the contract of 0x4e45700.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone,
pyelftools and the pinned Rust compiler. Only the locked fetch needs
network access if the crate cache is cold. No binary is executed.

```sh
p=research/work-items/RE-012-node115-read-counter-5647da0
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-utc-millis-seed/Cargo.toml
bash "$p/build.sh" work/count9a
bash "$p/build.sh" work/count9b
python3 -B "$p/check.py" --builds work/count9a work/count9b
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Add --write to the two-build command to regenerate the comparison.
See [offline output](offline.log).
