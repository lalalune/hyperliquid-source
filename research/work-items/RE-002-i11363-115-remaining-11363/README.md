# RE-002 #11363 | Foundation assertion and its panic location

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `3a2ab957b183a2955a8848616ff36a956d078d9c`. Independent MIT Rust probe.

## Observation

The [prior payload](../RE-001-i3906-dec24-crit-msg-payload/README.md)
matched the message, leaving relocation +1016 unchecked. Its compiled location
encodes length 107, line 137, column 13. The [edge analysis](../RE-001-node115-loc-edge-15448c5/README.md)
decoded the target location. The new comparison reproduces both operands and
the panic call from one assertion. Only the 61-byte message at ELF VA and
file offset `[0x465b3f,0x465b7c)` is proposed for coverage. At the pinned baseline, the source registry contains
217,896 data windows including 43 inline rows. None intersects the message.
The older generated catalogue contained only 217,708 windows. Replay reads
the source registry directly, allowing only the specific matching raw
message row if later registered. Its count line reports the current rows.
The path, location and caller already have coverage.

FDE `0x104facc` covers `[0x15444d0,0x154498b)`. At VA `0x15448be`
(file offset `0x15438be`), two RIP-relative LEAs supply RDI = message and
RDX = `0x63fc1e8`, followed by ESI = 61 and a call through `0x64df730`.
The emitted section is exactly 61 bytes with no internal relocations.
The Rust block at .text.check+21 matches all 25 bytes after applying
PC32 fields +3/+10 and GOTPCREL +21 with addend -4 at target coordinates.
No masks. The GOT entry resolves to the prior core panic destination.
The 24-byte Location matches raw including its zero pointer field.
Its object R_X86_64_64 names the path whose target RELATIVE addend is
`0x43fea4`. The initial check failed by expecting 20 stored bytes.
Both objects store 21 including NUL, with logical length 20.

## Replay

From repository root with the pinned data registry and materialized artifact,
Python 3.12.14, pyelftools 0.33 and rustc 1.95.0 with Linux target installed.
Tested on Darwin arm64. Only temporary files and object compilation, no linking or execution.

```sh
p=research/work-items/RE-002-i11363-115-remaining-11363
python3 -I -B "$p/replay.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

[Offline log](offline.log) contains prior and new raw results and build flags.
Two identical object hashes. Controls reject line 649, a truncated message,
a flipped first bit and a changed displacement addend, in order.

## Inference and limits

The assertion spelling accounts for the generated message. Padding places
the macro at the observed 648:13. The two-field model tests diagnostic
generation only. Original structure layout, full control flow, helper body,
unwind identity and final linker placement remain outside this comparison.
No registry or gate change. Next test the same source coordinates inside
the full payload harness and recheck all 33 relocations.
