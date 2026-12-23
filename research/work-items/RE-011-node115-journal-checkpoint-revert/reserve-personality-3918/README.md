# RE-011 #3918 · Which personality handles the reserve cleanup frames?

Base `a77f3934684f9a49c868d37a40f675554ea96506`.
HyperEVM (evm), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs. No target execution.

## Reproduce

Use both [locked offline Rust builds](../transient-insert-3918/README.md)
with rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33 and
Capstone 5.0.7. From the repository root run

```bash
q=research/work-items/RE-011-node115-journal-checkpoint-revert/reserve-personality-3918
python3 -B "$q/binding.py" work/i3918build work/i3918b >work/binding-3918.json
diff -u "$q/results.json" work/binding-3918.json
```

## Evidence and comparison

[Landing pads](../reserve-landing-pads-3918/) left FDE +4 unresolved.
Replaying the three routes from the Rust journal harness and subtracting
each unsigned displacement from its own field VA gives a single CIE.
[Offline records](results.json) retain the three references per image,
complete CIE, data cell and dynamic writer.

| Image | CIE | indirect cell | personality |
|---|---|---|---|
| #115 | 0x103d604 | 0x64efa28 | 0x5cad7b0 |
| Both builds | 0x24034 | 0xbc868 | 0x65990 |

The zPLR encoding 0x9b selects indirect signed PC-relative data.
28/32 raw CIE bytes agree, 32/32 after binding only +19..+22.
The cell matches 8/8 raw zero bytes. Its unique R_X86_64_RELATIVE
writer supplies the real image-relative value. The linked symbols are
DW.ref.rust_eh_personality and rust_eh_personality. The target FDE size
and body digest agree with foundation record node115-std-5cad7b0.

Both builds agree. Each image rejects three individual CIE redirects,
a shifted cell, changed writer type and personality entry +1.
This closes the reference path only. No new text or gate requested.
Review the shared CIE for overlap before data registration. The cell
zeros alone do not identify a function. Next compare the actual linked
personality operands against #115, including indirect imports.
