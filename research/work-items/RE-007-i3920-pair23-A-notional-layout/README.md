# RE-007 #3920 · Why does the third 455-byte notional fold differ?

Node #115 Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `979e2fa219541d989738686f494d3d5c00d0d557`. The Rust inputs and
original packet were unchanged at replay revision
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. MIT. Static ELF comparison.
Exchange, rust-core dependency. This resolves the 455-byte group listed
under DEX registry without adding first-party registry credit.

## Evidence

ELF VAs, complete half-open FDEs. The Location referenced at +394
resolves to `l1/src/dex_registry/clearinghouses.rs` line 11 column 29 via
0x648b990. The operation includes exchange-level order checks, price
selection and notional multiplication. The inlined DEX lookup explains
the registry attribution lead. The caller of the third body at 0x5b8b260
calls it twice, at 0x5b8b282 and 0x5b8b336.

| Start | Clearinghouse length | Called book lookup | DEX length in callee | Raw equal | Fixed equal |
|---|---|---|---|---|---|
| 0x294c250 | +0x7d0 | 0x276e000 | outside this check | 407/455 | 403/403 |
| 0x543f7c0 | +0x7d0 | 0x5b03ae0 | +0x3ad0 | 408/455 | 403/403 |
| 0x54413e0 | +0x1340 | 0x5b03a10 | +0x4640 | 408/455 | 403/403 |

At 0x544142f `49 3b 94 24 40 13 00 00` compares the DEX quotient with
[r12+0x1340]. The call at 0x5441455 reaches a 198-byte
[book lookup](../RE-007-i3920-dex-registry-upper-books/README.md)
whose instruction at 0x5b03a30 reads [rsi+0x4640]. Both lengths are
0xb70 above those in the second row. Forcing the other layout leaves
exactly offsets +83 and +84 different in each unmasked body. This
displacement is part of the instruction, outside every relocation.

## Implementation and comparison

[verify.py](verify.py) reuses the MIT
[perp fold probe](../RE-010-node115-perp-notional-fold/probe.rs)
and its object reader. It compiles the original Exchange prefix at 0x7c0
and repeats the Rust build with a 0x1330 prefix twice. The only other
source change is resolving the same L1Err module from the scratch directory.
Both large builds produce identical function bytes and relocation records.
The original Rust rebuild equals the previous 455-byte object verbatim.
Only 0x54413e0 is proposed in [candidate.json](candidate.json).

The verifier checks FDE starts and lengths against .eh_frame, the six
incoming calls and both length displacements. [comparison.json](comparison.json)
retains all three target bodies and raw differences, the third body's
13 four-byte ELF fields and destinations, and data bindings. The mask
uses eight PLT32, three PC32 and two GOTPCREL records. The bound check
rejects all 455 one-bit target mutations including operand changes.
No Rust bytes were replaced. Destinations are target observations.
The modeled book lookup and side reader only represent their call
boundaries. Two error destructors (0x44e0810 and 0x5630000) correspond
to one modeled function. Neither complete callee nor linked identity is
claimed. No gate change. Next establish the larger caller's concrete
request source and bind the error destructors independently.

## Reproduce

From the repository root on Darwin arm64, Python 3.12.14, pyelftools
0.33, Capstone 5.0.7, GNU ar 2.47.20260726, rustc 1.95.0 with the Linux
x86-64 standard library. Use the existing TSV from `make fde-index`.
The original flags are edition 2024, crate p, rlib, opt-level 3, checked
overflow, 16 codegen units and PIC. This replay sets the Linux target
explicitly. The inherited public functions emit private-interface
warnings for the shared crate-visible L1Err. No Linux executable runs.

```bash
set -euo pipefail
p=research/work-items/RE-007-i3920-pair23-A-notional-layout
d=$(mktemp -d work/fold3920.XXXXXX)
python3 -B "$p/verify.py" "$d/replay" | diff -u "$p/offline.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Initial generation used the same command with `--save` to write the
compiled [fold.bin](fold.bin), records and candidate, then saved stdout as
[offline.log](offline.log). The check above was repeated from a fresh directory.
