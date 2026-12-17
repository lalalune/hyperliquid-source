# RE-012: seven further copies of the net_utils channel sender drop (#115)

Target: hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

RE-012-node115-channel-forwarder-workers rebuilt the one-pointer-item channel sender drop at
0x2dd8a20 (270 B) from committed source and registered only that address (record 4). Its
records.json lists seven more FDEs with the same code (equal_fdes). This packet registers those
seven copies against the same build bytes. It makes no new source and no new build.

| copy | bytes | raw-equal | relocation-qualified |
|---|---:|---:|---|
| 0x1c54130 | 270 | 238 | yes |
| 0x22fa5f0 | 270 | 239 | yes |
| 0x2428dc0 | 270 | 239 | yes |
| 0x24aa600 | 270 | 239 | yes |
| 0x26a8640 | 270 | 239 | yes |
| 0x2775670 | 270 | 239 | yes |
| 0x2a94a40 | 270 | 239 | yes |

Total 1,890 B, all relocation-qualified with the relocation list of canonical record 4, which
comes from the canonical build's own object-file relocations.

## Twin rule (quality bar h)

check.py requires, for each copy:

- every rel32 branch leaving the function and every rip-relative referent equal, in order, to
  those of 0x2dd8a20 (the call 0x2ccf910, the GOT slots 0x64e4ca0/0x64e4ca8 and
  0x64df4c0, and _Unwind_Resume 0x63f0a50). No exceptions were needed;
- an LSDA call-site table equal to that of 0x2dd8a20;
- bytes equal to the canonical build bytes outside the relocation fields (byte_progress.compare).

The copies have no strings or jump tables. Identical referents mean the copies are the same
monomorphic drop that the linker did not fold, so they reuse the canonical source.

## Reproduce

    python3 -B research/work-items/RE-012-node115-channel-sender-drop-twins/check.py
    python3 -B -m unittest tests/test_transport_channel_sender_drop_twins_115.py

check.py reads the canonical rebuilt.bin and records.json and the node artifact. It rewrites
nothing unless given --write.

## What this does not show

Which call site uses which copy, and why the copies were not folded, are not established. The
labels say second copy and nothing more.

License: MIT.
