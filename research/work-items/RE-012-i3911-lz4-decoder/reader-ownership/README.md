# RE-012 #3911 Who releases the frame after LZ4 decode?

Transport on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference 6b47bd2d31f1b59d374a9f5b9bafecde407dbd9b.

## Reproduce

From repository root with rustc 1.95.0 (59807616e), Python 3.12.3,
pyelftools 0.32 and Capstone 5.0.7. The independent Rust event model
uses only std. Only that model runs. Target analysis is static.

    r=research/work-items/RE-012-i3911-lz4-decoder/reader-ownership
    w=work/polls3911
    mkdir -p "$w"
    (cd "$r/../reader-call-sites" && sha256sum -c MANIFEST.sha256)
    rustc +1.95.0 -O "$r/model.rs" -o "$w/model"
    rustc +1.95.0 -O "$r/model.rs" -o "$w/model2"
    cmp "$w/model" "$w/model2"
    sha256sum "$w/model" "$w/model2"
    "$w/model" >"$w/events"
    "$w/model2" >"$w/events2"
    cmp "$w/events" "$w/events2"
    PYTHONPATH=work/lzproof/py python3 -B "$r/check.py" "$w/events" >"$w/trace"
    { sha256sum "$w/model" "$w/model2"; cat "$w/events" "$w/trace"; } >"$w/combined"
    cmp "$w/combined" "$r/offline.log"
    (cd "$r" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: [Call-site analysis](../reader-call-sites/README.md)
identified four pads. This replay follows each through the actual
branches, argument moves, releases, poison writes and resume. It also
follows normal returns from ELF VA 0x5ab57d5 and 0x2b79ace. Both
readers load capacity and pointer from the indirect result. The stack
bases differ (+0xc0 and +0x50). The high-bit-only sentinel forwards the
error pointer without recording. No meaning assigned to its third word.

| Exit | Release order for nonzero capacities | Future bytes +0x49, +0x48 |
|---|---|---|
| Decoder unwind | encoded | 0, 2 |
| Error return | encoded | 0, 1 |
| Recorder unwind | decoded then encoded | 0, 2 |
| Success | encoded if +0x49 set | 0, 1 |

Recorder arguments are stream+0x20, decoded length and encoded length.
Both cleanup paths pass zero flags to the release slot 0x64df4a0
and propagate the saved exception to 0x63f0a50. The listener preserves
it in r15 while the RPC reader uses r12 at resume.

Test results: [offline.log](offline.log) contains the two build hashes,
model output, reader hashes, VA paths, bytes and decoded operands.
16 fixtures per reader agree with static traces. A second pass adds
7 and 14 spare bytes to nonempty input and output capacities respectively.
Lengths stay unchanged for reporting and release sizes follow capacity.
Rerouting the recorder pad to decoder cleanup loses the output release.
Inverting the sentinel decision fails the result check in both readers.

## Limits

The model starts at decoder completion or unwind and assumes the saved
return slot and exception ABI. It abstracts the clock and floating point
calculation, returning allocator and recorder calls, and the epilogue
after the state store. Synthetic zero sizes, spare capacities and a
cleared flag exercise branches without claiming reachability on the wire.
Full reader bodies are rechecked with their original relocation policies.
No new compiled-text equality, shared link, registration or gate claimed.
Next verify the decoder's writes to all three result words on each exit.
