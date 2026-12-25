# RE-001 #17906 · Which result survives a failed second WireQty conversion?

Assets and action-wire, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference main dcb5f0a4a4d029cb359c73274b79a880b30a5130.
The sibling unwind-routing packet studied the converter itself. This
extends it to incoming direct calls and checks ownership at each pad.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 (x86-64 detail),
pyelftools 0.33 and rustc 1.95.0 (59807616e). Offline, no target execution.

```bash
d=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-caller-unwind
python3 -B -m unittest discover -s tests -p 'test*wire*qty*.py' -v
python3 -B "$d/callers.py" > work/caller-routes.txt
diff -u "$d/routes.txt" work/caller-routes.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Test results and offline logs are in tests.txt (31 passed, including
the normal-form shift counterfactuals) and routes.txt. The historical
shift error did not reproduce. A redundant narrower run hit a 40 s
shell deadline. No workflow fix or hosted result is inferred.

Scan all .text E8/E9 rel32 candidates targeting ELF VA 0x41c57f0
(extent through 0x41c5b83 exclusive per parent). Decode actual FDE
starts and lengths, require full linear instruction coverage and an
instruction at every site. Each caller row gives VA, FDE VA, byte
length, body SHA-256, LSDA VA and raw header plus call-site table.
Site rows give call VA, bytes, half-open protected interval and pad.
All 68 are calls. All 28 single calls and 20 first calls have zero
pad. All 20 second calls have action zero and a nonzero cleanup pad.

At 0x2892421 and 0x2892431 the RDI destinations are rsp+8 and
rsp+128. Only [0x2892426,0x2892436) routes to 0x2892698. The pad
tests [rsp+8], skips the release if zero, otherwise passes [rsp+16],
[rsp+8] and zero through slot 0x64df4a0 (RELATIVE to 0x635de30).
Across all pairs the two 24-byte destinations are disjoint and the
cleanup loads the first destination and its next word. Capacity and
pointer are inferred from the String layout and sibling sized-cleanup
comparison. Moving the load by XOR 8 fails all 20 bindings, as does
shifting the second call one byte past its permitted end.

## Implementation and limitations

Static cross-reference proof only. No masking, new Rust build claim,
registration or gate. Linear decode does not prove dynamic reachability.
Indirect callers, actual exceptional execution, complete personality
behavior and whole-ELF identity remain open. Next bind paired calls to
the Rust serializer relocation symbols and follow the resume edge.
