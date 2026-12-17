# Resolve the engine forwarded by the owned Base64 string constructor

RE-002, node #115 Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. The [existing engine-choice packet](../RE-002-node115-base64-engine-choice/README.md) proves the engine for a separate direct caller. It identifies two identical engine objects but leaves the indirect encoder call at 0x43035e4 unresolved because its containing function forwards a parameter.

All three selected callers put 0x7bd3aa into RCX before calling the wrapper at 0x4303530. The wrapper takes the padding flag from that object's first byte. It preserves RCX across allocation, moves the engine to RDI and calls the known encoder through 0x64e1938. The complete object matches the prior independently compiled STANDARD/PAD control. These three paths therefore use the standard alphabet and include equals padding. No assumption about the payload type is needed.

On successful allocation, let `q, r = divmod(input_length, 3)`. The multiply-high reciprocal and shift compute q; subtraction yields r. For r=0 the buffer is 4q bytes. With padding on, either nonzero remainder reserves four extra bytes. With padding off, r=1 reserves two extra bytes and r=2 reserves three. The inner encoder returns the number of alphabet characters. For each remaining byte the wrapper stores 0x3d. In the nonzero remainder loop, it stops when the iteration count XOR r equals 3, so r=1 writes two equals bytes and r=2 writes one. The empty input follows the no-allocation path. The wrapper validates the whole output as UTF-8 and returns the buffer pointer plus equal length and capacity on success. The alternate unpadded branch is an instruction-level observation, not an additional identified caller.

From the repository root, use Python with Capstone 5.0.7 and the pinned target:

```sh
python3 -B research/work-items/RE-002-node115-base64-owned-string/verify.py
```

The verifier binds each RIP-relative operand, the encoder, the UTF-8 checker and the engine object, compares a model of the normal buffer/tail against Python's Base64 codec, and rejects alternate padding/alphabet controls. To check the library source independently, obtain the published base64 0.20.0 source archive (SHA-256 `0ea22880d78093b0cbe17c89f64a7d457941e65759157ec6cb31a31d652b05e5`), then run:

```sh
python3 -B research/work-items/RE-002-node115-base64-owned-string/compare_source.py /path/to/base64-0.20.0.crate
```

This builds and runs only the public reference library on the host. [Offline output](offline-log.txt) records the comparison. The proof covers successful owned-string construction at the selected calls. It does not establish the allocation-failure behavior, the complete call graph or the historical dependency lockfile.
