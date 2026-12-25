# RE-002 #11388 · Fee-history dynamic cleanup on unwind

evm-rpc / reth-rpc-eth-types, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT standalone analysis on f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c.

## Reproduce

From root with work/ present, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0, run

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/dynamic-release
python3 "$d/replay.py" >work/i11388test
cmp work/i11388test "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Replays sibling nested-payload and error-dispatch first, including the
8,013-byte poll at ELF VA 0x2a1fd20 and its two cleanup xrefs.
The former stopped at dynamic dispatch. [Raw decode and traces](offline.log)
follow entries 0x29ef3a7 and 0x29ef428 in [0x29ef330,0x29ef4b4)
and 0x29f1c79 in [0x29f1c10,0x29f1cf2). The first payload starts at
+24, the others at +8. Each indirect drop uses the first table word
if nonzero. LSDA cleanup pads 0x29ef47d, 0x29ef47f and 0x29f1cbd
preserve the exception across conditional release before _Unwind_Resume.
Normal releases tail-jump. Both paths reach slot 0x64df4a0, relocated
to 0x635de30. Size zero skips release even on unwind.

## Implementation and comparison

Independent model.rs predicts the event sequence and release arguments.
The target computes EDX from trailing zeros of alignment when alignment
exceeds size or 16, otherwise zero. The interpreter reads the decoded
operands with synthetic memory, clobbers volatile registers on calls and
models a returning release. It assumes nonzero alignment and includes
out-of-layout integer probes such as 17 and maximum size solely to check
unsigned branch behavior. No captured execution, no masks. Two rustc
--edition=2021 -O builds agreed bytewise and in output. 297 cases per
entry matched (891 total). Mutating strict size comparison, alignment
threshold, release slot or resume target broke comparison.

## Results and limitations

This establishes call order and arguments under the stated callback
outcomes. Actual destructor identities, allocator internals, poll identity
and integration remain open. No window or gate requested. Next compare
compiled drop glue for the full nested frame.
