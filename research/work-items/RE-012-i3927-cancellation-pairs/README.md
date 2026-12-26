# RE-012 #3927 · Four cancellation targets in node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `63d8cee0cbced0a40911d79d80a7ddd26f2c033a`, component node-runtime.
ELF virtual addresses. All inputs were read offline. No captured code ran.

Four of the [twelve missing targets](../RE-012-node115-node-runtime-call-target-closure/targets.tsv)
have two repeated sizes. Can one source model per pair account for the instructions,
the dispatch and the unwind paths? The evidence supports trying two models. It
does not establish source identity, type arguments, callee equivalence or ownership.
All four functions remain unregistered.

| Complete FDE starts | Instructions each | Raw equal | Equal outside displacements | Differing referents by site |
| --- | ---: | ---: | ---: | ---: |
| 0x2aa59f0 and 0x2aa7750 | 263 | 1,090/1,206 | 1,006/1,006 | 4/50 |
| 0x2aa1170 and 0x2c8d400 | 203 | 937/1,042 | 878/878 | 26/41 |

## Dispatch and references

The first pair occurs in the two gossip connection polls at 0x2accee0 and
0x2ad0db0. Each reads a byte at +0x162. Values 1, 2 and 8 through 255 reach
the epilogue at +0xd0. For values 0 through 7 the signed table offsets at
0x60344c and 0x60349c resolve to the same eight local entries. State 7
passes +0x170 to [0x2ac07c0](../RE-012-i3927-two-await-drop/) at +0xc9.
At displacement offsets +0x3f, +0x1f6 and +0x3f7 the two copies use
different GOT cells. The first uses 0x64e7270 and the second 0x64e7200.
R_X86_64_RELATIVE binds them to 0x5a8c9f0 and 0x5a8ec60 respectively.
The first such call follows a conditional decrement at +0x30. Modeling the
two releases as one fixed callee would lose that distinction.

The second pair is called by the startup polls at 0x2af0660 and 0x2cbbbe0.
Zero at +0xab4 branches to +0x145. Value 3 falls through at +0x24.
Other byte values branch to +0x20e. Twenty-five call sites and one tail
jump change destinations. The jump at +0x151 selects 0x2a97d80 or
0x2c86020. The type and exact Rust suspension represented by each tag
remain unknown.

## Replay

[Pairs](pairs.json) records the two unmasked SHA-256 values, shared
unwind fields and direct incoming sites per pair. Caller entries contain
caller start, instruction offset and kind. Field entries contain offset
of the four-byte operand, kind and both resolved addresses. A slot entry
names the GOT cell. A table entry names its base. Cases are function-relative
offsets. The decoder covers direct rel32 references from complete .text FDEs.
It excludes indirect callers and functions absent from the unwind inventory.

[verify.py](verify.py) checks every decoded instruction boundary, every
incoming rel32 site, each pair's FDE extent, CIE, personality, CFA program,
LSDA and type references. The existing unwind reader compares the LSDA and
personality through their referents. Only displacement bytes for external
direct branches and RIP-relative memory operands are skipped in the fixed
comparison. Internal branch displacements and state offsets stay fixed.
A single-bit mutation at each of the 1,884 fixed positions fails comparison.
The retained [log](offline.log) gives counts and case offsets.

Run from the repository root with Python 3.14.10 and Capstone 5.0.7.

```sh
p=research/work-items/RE-012-i3927-cancellation-pairs
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
python3 -B tools/run_tests.py --only test_node_runtime_cancel_pairs_115.py
```
