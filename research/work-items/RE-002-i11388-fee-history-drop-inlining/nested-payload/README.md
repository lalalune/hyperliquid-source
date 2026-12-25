# RE-002 #11388 · Nested fee-history payload selection

evm-rpc / reth-rpc-eth-types, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT analysis and standalone Rust model on
`2cf2080ba744ff67215e650b34be837da79db7bc`.

## Reproduce

From repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e), run

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/nested-payload
python3 "$d/replay.py" >work/11388nested
cmp "$d/offline.log" work/11388nested
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The sibling error-dispatch replay establishes the poll xrefs and signed
table entries at ELF VA 0x600f64. It left both jumps to 0x29f1c10 open.
[Raw instructions and results](offline.log) include FDE 0x11672dc
covering [0x29f1c10,0x29f1cf2), plus both outer arms. No masks.

* Tag 15 passes object+16 directly. For tag 3 the unsigned subtract
  and conditional move at 0x29ef388 select 11 for words below 38,
  otherwise word minus 38. Only 11 passes object+16. Thus 0..37 and
  49 reach the helper, 38..48 and 50 return, and 51 up takes the
  outer dynamic path. In particular 49 reaches inner dynamic cleanup.
* The helper compares a full word to 36 before testing 0x1fff3fffff.
  Only 22 and 23 have clear bits in range. For 22 a nonzero field
  at object+24 leads to a tail callback through field+32, arguments
  object+48, [object+32], [object+40]. For 23 only a signed positive
  field reaches slot 0x64df4a0 with [object+32], field, zero.
  Release and dynamic cleanup are inferred roles. No variant names assumed.

## Implementation and comparison

The std-only model builds twice with rustc --edition=2021 -O, producing
identical executables. Only the model runs. Static instruction projection
tracks the selected registers and flags to the first dynamic block,
external tail or return, ignoring stack saves. The log lists outer tag,
inner word, then outcomes for field 0, 1, signed max, sign bit and u64 max.
The field doubles as an abstract pointer token for callback cases.
These are machine branch probes without a Rust validity claim.
All 550 outcomes agree. Mutating the subtraction threshold, bit 22 or
sign branch independently breaks agreement.

## Results and limitations

This resolves the nested selector for both arms. No target byte identity,
gate or registration requested. Dynamic destructor behavior and the
8,013-byte poll remain open. Next compare dynamic release arguments on
normal and exceptional exits. Base make verify failed on the unrelated
src/node115-agent-erase-state/nonce.rs packet digest.
