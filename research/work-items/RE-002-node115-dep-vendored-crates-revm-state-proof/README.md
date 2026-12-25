# RE-002 #3929 • revm-state transaction ID in node #115

Linux AMD64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence only. No new registerable full FDE or gate change.

## Observations

The vendor inventory's sole file and build-provenance's unversioned
directory at 0x44ac02 agree with the ELF. The absolute filename starts
29 bytes earlier at 0x44abe5. Three R_X86_64_RELATIVE addends point there.
Each storage site contains a 59-byte filename length followed by 60:21.
A focused search for RIP-relative LEAs to these records yielded the
following six local control-flow paths. Addresses are ELF VAs.

| FDE | Load | Storage | Zero branch destination | Location |
|---|---|---|---|---|
| 2970360 | 29705cf | r13+120 | 29706f1 | 6440eb0 |
| 2973130 | 2973371 | rbx+120 | 29733ee | 6440eb0 |
| 4322450 | 43226cf | r13+120 | 43227f1 | 6485870 |
| 4324d60 | 4324fa1 | rbx+120 | 432501e | 6485870 |
| 54647c0 | 546826f | rbx+390 | 5468681 | 64a88e0 |
| 547e630 | 547ee53 | rsp+a00 | 547f783 | 64a88e0 |

The verifier reads each actual pcrel/sdata4 FDE and checks its range
against the index. It decodes from entry and follows the local JE target
and fallthrough. All six load a dword, decrement EAX and store it back
only on the nonzero edge. The zero edge bypasses that store and passes
RDI pointing to the 23 bytes of `transaction id overflow`, ESI=47
(2 × 23 + 1), and RDX pointing to the location. GOT 0x64df6b8 resolves
to 0x1680e80, matching the 44-byte body hash of catalogue
`node115-std-1680e80` (panic_fmt). Its outgoing GOT edge resolves to
0x5c826c0, catalogued as rust_begin_unwind.

Separately, replaying the three wave4 census source bodies against the
ELF gives 1,696 raw equal bytes of 1,766 and zero differences outside
the existing 88 relocation bytes. Both TransientStorage::get_value
copies load through GOT 0x64dfa78 to the same BSS address 0x64ffe90.
The runtime value and initialization remain unknown. The 768-byte
Account conversion retains its prior 80-byte relocation mask. This
check uses the existing rebuild, without independently resolving those
20 operands or rebuilding the full wave.

## Public source comparison and limits

The ELF .comment includes rustc 1.95.0 (59807616e) and LLD 22.1.2.
The wave4 w_revm41 lock supplies comparison inputs revm-state 41.0.0
(MIT) and nonmax 0.5.5 (MIT OR Apache-2.0). The verifier checks both
archive hashes, compiles nonmax and isolates revm-state src/lib.rs
line 20 and lines 24–63 with their original line numbers, adding a
one-call wrapper. Rustc uses -O without optional features. The emitted
object independently supplies the panic symbol, literal, line and column.
Its filename is probe.rs, unlike the target's absolute path.

NonMaxU32 stores the complement. Thus logical zero advances from raw
0xffffffff to 0xfffffffe, while logical 0xfffffffe has raw value 1
and branches before storing zero. This explains the observed decrement
as TransactionId::increment. Raw zero is outside the source invariant.
The wrapper uses [rdi] and a short branch. Only its 25-byte cold sequence
after the push is compared bytewise. Each copy agrees in 13 raw bytes.
Applying PC32 at offsets 3 and 10 and GOTPCREL at 21 (each S−4−P,
using the checked literal, location and GOT addresses) yields 25/25
in each copy. No other bytes are adjusted. This is conditional on
target placement and filename substitution at the data reference.

These are inline candidates for the coordinator. No complete caller,
entry reachability through indirect dispatch, journal type layout,
unique release, local edits elsewhere, private caller semantics,
original feature graph or build flags are established. No fork-specific
difference was needed for this fragment. The six sites are a bounded
set, without a claim of exhaustive inlining coverage.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools
0.32, rustc +1.95.0. Run from repository root with the node FDE index.
The first replay needs no crate downloads.

Proof of change: Both runs reject an inverted branch opcode in the
first decoded caller and a redirected panic GOT binding in memory.

Runtime logs: [offline.log](offline.log) records the archive replay,
including all raw comparison offsets. No captured program was run.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-revm-state-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
# Optional preparation if these pinned public archives are absent
for pair in nonmax/0.5.5 revm-state/41.0.0; do
  name=${pair%/*}
  file=$name-${pair#*/}.crate
  curl -fsSL "https://static.crates.io/crates/$name/$file" -o "work/$file"
done
python3 "$p/verify.py" --archives work >work/state-replay.log
diff -u "$p/offline.log" work/state-replay.log
```
