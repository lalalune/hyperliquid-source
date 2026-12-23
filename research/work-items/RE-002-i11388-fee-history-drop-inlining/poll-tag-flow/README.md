# RE-002 #11388 · Can the fee-history poll feed tag 3 to nested cleanup?

evm-rpc / reth-rpc-eth-types, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT static analysis on e7924e187995d857bc5536dae89abeeb8346e32c.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and work/ present, run

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/poll-tag-flow
python3 "$d/replay.py" >work/check11388
cmp work/check11388 "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The sibling error-dispatch replay authenticates both FDEs, LSDA sites,
the drop table and call arguments. [Raw log](offline.log) records ELF VAs.
Previously the selector alone admitted 3 and 15. This check enumerates
predecessors across all 8,013 bytes at 0x2a1fd20, including fallthrough
after calls and all direct branches. Three indirect jumps load signed
deltas relative to 0x601410, 0x601420 and 0x601430. For each we check
the direct path from byte load through dispatch and include every
instruction-aligned destination from all 256 byte values, even beyond
the apparent four states. This assumes normal table entry, valid
instruction boundaries and ordinary calls and returns. Landing pads
are checked separately against the interiors of both chains.

* 0x2a1fea4 and 0x2a1feef converge at 0x2a1fef2. The word compared
  with 3 at 0x2a1fee5 is overwritten at its low byte by 9. Only the
  nonzero wrapping increment at 0x2a1fefd takes the edge to 0x2a200b4.
  The call at 0x2a200bc therefore selects the pop/return arm 0x29ef352.
* All three edges into 0x2a210d0 construct a three-word row and write
  37 at 0x2a210fb. Zero capacity bypasses the second drop. Otherwise
  the call via 0x64df4a0 receives [rsp+16], capacity shifted left
  five and zero. The subsequent equality check skips 0x2a21138 if
  the tag remains 37. No branch enters between store and check or
  between check and drop.

## Implementation and comparison

Four added bypass edges, two changed stores and an inverted branch
are rejected. No masks, Rust changes or captured execution. This is
a call-site constraint, with no byte registration or gate requested.

## Results and limitations

Neither site supplies tag 3 under the assumption that releasing the
separate allocation preserves the live stack tag. The second site's
infeasibility depends on that assumption. The allocator body and
arbitrary aliases remain unresolved. These calls give no evidence
for accepting word 49 as a valid Rust discriminant. Next trace the
actual 0x2a21c70 return layout consumed at 0x2a1fed5.
