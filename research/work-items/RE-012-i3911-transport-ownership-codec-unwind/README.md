# RE-012 #3911: RPC codec unwind ownership

Component: transport. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Static observations and ownership interpretation; no implementation or identity
claim, no gate change. Authored files are confined to this new packet.

## Missing proof resolved

The previous frame-read and owned/timed-completion packets establish decode
and reporting. RE-017's replay-compressed-input proves successful ownership
transfer. RE-002's elf-poll-unwind records call-site exception edges but does
not trace the buffer ownership along their cleanup CFG. This packet joins those
edges to the actual release arguments and guards. It adds no matched bytes.
The transport inventory still labels the full poll an extent mismatch.
The seed catalogue has no inferred address seeds; all bounds below come from
actual FDE and instruction decoding, not a seed or nearby symbol.

## Evidence

All addresses are ELF VAs. The poll FDE is `[0x5ab4390,0x5ab5b4d)`;
.text file offsets in this artifact are VA minus 0x1000. LSDA at `0x3eea60`
uses its section's identity VA/file mapping. `observations.json` retains five
selected instruction ranges, three RELATIVE bindings, five call-site edges,
and the six acyclic cleanup paths. These are compact raw instructions and
bytes, not a whole-function dump. The checker reads the full FDE to establish
instruction boundaries but only emits the selected ownership evidence.

| Throwing call | LSDA half-open interval | Landing pad | Ownership consequence |
| --- | --- | --- | --- |
| Clock `0x5ab57b6` | `0x5ab57b1..0x5ab57bb` | `0x5ab59f3` | No decoded result yet |
| Decoder `0x5ab57d5` | `0x5ab57cd..0x5ab57db` | `0x5ab59ee` | Only wire cleanup |
| Clock `0x5ab58a9`, subtract `0x5ab58dc`, reporter `0x5ab594e` | `0x5ab58a4..0x5ab5954` | `0x5ab59f8` | Decoded cleanup precedes wire cleanup |

The slot at `0x64e7790` resolves to decoder `0x477f8c0`; reporting slot
`0x64e7798` resolves to `0x47855c0`. All four selected release calls resolve
through `0x64df4a0` to `0x635de30`. This establishes the common callee identity,
not its full allocator implementation or all its transitive calls.

Observed dataflow: decode receives a borrowed wire span from frame +0x68/+0x70.
Success holds capacity/base/length in R12/RBP/R14. At the post-result landing
pad, `test r12,r12` bypasses decoded release for zero capacity; otherwise
`0x5ab5a10` passes RBP/R12 in RDI/RSI and zero in EDX. Both arms then reach
`0x5ab5b28`, whose separate capacity test reads frame +0x60 and whose release
at `0x5ab5b37` passes frame +0x68/+0x60 and zero. Finally +0x49 is cleared,
+0x48 becomes 2, and the exception resumes at `0x63f0a50`.

Thus the post-result unwind has four static paths for the zero/nonzero
capacity pair: neither release, wire only, decoded only, decoded then wire.
The decoder-unwind pad has just two paths, wire zero/nonzero, and cannot reach
decoded release. This distinction would be lost by assigning all helper
failures to the same cleanup pad. Zero length is not the release guard:
capacity is. In particular, a successful empty decoded span may still own
allocated storage; the result's length is not consulted by this cleanup.

Normal completion provides the comparison: raw completion moves the wire
triple to the output and clears the live flag; decoded completion releases
wire storage only when both the live flag and capacity are nonzero. Returned
decode errors release nonzero wire capacity before clearing that flag. These
are instruction observations; Rust ownership terminology is an interpretation
consistent with the existing result-layout evidence, not recovered source.

## Reproduce

From repository root, with the hydrated artifact and installed Python,
Capstone and pyelftools:

```sh
p=research/work-items/RE-012-i3911-transport-ownership-codec-unwind
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--record` regenerates only this packet's observations. Normal replay compares
freshly decoded evidence to those observations. The checker reuses the existing
MIT `RE-002-node115-elf-relro-lsda/census.py` parser and `tools/fde_extents.py`;
the tool versions and their hashes are retained in `validation.txt`.

Controls deliberately bypass the whole-artifact digest gate: invert the decoded
capacity branch, substitute its release size register, invert the wire capacity
branch, substitute wire length for its base, and shift the LSDA post-result
landing pad by one byte. All five must fail independent structural checks.
Positive boundary checks require complete call instructions within unique
half-open LSDA intervals and instruction-aligned selected windows. Static CFG
traversal enumerates both outcomes of capacity branches; it never executes,
emulates, or follows a captured helper. No Rust build is claimed.

## Results and limitations

Five exception edges, six selected cleanup paths, and five rejected structural
controls pass. No operand masks, compiled comparison, runtime capture, heap
execution, full caller identity or whole-helper closure. The saved observations
are partial proof within a 6,077-byte unmatched poll, not a coverage denominator.
Baseline `make doctor verify` and `make reproduce` results are in validation.txt;
full suite/catalogue checking remains with the coordinator.

Latest-origin access was attempted, but a bounded `git fetch origin main`
returned 124 after 45 seconds without output. The initial pull failed with exit 1 and
`fatal: fetch-pack: invalid index-pack output`. Findings therefore bind to the recorded checkout base,
not a claim that remote main was successfully refreshed.

Next question: reproduce this two-stage ownership and LSDA separation in the
Rust poll candidate while preserving its caller ABI and original helper graph.
