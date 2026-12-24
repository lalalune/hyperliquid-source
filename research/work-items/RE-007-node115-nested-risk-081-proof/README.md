# RE-007 #3916 — three indexed callers of the #115 average batch

Risk, Linux x86-64. All locations below are ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `35e1f98ed210f6f29a098700b47c42a10d8479a0`.

## Question and scope

Which state row and which time reach the batch retained by
`src/node115-risk-average-samples/bin/Cargo.toml`?
The child installs tikv-jemallocator and calls hl_avs_l1::anchor. The anchor
passes a Prices::add_samples function pointer to black_box. This is a build
probe. Its private map, default and update adapters supply code generation
boundaries. Their bodies give no production caller evidence.

The seed list is empty. The catalogue already includes all four assigned FDEs
(0x447f950, 0x3cd4600, 0x3f15ab0 and 0x4525f90). No window covered the three
call PCs at review. RE-007-node115-risk-average-samples left the owner open.
RE-007-node115-new23-child-risk-062-proof traces a later, different call
to 0x447ebf0 in these functions. Its row layouts corroborate the independent
entry-to-batch analysis here. The dex-registry inventory gives inlined
location leads only.

## Evidence

One .rela.dyn RELATIVE record binds GOT 0x64e79e0 to 0x447f950. A .text
scan for FF 15 targeting that slot gives three instruction-aligned calls.
Let S and k be the caller's entry RSI and RDX. The late unsigned comparison
branches past the call for k >= load64(S + length offset). On fallthrough
RDI receives load64(S + pointer offset) + 0x510 * k. The pointer is reloaded
after the comparison. RSI points to three copied dwords from S+0x60,
S+0x64 and S+0x68. RDX points to a stack triple whose first and last words
come from the same register.

| Caller FDE | Batch call | Pointer / length | RSI / RDX offsets from RSP | Previous call |
|---|---|---|---|---|
| 0x2bf2ed0 | 0x2bf42d6 | 0x7c8 / 0x7d0 | 0x250 / 0xd0 | 0x2bf42a7 |
| 0x54cfa90 | 0x54d0f22 | 0x1338 / 0x1340 | 0xb0 / 0x570 | 0x54d0ef0 |
| 0x54d57b0 | 0x54d6bf9 | 0x7c8 / 0x7d0 | 0xa0 / 0x570 | 0x54d6bcb |

Each previous call goes directly to 0x38b7320 with RDI=row+0x1f8,
RCX=row+0x4c8 and R8=row. The registered batch retains RDI in R12 at
0x447f980, reads [R12+0x4c8] at 0x447f9b5 and forms R12+0x238 at
0x447fa23. Thus the same row supplies the peer's argument and the batch's
tree field. The batch reads the triple at offsets 0/8/16 and copies the
time through 0x447fa3b onward before calling 0x4525f90.

Under the prior Rust interpretation this binds the averages and exclusion
set to an indexed row with a state timestamp and a capacity-equals-length
sample Vec. Asset, price, timestamp and registry names remain inferences.
The peer's purpose, sample production and full state type remain open.

## Replay and limits

Run from repository root with the versions in offline.log.

```sh
make doctor >work/n081doctor 2>&1
make verify >work/n081verify 2>&1
p=research/work-items/RE-007-node115-nested-risk-081-proof
python3 "$p/verify.py" >work/n081-replay.log
cmp "$p/offline.log" work/n081-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

verify.py reads actual pcrel FDE headers using the index as a locator.
Capstone x86-64 detail mode follows explicit normal edges from entry,
stopping at the call under study. The worklist intersects register and
direct stack facts at joins. It assumes SysV call preservation, stable
frame slots and no unmodelled alias writes to the tracked spills. Calls
return normally in this model. Exceptional edges, other indirect dispatch
forms and path feasibility are outside it. Reached counts include paths
away from the call and give no byte coverage credit. The recorded raw
slices run from vector setup through each call. The three controls flip
one bit each in copies of the real relocation offset, info and addend
after authentication. No target code is changed or run.

The comparison reuses the prior packet's bodies.bin and records.json,
without rebuilding. Of 360 bytes, 337 agree raw. All 23 differences fall
in six 4-byte PC-relative fields (four PLT32, two GOTPCREL). The high byte
of the update displacement already agrees. No masking or new Rust, helper
identity, unwind equivalence, caller byte match or gate credit is claimed.
The new result is three caller bindings for coordinator review. A next
step is to identify the producer of the vector's middle word on each path.

A first strict CFG check failed at 0x2bf36ad because its destination lies
outside the FDE. The final check permits an external jump only after stack
deallocation and six register pops. Each caller has one such tail exit,
listed in offline.log. No successor is followed across that boundary.
