# RE-007 #3916 · risk · peer placement of both #115 try-hold imports

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Boat's automatic
fast-forward failed with unrelated working tree changes. Compared the crate
against origin/main `35e1f98ed210f6f29a098700b47c42a10d8479a0`. Its additional
connected/ext.rs and tests are separate from the Cargo dependency. The unchanged
ext/Cargo.toml builds two ABI stand-ins. Neither stand-in implements production
behavior. No connected adapter execution or new Rust implementation is claimed.

## Question and prior evidence

Can the two ext displacements be predicted without reading either call operand
in the registered caller? The [original comparison](../RE-007-node115-risk-spot-try-hold/)
reports both destinations. [Exchange fill](../RE-010-node115-exchange-spot-fill/)
describes the main fill sequence. Here we use three disjoint fill FDEs as
placement witnesses and verify the shared failure and success edges in each.
The upstream catalogue has no rows starting at those three peers. It records
110/118 raw equal at 0x3c0de20, 253/277 at 0x3c479c0 and 270/293 at 0x3bf4b00.
Seed candidates are empty. The extra 24 and 23 differing helper bytes remain
outside this claim.

## Observations

The verifier checks seven indexed ranges against actual pcrel sdata4 FDEs,
decodes each whole peer and checks a contiguous 23-instruction path per peer.
For fill base F passed in RDX to the third call, the first uses R8=[F+0x250],
RDX=[F+0x258], ECX=byte[F+0x284] XOR 1 and R9=[F+0x260]. Its output at
stack address S must have dword[S+8] equal to one to reach the second call.
That call takes [S] in RDX and [S+16] in RCX. Zero AL reaches the same
instruction as the failed tag comparison. Fallthrough reloads the same
clearinghouse pointer slot for the third call and reads a context byte in ESI.

| FDE | F relative to RSP | S relative to RSP | common failure | context byte |
|---|---|---|---|---|
| 0x23f0a80 | 0x2b0 | 0xcb0 | 0x23f2918 | +0xb9a |
| 0x5905cf0 | 0x240 | 0x820 | 0x590791f | +0xb9a |
| 0x590da50 | 0x240 | 0x820 | 0x590f67f | +0x170a |

Each triple resolves through .got R_X86_64_RELATIVE entries to 0x3c479c0,
0x3bf4b00 and 0x3c0c8b0 in order. The first two roles agree with conversion
and hold raise in the Rust caller. This role assignment uses the observed
output-to-input flow and prior helper reconstructions. Price, asset, size,
side, token, wei and settlement are inferred names. These are parallel calls
to the helpers, not calls to the wrapper.

For the coordinator, the existing 0x3c0de20 row is a candidate for additional
placement evidence only. For each actual GOTPCREL symbol, compute peer slot
+ ELF addend - field VA before comparing the signed target field. This yields
0x28d709f at +0x35 and 0x28d7c7f at +0x55. All eight raw differences are
accounted for with no masks or writes to code. No new membership, linked
identity, unwind program equality, global reachability, cleanup behavior,
flag meaning, whole ELF or milestone claim follows.

## Replay from repository root

Only this README, verify.py (MIT), offline.log and their manifest are added.
The log includes the Rust object excerpt, ELF imports, peer sites and both
negative tests on copies of the real RELA records. A wrong addend and exchanged
symbol indices must each fail the displacement comparison.

```sh
p=research/work-items/RE-007-node115-nested-risk-067-proof
python3 "$p/verify.py" > work/067-replay.log
diff -u "$p/offline.log" work/067-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

The verifier runs cargo +1.95.0 rustc --quiet --offline --locked --release
-j2 --manifest-path src/node115-risk-spot-try-hold/Cargo.toml --target-dir
a temporary directory under work/ with --bin spot_try_hold -- --emit=obj.
No captured execution. make doctor exited 0. make verify verified the node
digest then exited 2 at verify_packets with "Packet file digest mismatch:
tools/blob_file_report_115.py" before packet creation. Full suite and
integration remain with the reviewer.
