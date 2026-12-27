# RE-011 #3918 · EVM margin output at 0x38e2e10

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3a2ab957b183a2955a8848616ff36a956d078d9c, checked against
8bf9867cbffe32a5f335b85e251438a00fc1a71a. MIT. The question is which
ownership representation fits the output after the four margin words,
including cleanup when the final charge exceeds the limit.

## Reproduce

From research/work-items/RE-011-i3918-compiled-38e2e10-115 on an offline
host with rustup 1.95.0 toolchain and Linux x86-64 std installed, Python
3.11+ with Capstone 5.0.7 and pyelftools 0.33. Recorded on macOS arm64.
Use the local MIT bytes 1.11.1 archive with SHA-256
`1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33`.
No Cargo resolution, build scripts, linking of executables or target execution.

```sh
shasum -a 256 -c MANIFEST.sha256
node=../../../artifacts/node/115/hl-node
for mode in baseline joint; do
  python3 -I check.py "$mode" "$node" ~/.cargo/registry/cache/*/bytes-1.11.1.crate > "$TMPDIR/$mode.replay"
  cmp "$mode.log" "$TMPDIR/$mode.replay"
done
```

The logs give rustc arguments, raw instruction bytes, relocations and hashes.
Baseline builds margin.rs against a separate rlib with imports adjusted.
Joint adds that module to a temporary copy of the same crate in one codegen
unit. This tests optimizer visibility. The production graph is unknown.

## Observations

ELF VAs, .text file offset = VA minus 0x1000. The 2016-byte FDE spans
[0x38e2e10,0x38e35f0). The call at 0x38e3184 resolves to 0x3beb980.
The four qwords at rsp+0x10..0x2f feed the signed, unsigned, unsigned,
signed word encoding modeled in src/evm/src/address_reads.rs. The experiment
starts at these values and uses a u32 input length within the entry bound
of 2000. The initial check uses 1000 + 33 times length. The later unsigned
JBE includes equality at 5224 + 33 times length.

The separate 369-byte function calls From<Box<[u8]>> and drops through
table+32. The joint 434-byte function exposes four direct symbol references.
These three complete instruction groups occur exactly once each in joint
and zero times in baseline, with no masking.

| #115 VA | Joint offset | Bytes | Operation |
|---|---|---:|---|
| 0x38e328c | 0xea | 11 | form tagged candidate and test pointer parity |
| 0x38e32aa | 0x108 | 24 | stage pointer, length 128, tagged data and table |
| 0x38e33e2 | 0x186 | 10 | pass length and pointer, call selected drop |

Target and joint both select the even table for a clear low bit. Odd data
keeps the pointer, even data sets bit zero. The success blocks at 0x38e33aa
and +0x156 copy length, data, table, pointer and gas to offsets 16, 24,
0, 8 and 32 respectively. The checker traces the moves from the common
stack layout. On failure RDI addresses the tagged word at rsp+0x28.

| Parity | Table GOT → table | Cleanup GOT → same function as table+32 |
|---|---|---|
| Odd | 0x64df8c8 → 0x64040c0 | 0x64e1ac8 → 0x161c3f0 |
| Even | 0x64df8c0 → 0x64040e8 | 0x64e1ad0 → 0x161c4c0 |

check.py follows R_X86_64_RELATIVE records and pairs all ten slots with
object R_X86_64_64 references by position. Names are inferred from bytes.
The odd tagged branch at 0x161c422 subtracts data directly. The even branch
at 0x161c505 first clears bit zero. With the initial pointer and length
both paths compute size 128 and tail jump via 0x64df4a0 to 0x635de30,
also used to release the temporary buffer. This identifies the branch
roles independently of full drop identity. Odd allocation reachability is unknown.

## Limits and controls

Among nine distinct referenced helper FDEs, is_unique matches raw. Both
clone and to_vec pairs and odd to_mut match outside four-byte object
PC32, PLT32 and GOTPCREL fields listed in joint.log. Even to_mut differs
at +120 (object f2, target d6). Odd and even drops differ in extent
(237 vs 202 and 241 vs 225). Internal relocation destinations remain open.
These dependency comparisons add no registry coverage.

The compiler removes the modeled suffix stack allocation, leaving a shim
call. The target allocates 32 bytes with failure alignment 8, stores 128
and frees it. Its role is inferred from the encoder pattern. Option models
the null failure word but omits 0x8000000000000001 at +8. The payload
schedule, allocator, unwind paths, earlier checks, selector and ownership
remain outside identity. No full handler match, whole ELF or gate change.
Next resolve the error representation from other returns in the same FDE.

Five mutations must fail, covering JBE changed to JA, a shifted result
store, changed odd table GOT, clone slot and cleanup GOT. Reproduction
checks static instruction and relocation evidence only.
