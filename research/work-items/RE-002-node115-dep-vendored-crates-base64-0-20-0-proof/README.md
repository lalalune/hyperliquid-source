# RE-002 #3929 · Base64 caller failure paths on Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs except explicit file offsets and public object section offsets. The question is whether the two callers identified by [engine choice](../RE-002-node115-base64-engine-choice/README.md) carry the same source and cleanup evidence beyond the [successful owned-string path](../RE-002-node115-base64-owned-string/README.md).

## Observations

The [provenance](../RE-002-build-provenance/provenance-115.json) first file offset 0x438a13 and two prefix occurrences agree. The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and its source-coordinate results count 12 distinct locations. There are 15 RELATIVE-backed records at the two path pointers. Nine belong to the registered encoder at 0x1607710. Each of the other three occurs twice, with separate LEAs in two actual FDEs. No base64 directory in the fork list or literal z_forks/base64 was found.

| Public encode.rs line,column | Caller 0x26e2a80 LEA | Caller 0x4303530 LEA | Next failure call inferred from public relocation |
|---|---|---|---|
| 168,45 | 0x26e2b90 | 0x4303663 | slice_index_fail on output suffix |
| 216,9 | 0x26e2ba8 | 0x430367b | panic_bounds_check on padding store |
| 55,28 | 0x26e2be1 | 0x43036b4 | unwrap_failed on Invalid UTF8 |

The compiled probe emits these same three file suffixes, positions and argument registers. Both target callers use identical GOT slots for the encoder, UTF-8 check and three failure calls. [Offline output](offline.txt) records the instruction bytes, RELATIVE addends, public offsets and raw exception tables. The verifier parses the selected .eh_frame entries directly, checks complete instruction decoding and internal branch destinations, then decodes cleanup-only ULEB call-site rows at return PC minus one.

Both targets and the ThinLTO object route encoder and both padding failures to one cleanup. The UTF-8 check lands on a jump to that cleanup. The unwrap call has a separate landing. In the 465-byte wrapper, 0x43036cd reads capacity and pointer from the stack while 0x43036e3 uses live registers. Both paths conditionally release via 0x64df4a0. The Invalid UTF8 vtable at 0x6484100 has size 40 and alignment 8. Its drop tail uses that same slot and its formatter loads FromUtf8Error, bytes and error. This supports a change in ownership to the error object. Redirecting the unwrap landing to the valid register cleanup in a copy of the target LSDA is rejected independently of the ELF hash.

## Build and limits

Public base64 0.20.0 (MIT OR Apache-2.0), archive SHA-256 `0ea22880d78093b0cbe17c89f64a7d457941e65759157ec6cb31a31d652b05e5`, packaged VCS revision `9fcde482cd6aace0716c82b6472398d737c5b4d5`. The probe uses the public generic API. Rustc 1.95.0 matches the ELF comment. The std feature, library opt-level 2, probe opt-level 3 and ThinLTO are comparison choices. Plain object code retains encoded_len and spans 502 bytes. ThinLTO inlines length arithmetic but spans 497 bytes versus 465 for the forwarded engine. It references calloc/free where the node uses other slots. The fixed-engine caller spans 430 bytes. No raw or normalized match claimed, no masks or registration candidates.

This supports common public source behavior across both callers. It cannot rule out local edits or establish Cargo.lock, historical flags, private allocator semantics, complete helper/vtable equivalence, actual panic reachability or runtime unwinding. Next compare the allocator ABI and cleanup code under a matching allocator build.

## Replay

From repository root with Python 3.12, pyelftools 0.32, Capstone 5.0.7 and rustc +1.95.0 for x86_64-unknown-linux-gnu. Only the pinned archive acquisition requires network access. Neither captured nor compiled programs are executed.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-base64-0-20-0-proof
mkdir -p work/b64
curl -fsSL https://static.crates.io/crates/base64/base64-0.20.0.crate -o work/b64/b.crate
make doctor
make verify
python3 -B "$p/verify.py" work/b64/b.crate >work/b64/replay.txt
diff -u "$p/offline.txt" work/b64/replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
