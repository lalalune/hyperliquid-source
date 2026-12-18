# RE-011 #3922 · What is released by the eth_call worker result?

Component evm-rpc. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Static comparison based on 69dfa7ab58, including
RE-011-i3922-task-stages and RE-011-i3922-simulation-jobs.
One new dependency comparison. No gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, Capstone 5.0.7, pyelftools 0.33 and binutils 2.42.

```sh
set -e
p=research/work-items/RE-011-i3922-call-result
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check_result.py" >work/result.log
cmp "$p/offline.log" work/result.log
node=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2aa7cc0 --stop-address=0x2aa80cc "$node"
objdump -d -Mintel --start-address=0x29ec970 --stop-address=0x29eca4e "$node"
readelf -rW "$node" | grep _Unwind_Resume
```

The checker writes temporary Rust inputs under work/. It substitutes
output.rs for the simplified output and conditional API selection in
task-stages/stage.rs, retaining its allocator and Api layout, and adds
two drop roots. The jobs module is simulation-jobs/harness.rs. No Cargo
dependencies, linking or execution. offline.log records the rustc command.
The three controls append --cfg optional, --cfg wide or --cfg movable.
Use --write to regenerate records.json and output.bin. --register checks
overlap across the registry and upserts the single unplaced dependency
body in fp-evm-rpc.json.

## Evidence

ELF VAs, exclusive ends. The task table and callers are identified in
task-stages. The stage at 0x2a97740 jumps at 0x2a977d0. Worker 0x2b215d0
calls at 0x2b21de6 and 0x2b21f03. Reader 0x2b14fd0 calls at 0x2b150a2.
All four paths reach 0x2aa7cc0..0x2aa80cc. The prior task-stages probe
produced 340 bytes for this 1,036-byte function.

* The first word equal to 0x8000000000000002 leads to a tail transfer to
  0x2ab9db0 on the payload at +16. Otherwise the high bit separates the
  capacity at +0 from two cases with a capacity at +8. All three paths
  iterate 80-byte entries, release a vector with 32-byte elements and
  invoke a method at table offset +32. The six indirect sites, including
  exception paths, are recorded as offsets from the function entry.
* At 0x2aa7dbb the third case tests the word at +32. Both negative and
  zero values skip the byte allocation release. The other two paths
  release an additional buffer, one selected by the byte at +24.
* At 0x2aa7ec7 the table begins at +120 with a mask at +128 and
  remaining count at +144. Each group covers 16 slots. The stride is
  168, with a 24-byte prefix before the value passed to 0x29ec970.
  That helper decrements an optional shared pointer at +112, drops
  storage with 104-byte entries and handles an optional 88-byte box
  at +128 with a second shared pointer at box offset +72.

## Interpretation and comparison

The Rust model interprets the paths as a result containing either an
API error or execution plus state. Success, revert and halt are inferred
from the output and log ownership. The signed halt word models ownership
only. A nonnegative value requires a unique byte vector allocation of that
capacity and a non-null pointer even at zero. No bytes are read from the
buffer. Log pinning models aliasing for code generation. The field names,
gas layout, original Unpin implementation, nondropping values, actual
vtable contents and halt discriminant names remain unknown.

Two builds agree. The one new complete FDE has 946/1,036 raw equal bytes,
944/944 outside the 23 four-byte PLT32 and GOTPCREL operands, and 16
LSDA rows. Zero raw-equal functions. Count this generic Result destructor
under rust-core, with no first-party credit. records.json retains hashes,
raw differences, the field map, FDE and CIE references and exception
records. The verifier compares decoded unwind information and raw LSDA
bytes for functions with call sites. It independently checks local section
symbols, GOT slots and RELATIVE destinations, and the _Unwind_Resume PLT
jump to JUMP_SLOT 0x64ee178. Applying the expected addresses plus RELA
addends minus field VAs reproduces all 1,036 bytes. This uses target
placement information and earns no extra raw match.

The same object qualifies the stage and six previously registered helpers.
No duplicate registrations. The six helpers also agree after placement.

| Witness | Start | Raw equal | Fields |
| --- | --- | ---: | ---: |
| Stage | 0x2a97740 | 193/216 | 6 |
| Log element | 0x2309a30 | 53/57 | 1 |
| State table | 0x2a03b50 | 216/224 | 2 |
| Account | 0x29ec970 | 182/222 | 10 |
| Storage | 0x29e7250 | 44/48 | 1 |
| Optional box | 0x29e19a0 | 79/95 | 4 |
| Bytecode Arc slow path | 0x5bde820 | 235/273 | 12 |

Both account code pointers use GOT slot 0x64e4fa8, resolving to
0x5bde820. The initial one-buffer model gave 110 bytes. Adding a
conditionally owned byte table and a OnceLock gives the target 273.
The table uses signed minimum as its absent marker and zero skips
deallocation. The invalid Once state branch references 0x941d5f and
location 0x64bf0b0 twice each. The checker compares the literal,
the file path via the absolute object relocation and target RELATIVE
pointer 0x442e47, and the line and column 91 and 18. The two panic
calls use 0x64df6b8. This independently binds the slow path already
measured in RE-002-node115-tokio-revm-bytecode-arc. The cached value
and table contents remain opaque.

Option<String> folds the signed and zero branches into one at +0x102.
A wider account first differs at +591. Both controls have equal extents.
Removing the pin marker produces 1,101 bytes. Shortening the frame,
flipping the first opcode, changing an indirect slot, omitting a field
or redirecting the account call fails validation. The redirect survives
masking alone.

The local API helper at 0x2ab9db0 remains 316/388 bytes in length.
See the separate comparison in RE-012-info-error-cleanup-115.
No integrated build, full exception personality, dynamic method tables,
allocator implementation or component denominator is claimed. Next
resolve the error helper's nested dispatch in this build.
