# RE-009 • EVM restore writes and height serialization

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The implementation is in `src/node115-db/src/db_home/restore.rs`, the
existing home and RocksDB modules, `src/node115-owned-db-open/restore-copy`
and `src/node115-db/tests/restore.rs`.

## Restore ordering

This extends the [lifecycle analysis](../RE-009-node115-checkpoint-lifecycle/README.md),
[caller map](../RE-016-db-home-chain-115/README.md) and
[first copy](../RE-017-first-checkpoint-copy-115/README.md). The two callers at
0x3915ed5 and 0x434bb4f pass mode zero and one respectively. The selected
row holds the directory slice at +8/+16 and the height at +24.

1. Both modes prepare `cp -al <selected>/EvmState <live>`. The second
   destination in checkpoint mode is `<live>/checkpoint/<height>/EvmState`.
   The original source slice survives in R13 and the spill at rsp+0xd8.
   The second call at 0x44684dc reloads those arguments and passes the
   formatted destination from rsp+0x68/+0x70. The Rust API takes a directory
   copy callback, which the tests run only on temporary synthetic trees.
2. A regular `CHECKPOINT_COMPLETE_EVMSTATE` under the destination height
   skips the second copy and sidecar. The global marker alone cannot do
   this. Selector 2 reaches the marker formatter at 0x4468482 and 0x4468505.
   After copying, 0x1505a50 rechecks the marker. If absent it can reach
   0x15024a0 with an empty span. A returned error reaches the indirect
   disposal at 0x446852f and then continues.
3. At 0x44685a6 the regular-file check applies to the **selected** directory's
   `lt_hashes.json`. A true result selects 0x1505de0 with the source and
   the **destination height** file. This helper checks the file again and
   passes the nine-byte name `copy_file` to 0x15612a0. The marker attempt
   precedes this step. Failure can therefore leave a marker without the
   sidecar. The three copy failure paths lead to unwrap locations at
   db/src/db_home.rs lines 291, 302 and 310. The fixture returns IO errors.
4. All normal branches reach 0x4468724. The second format argument at
   0x648b880 points to exactly 20 bytes at 0x7d2284. Its formatter at
   0x46dd7f0 reads a pointer and length. The template at 0x43aa84 therefore
   yields `<live>/cp_checkpoint_height`. The first argument to 0x422f320 at
   0x446878f is the address of the selected row's height. The call location
   is line 317, column 27. The caller also disposes of a nonzero return at
   0x446879f before returning the descriptor.

## Height payload

The leaf contains no dot. The scan at 0x422f3f0..0x422f409 reaches
0x422f497 without selecting the `rmp` extension branch. The latter branch
uses a different encoder. On the no-extension route 0x422f497 loads the
height and 0x422f4cf calls 0x4301950 with a stack buffer. The formatter
fills the end of a 20-byte buffer with decimal digits, including pairs
from 0x7c9625. It returns the pointer and length in RAX and RDX. The normal
copy uses this exact length. Following successful path preparation,
0x422f532 calls through slot 0x64e09e8 to 0x15024a0 with precisely these
bytes. No newline, terminator, binary length prefix or JSON quotes are added.
Only the generated path and ordinary success continuation are claimed here.

## Byte comparison

The independent path fixture checks the generated formats. Its compiled
paths reference two Display implementations. Both target slice callbacks
use the same data layout and resolve to Formatter::pad through 0x64df720.
The three full comparisons below cover dependencies only. records.json
retains target bytes, all selected facts, SHA-256 values, source offsets,
bindings and raw differences. rebuilt.hex contains the unmodified source
bodies. Masks cover only four-byte PC32 and GOTPCREL fields with addend -4.

| Address | Comparison | Raw equal | Relocation result |
| --- | --- | --- | --- |
| 0x43cd590 | String display | 16 / 20 | Match |
| 0x1699c10 | Selected slice display | 15 / 19 | Match |
| 0x46dd7f0 | Static leaf display | 15 / 19 | Match |
| 0x4301950 | Unsigned decimal helper | 292 / 322 | Excluded |

The overflow location identifies itoa/src/lib.rs at 224:1. The independent
fixture uses published itoa 1.0.11, which has the same location after
removing the build directory and package version. The source path strings
differ. The actual target version is unproven. Offsets 277 and 278 differ
outside all seven operand fields. The source compares unsigned RAX with 21
and jumps on greater or equal. The target compares with 20 and jumps on
greater. These tests agree over the entire unsigned domain. The instruction
difference is retained. No first-party or milestone credit is taken.

## Limits

The following limits describe this original comparison. The
[owned restore follow-up](../RE-009-node115-owned-evm-restore/README.md)
adds preflight, native opening and sidecar retries through
`restore_evm_checkpoint_with_sleep`. The earlier results are retained.

The offline API assumes a selected row, prepared live home and stable paths.
Earlier cleanup is outside this routine. It exposes normally returned marker
and height errors in RestoreWrites. Rust filesystem writes and a single
sidecar copy model the observed order. Temporary path generation, the native
command runner, copy retries, host permission behavior, races, atomicity,
durability, RocksDB opening and complete lifecycle identity remain open.
The tests exercise ordinary Linux files and deliberate failures only.

## Reproduce

```sh
set -e
x=research/work-items/RE-009-node115-restore-height
bash "$x/check.sh"
python3 -B research/work-items/RE-017-first-checkpoint-copy-115/verify.py
for crate in node115-db node115-owned-db-open/restore-copy node115-checkpoint-discovery; do
  for flag in '' --release; do
    cargo +1.95.0 test --offline --locked $flag --manifest-path src/$crate/Cargo.toml
  done
done
(cd "$x" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Linux x86-64, Capstone 5.0.7, GNU objdump 2.47 and Rust 1.95.0
ThinLTO with overflow checks. Two target directories reproduced all records.
Each profile passed 37 database, three restore-copy and five discovery tests.

Proof of change: 12 complete FDE decodes, 99 rejected site or data mutations,
three corrupted formatter entries rejected and 10,064 decimal samples. Six
restore tests check hard links, both modes, marker races, zero and maximum
heights, absence of a sidecar, failed tree or sidecar copies and returned errors.

Runtime logs: [Offline validation](validation.txt). No captured code ran.
