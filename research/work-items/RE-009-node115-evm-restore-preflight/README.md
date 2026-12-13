# RE-009 · EVM restore preflight on a registered home

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`.

The [native restore experiment](../RE-009-node115-owned-evm-restore/README.md)
includes registration and injected filesystem operations. This [narrower
Rust reconstruction](hub.rs) begins with the registered 48-byte descriptor
from [hub ownership](../RE-009-node115-db-hub-ownership/README.md) and
returns it at the boundary before copying.

## Observations

At 0x3915eb4 and 0x434bb32 the destination for the result of 0x38b3830
becomes the descriptor in RDX at the copy. The callers use different
copy modes. The preparation function takes no mode parameter. It renders
the home into a String and tests it via slot 0x64e0928. Both sides of
that branch check 0x64f01d8 and reach the same Once initialization when
needed. The missing-directory arm keeps the registration.

The other arm stores tag 2 on the stack at 0x38b38d7. It formats the
rendered home, a slash and the shard, and repeats the directory
predicate. If that succeeds, 0x38b3956 passes a reference to the slice,
the ten-byte `remove_dir` label and a null optional schedule. The
[retry evidence](../RE-009-node115-checkpoint-removal-retries/README.md)
establishes the default delays. A nonzero result reaches an indirect
drop at 0x38b3966. The moves at 0x38b3985–0x38b399a transfer the
original three 16-byte chunks. The unwind path at 0x38b3aae calls
the [input destructor](../RE-009-node115-evm-hub-release/README.md).

An initial single constant put the tag in static data, yielding 652
bytes. A local binding produced 655 bytes, missing a short landing-pad
jump. Iterating over the one-element shard group gives the observed stack
tag and unwind flow. Other source expressions can produce the same code.

## Comparison

[Raw bytes](rebuilt.hex) and [records](records.json) cover the entire
657-byte preflight and the 21-byte String drop in slot zero of
0x646ea90. These are the only two additions. The raw comparisons agree
on 522 and 17 bytes respectively. Each agrees throughout after masking
four-byte PC32, PLT32 and GOTPCREL fields. The build-mode word uses
addend 20 and the other fields use −4. The [verifier](verify_preflight.py)
checks every displacement, referenced label and slot, the templates,
panic site, two formatting callbacks, original input drop and string
sink. It also repeats both caller and retry checks.

The secondary write_fmt body references another table at 0x648c4f0.
Both tables share that callback, with different drop, write_str and
write_char pointers. The probe's table points back to itself through
write_fmt. The object write_str and write_char sections are 97 and
259 bytes against 108 and 270. Neither qualifies. Already registered
helper comparisons receive no additional credit. No table, lower removal
helper, complete restore, filesystem race, or linked ELF identity follows
from the two matches.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, ThinLTO, overflow checks, jemalloc, one
executable codegen unit and Capstone 5.0.7. Run from the repository
root with the locked dependencies cached.

```sh
p=research/work-items/RE-009-node115-evm-restore-preflight
bash "$p/check.sh"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

Proof of change: Both builds exercised a missing home, absent shard,
regular file, nested stale directory, directory symlink and returned
removal error. The sibling survived, the lease stayed identical and the
path could be registered again after final release. All 678 single-byte
changes in the two new windows, including 140 operand changes, failed
the combined checks.

Runtime logs: [Two offline builds and static comparisons](validation.txt).
Only the reconstruction ran on newly created temporary trees.
