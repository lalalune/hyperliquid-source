# RE-010 #3914 · Outer nonce array

l1-shared, Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base be004396338e6518501faf06d16a305770fa0578.
Run `bash research/work-items/RE-004-node115-nonce-key-decode/outer-array/replay.sh`
from the repository root. offline.log records versions, input hashes, FDEs,
instruction bytes at ELF VAs (.text file offset VA minus 4096) and results.
Only rebuilt Rust executes. The nested replay checks tuple and sequence premises.

## Evidence

Two direct calls in 0x1ed1180..0x1ed3f0e enter 0x1e2e860..0x1e2ebb3.
RSI carries the reader, RDI the output. The mask at 0x1e2e898 selects four
whitespace bytes. Exhaustion selects 5, a non-array calls 0x1d76fd0.
After '[' validation, mode +72 zero enables checked decrement at +73.
Initial zero goes to the exceptional edge 0x1e2eb25. Initial one stores
zero and selects 24 before advancing the opener. Otherwise +40 advances,
EDX=1 seeds the first element and 0x2b54560 builds the collection.

Normal return restores guarded depth before calling 0x1d77cf0 even on error.
The body success exit leaves ']' in place, which 0x1d77da9 consumes.
The sentinel 2^63 at rsp+112 wins over a secondary close failure, whose
object is dropped at 0x1e2e9fc. A successful body with failed close would
drop its table and rings. Under the existing immutable slice premise that
combination cannot occur. Success copies 72 bytes through output+64.

## Implementation and comparison

Previously read_sequence_body needed an interior slice and caller-supplied
firstness. read_array in src/node115-nonce-key-decode/sequence.rs now returns
the prefix through the bracket and propagates body failures. The tuple feature
uses the existing lockfile. Tests include a duplicate followed by a comma,
empty input, an empty array, invalid opener, a suffix and nested list values.
The probe applies the extracted mode branch to the prior tuple matrix and
checks all 65536 cases plus 256 leading bytes. Zero differences. Changing the
guard yields five differences and toggling tab yields one.

## Limits

Static semantic projection with normal allocation and valid reader state.
No error cursor, unwind, destructor, ABI, native execution, two-build byte
comparison, normalization, relocation closure, window or gate claim.
Next trace field selection at the two parent call sites.
