# RE-004 #3908 assets · compact tier deque and rollback

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 98a707de2e99760e37e2328af3eac37bfd54b98d. ELF virtual addresses.

## Reproduce

Run at repository root on Linux with the locked tier-vector-reuse
build inputs and rustc 1.95.0 installed.

```sh
q=research/work-items/RE-004-i3908-b9-price-band-and-average/tier-deque-rollback
mkdir -p work/i3908
bash "$q/build.sh" >work/i3908/layout.log
cmp "$q/result.log" work/i3908/layout.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

The parent replay builds both ThinLTO trees, exercises earlier tests and
checks the calling code. result.log includes tool versions, both object
hashes per function, bytes, target disassembly and relocation records.
Only reconstructed Rust tests execute.

## Evidence

The earlier conversion comparison stopped at 0x3cc5c6c. On the <=64
branch the stores at 0x3cc5c4d..0x3cc5c65 form capacity, pointer,
zero head and row count. RSI passes minimum zero. The matched shrink
uses max(minimum, length) and exits when capacity is already sufficient
to meet that bound without shrinking (capacity <= bound). With head
zero no row copies precede realloc. The positive size is 40 times the
new capacity. Shrinking a nonzero allocation to zero releases it and
stores pointer value 8. Null realloc reaches the error slot with
alignment 8. The cleanup landing sequence calls 0x451fd30 and resumes
unwinding. No claim that an allocation failure actually unwinds.

For general layouts the guard sees a deque pointer, old head and new
capacity N. If head <= N - length it returns immediately, covering the
tier caller. Otherwise let S = N - head and P = length - S.
At 0x451fd61..0x451fd6b the unsigned comparison selects a tail memcpy
of P rows to index N when P <= min(S, old capacity - N). Otherwise
memmove restores S rows to the old head and the guard stores that head.
Both sizes use the 40-byte row stride.

## Implementation and comparison

Follow the exact caller symbol and its cold guard symbol across both
builds. Check complete FDE ranges and object extents. The two builds
agree. No masks. Apply S+A-P with A=-4 to PLT32 and GOTPCREL fields
using decoded direct destinations and slots. Check dynamic relative
addends and versioned imports including both guard transfers.

| Rust alloc FDE, exclusive end | Raw equal | Placed | Fields |
|---|---:|---:|---:|
| shrink_to 0x4565590..0x45656fa | 330 | 362 | 8 |
| Guard drop 0x451fd30..0x451fdbb | 131 | 139 | 2 |

Zero raw bodies, two placed bodies, 461/501 raw bytes. All 501 individual
byte mutations, eight shifted fields and two swapped guard slots differ.

layout.rs checks the actual Rust trim helper against a separate slot
model for every head and length at capacities 1 through 16 and 63
through 65, with six floor probes including repeats. The 84,684 trials
check capacity, slice split, keys and deductions. Counts in the log
follow unchanged/empty, wrapped, wholly displaced and split cases.
For 54,486 positive shrinks the model also checks restoration of every
logical row, covering return, copy and move branches respectively.

## Results and limitations

Rollback was simulated without injecting allocator failure. Wrapped
controls exercise the shared helper outside the observed caller.
Deduplicate with node115-w20-unattributed-b-4565590 and
node115-w20-unattributed-b-451fd30. No new first-party counts or gates.
Allocator bodies, exception table linkage, final placement and the
initializer discrepancy remain open. Next check whether the shrink
call's LSDA entry actually selects the observed landing sequence.
