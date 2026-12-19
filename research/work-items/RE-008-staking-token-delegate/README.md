# RE-008 #3928 · TokenDelegate request construction at 0x2c68bb0

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8faabd0d99. The [staking inventory](../RE-008-i3928-staking-function-inventory-115/)
maps this delegation handler in set M. The action-dispatch callers are
separate windows. This packet adds only the handler to fp-staking.

## Observation

The FDE at 0xd86678 covers exactly [0x2c68bb0,0x2c68e80) in ELF VAs.
Two direct E8 instructions reach its first byte, at 0x2c063da in
0x2c060b0 and 0x23854b0 in 0x2385470. The CIE at 0xca6ed8 matches
the object CIE. Neither FDE has an LSDA. The range, augmentation and
CFI agree through the end of the 80-byte target record. The 84-byte
object record has four additional trailing DW_CFA_nop bytes. Both
unmodified records and caller instructions are in census.json.

Two independent compilations give the same 720-byte STT_FUNC.
693/720 bytes compare raw, including one coincident relocation byte.
All 692 bytes outside seven 4-byte fields agree. Placing only the ELF
relocations with S + A - P, using the slot for a GOT reference and
addend -4 throughout, gives 720/720. No instruction, internal branch,
register, stack displacement or padding mask was used. bodies.bin is
the original unplaced compiler output. census.json records its hash,
the placed and target hashes, each ELF type, symbol and instruction.

| Field | Type | Resolved VA | Interpretation |
|---|---|---|---|
| +0x3b | PLT32 | 0x2c94f00 | discard missing-token error |
| +0x12e | GOTPCREL | 0x64e7e70 → 0x3c34fd0 | ledger update |
| +0x1cb | GOTPCREL | 0x64e7e78 → 0x3c3a0b0 | registration time |
| +0x1f7 | GOTPCREL | 0x64e7e80 → 0x46f40b0 | exemptions by chain |
| +0x202 | PLT32 | 0x243c970 | ordered lookup |
| +0x28c | PC32 | 0x459058 | binary64 31557600.0 |
| +0x292 | GOTPCREL | 0x64e7e88 → 0x3d66200 | deadline |

The verifier checks actual GOT relative relocations and the eight
literal bytes at the object and target destinations. No vtable edge
occurs in this body. It also replays the existing source slices at
all six call destinations against their complete FDEs. The lookup
agrees raw (207 bytes). Error drop, ledger, registration, exemptions
and deadline respectively agree outside the registered masks on
778/842, 2538/2622, 457/469, 73/109 and 270/286 bytes. These are
cross-checks only. In particular the error copy and the deadline twin
earn no additional credit. Nested relocation destinations, including
those of the deadline twin, remain outside this comparison.

## Implementation and boundaries

delegate.rs adapts the MIT [713-byte experiment](../RE-008-i3928-token-delegate-low-abi/)
from 2b84e9bfc6. It models the observed exchange offsets, a 112-byte
result, and a Rust request with mode, amount, clock, user, validator
and chain at offsets 0, 16, 24, 36, 56 and 76. It uses a map lookup,
compares local time values, and constructs the outgoing request directly
as a call argument. Type names and untouched storage are inferred.
The local Drop forwards to an external contract (6 versus 842 bytes).
The local lookup is 207 bytes with a different branch pair. Neither
qualifies on its own. The four GOT contracts are external Rust calls.
No full linked program or original compiler configuration is inferred.

The [static instruction interpreter](../RE-010-node115-token-delegate-lock-deadline/)
regenerates the earlier 20 vectors and 256 non-self raw-kind cases.
The test executes only the independent Rust with recording helpers.
It compares returned variants and external event order and arguments,
including the minimum and all request fields. Lookup runs against
real hit/miss maps, so the interpreter's lookup marker is omitted from
the external event log. No opaque error payload bytes are asserted.

Only native tag 1 advances. Zero amount returns 0x33. Self withdrawal
keeps the configured minimum for exempt addresses and at the exact
deadline. For other self withdrawals it clears the minimum strictly
after expiry. Tests include negative days, unsigned seconds with the
high bit set, nanosecond neighbors, registration and ledger errors,
and unchecked payloads through 255. They reject inclusive expiry,
nonzero native checks and lost unchecked payloads. Flipping an opcode
or shifting any one destination by one byte breaks placement. Leaving
branch folding enabled gives a 718-byte negative control.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3,
pyelftools and Capstone, run the following. The standalone library
uses only the sysroot. The verifier creates temporary files under work/.
The node is parsed statically and never invoked.

```sh
p=research/work-items/RE-008-staking-token-delegate
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > work/token-delegate.log
cmp "$p/offline.log" work/token-delegate.log
rustc +1.95.0 --edition=2024 --crate-type=lib --crate-name=token_low \
  -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie \
  -Cllvm-args=-disable-branch-fold --emit=obj "$p/delegate.rs" -o work/token-delegate.o
objdump -dr work/token-delegate.o
```

To regenerate the local census use verify.py --write. To register
the packet run `python3 -B "$p/register.py"` and `make catalogue`.
No gate requested. Can the independent shared-error drop model be
linked directly here while retaining both the request ABI and CFI?
