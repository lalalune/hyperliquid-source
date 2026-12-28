# RE-010 #3919 — Standalone outcome from a template at `0x448e890`

The exchange helper [`resolve`](src/main.rs) matches **889/889 bytes** of
Linux x86-64 node #115 after 21 ELF RELA placements. The FDE at
`.eh_frame+0x5fe9b8` covers `[0x448e890, 0x448ec09)` (decimal
`[71886992, 71887881)`). The comparison includes both cleanup paths and
ends before the seven alignment bytes. The original Rust symbol is unknown.

## Evidence and scope

At base `bdf0209e0c6575b86b7744231799e5ca62c6ec45`, the
[exchange inventory](../RE-010-node115-exchange-binary-inventory/open.tsv)
lists this entry as open. The [handler records](../RE-010-node115-outcome-handlers/records.json)
include its target hash and call slot. The [named outcome check](../RE-007-node115-outcome-named-template/README.md)
ends exclusively at this entry. Searches for `448e890` and `71886992`
in the work items and reuse, near and extras records found no prior compiled
match. The progress catalogue has no overlapping comparison interval.

The [OutcomeDeploy dispatch study](../RE-010-node115-outcome-handlers/README.md)
identifies arm 9 as standalone from template. Its call at `0x2c59c08`
uses GOT slot `0x64e7d78`. The caller passes a registry at offset `0x1f8`,
an instance and a context pointer. It tests the returned tag against `0x1a2`.

1. Look up the instance ID. The small representation uses a deque of
   152-byte entries with the value at +24. The tree result supplies a
   value base and index with stride 128. A miss returns message tag
   `0x191`. On a hit the eager `ok_or` error is dropped.
2. Reject a negative first word at template +80. Otherwise validate
   the variables at instance +24 and check names with mode zero.
   Either failure propagates the full 112-byte result.
3. Prefix the two original side strings at +80 and +104 with `template:`.
   Call the builder and return its 48 bytes at result +8, the sides at
   +56 and a zero word at +104. Separating declaration and initialization
   of `names` and inlining `prefixed` reproduce the observed stack slots.

| Role | Node VA or slot → destination |
| --- | --- |
| Tree search, deque search | `0x35bee20`, `0x455c510` |
| Drop error, validate variables, check names | `0x44e0810`, `0x4491d50`, `0x4491be0` |
| Display prefix and borrowed side | `0x46dd7f0`, `0x44dbf70` |
| Format, build, drop pair | `0x64df6e8 → 0x141e3a0`, `0x44917e0`, `0x44e4f90` |
| Sized deallocation | `0x64df4a0 → 0x635de30` |
| `_Unwind_Resume` PLT and jump slot | `0x63f0a50`, `0x64ee178` |
| Invalid ID and wrong kind messages | `0x7d06af` (19 bytes), `0x7d2639` (45 bytes) |
| Prefix descriptor and format bytes | `0x6492f20 → 0x7db3eb` (9 bytes), `0x433517` (`c0 c0 00`) |

There is no direct panic call or source-location operand in this FDE.
The LSDA at `0x33b3e8` agrees with the emitted exception table. Unwinding
from the second format call at `0x448ea3c` releases the first string at
landing pad `0x448ebe4`. Unwinding from the builder at `0x448ea8a` drops
the pair at `0x448ebcc`. Both paths resume unwinding.

Only the caller body is claimed. The registry, result types, context and
field names are inferred. The helper models use a single tree leaf, a
keyword count check, simple placeholder replacement for length checks
and a fixture builder. The full validator, expansion rules, builder and
destructors remain separate work. The error destructor and opaque inputs
use `black_box` to retain the observed call boundaries. The allocator
module declares the jemalloc ABI for object emission. Tests use the system
allocator and inject panics at the two ownership boundaries.

## Offline reproduction

Use plain rustc 1.95.0 (`59807616e`, x86_64-unknown-linux-gnu), a system
linker for the tests, Bash, Python 3.10+ and standard GNU utilities.
Run from this directory with that compiler on PATH or set `RUSTC` to its
absolute path. No Cargo, external Python packages or checkout dependencies
are needed.

```sh
./check.sh /path/to/hl-node
sha256sum -c MANIFEST.sha256
```

[compare.py](compare.py) checks the input digest, ELF boundaries, call
destinations, relocation symbols, constants and exception records. It places
only the object RELA fields in memory using the destination plus the signed
addend minus the field VA. It compares every byte and checks that separate
one-byte changes to a call opcode and a placed GOT displacement each fail
at exactly the changed offset. The node is read only as data.

| SHA-256 | Input or result |
| --- | --- |
| `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` | hl-node #115 |
| `2fcff488bfd6c7575c68cfe29d81475e351991bb8262c85e466c0ec84166064c` | rustc body before placement, 70 differences |
| `6680e3c083ccc1b4a40d2cd8ce9afeb50c07c73782285240b7a3db9e18700e7a` | placed body and target, zero differences |

[offline.log](offline.log) records the comparison, two negative controls
and nine [behavior tests](src/tests.rs). Test timing is omitted for repeatability.
