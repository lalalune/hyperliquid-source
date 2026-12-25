# RE-012 #11361 · Positional Locus in a MessagePack checkpoint

**An array of 16 Locus values passes the selected reader's count checks.**
This assumes sufficient reader depth and successful child decodes. Element 0 is
Context. Element 5 is the chain enum. Both reach Exchange slot 0 with the same
offsets as on the named route. A 15-element array also has a success path,
with a default for the last child. An exact-16 integration rule would therefore
be a local restriction.

| Scope | Identity |
| --- | --- |
| Components | `abci` checkpoint input to `info-api`, issue #11361 |
| Target | Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105896032 bytes |
| SHA-256 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Source baseline | `b796ac147b2f6bf74a207912dc972869861e0ea7` following `2cc1c88305376be1866d2e250582178a9de8736b` |
| Result | Static observations and conditional data-flow inference. No node changes or gate request. |

At this baseline `StateFile::exchange_status_clocks` in
`src/node115-abci/src/state/state_file.rs` requires map-form Locus.
[Checkpoint](../RE-012-node115-i11361-status-checkpoint/README.md) and
[sparse Context](../RE-012-node115-i11361-status-context/README.md) establish
the inner projection. [Exchange forms](../RE-012-i11358-state-file-exchange-forms/README.md)
covers the outer entries and error cases.
[Absent fields](../RE-012-i11358-state-file-absent-fields/README.md) lists
length diagnostics. [Chain field](../RE-015-node115-locus-chain-field-and-gate/README.md)
already identifies the positional chain store. This packet joins the live
array count, child results, two success copies and both enclosing slots.

## Evidence

All instruction and data addresses are linked ELF VAs. FDE ends are exclusive.
Stack displacements are local to each reader. [Offline output](offline.log)
records the FDE/CIE locations, body digests, instruction bytes, table cells,
relocations, child calls in order, prefix outcomes and controls.

### Array entry and completion

The Locus FDE is `[0x332c430,0x333208d)`. The record at `0x6464530`
relocates to `0x794eba`, `struct Locus with 16 elements`. On a fresh marker,
table `0x73d2cc` entries `dc` and `dd` lead to `0x332d98c` and `0x332d938`.
They check the available length bytes and read big-endian u16 and u32 into
R12D. Thus `dc 00 10` and `dd 00 00 00 10` both supply 16. A short length
takes `0x332d9cc` to error result 2. Fixarray uses the low nibble and
`0x332c66f`. All three converge at `0x332c673`. The depth word at reader
`+0x22` must survive the zero check and decrement. The byte-payload visitor
`0x2fc21d0` is a different route.

Comparisons through index 5 use the total or a biased copy.
`0x332f35e..0x332f361` establishes `n - 6` at `rsp+0xf0` before reading
`chn`. The descriptor at `rsp+0xe8` holds the reader and this count.
Indices 6, 8–11 and 13–15 test and decrement its `+8` dword in wrappers.
Indices 7 and 12 do so inline at `0x332f3d7` and `0x3330f0c`. With 16,
the count goes from 10 to 1 before index 15 and to zero inside its wrapper.

| Declared count | Selected outcome after successful preceding values |
| --- | --- |
| 0–6, 8–13 | Length diagnostic with the count as operand, then result 2. |
| 7 | `0x332f3e0` takes the `uaR` default. Empty `blp` then gives operand 8 at `0x33317e1`. |
| 14 | `pmu` wrapper `0x3044cd0` returns tag 9 with zero presence. `0x333104d` leads to operand 14 at `0x33319ad` and formatter `0x2f7fe90` at `0x33319b2`. Cleanup reaches `0x332f754`, result 2. |
| 15 | `0x3331073` calls `0x3042550` with zero remaining. `0x3042569` jumps to `0x30425b0`, returning `0x8000000000000001`. Equality at `0x33312a6` selects default construction at `0x33312b0` and rejoins at `0x3331340`. |
| 16 | `0x304256b..0x304256d` consumes the last count. `0x304257a` calls `0x328f250` for `msc`. The selected ordinary payload passes `0x33310d1` and `0x33312ae` via `0x3331323`. A child error sentinel is incremented to `0x8000000000000002` and instead reaches result 2. |

Exhaustion means a shorter declared array. An encoded sixteenth value still
requires its decoder. These checks give no permission to treat nil, malformed
values or truncated payloads as omitted fields.

### Selected value types and transfers

The [named field table](../RE-008-locus-msgpack-fields-115/README.md) at
`0x73da1c`, duplicate names and matching child calls bind the two keys.
The Context FDE `[0x30d1c60,0x30d3ee7)` is reached at `0x332c6ad`
(`e8ae55daff`) with `rdi=rsp+0x600`, the same reader and EDX zero.
Its leading qword must differ from 2 at `0x332c6da`. The named call at
`0x332c805` uses `rsp+0xc70` instead. The positional result stages all
`0x80` bytes in five qwords plus an `0x58`-byte tail.

| Selected value | Decoder evidence | Positional Locus stack path and result |
| --- | --- | --- |
| `ctx.height`, Context index 2 | Map `0x30d2be9` and sequence `0x30d381c` call slot `0x64e2580` → `0x348e980`. Expected vtable `0x64625c0+0x18` → `0x38db960` references `u64`. The `cf` arm swaps eight bytes. Tag 9 supplies the qword. | `+0x628 → +0x1840 → +0x2e00 → +0x1c98`, result `+0x28`. |
| `ctx.time`, Context index 5 | `0x30d250b` and `0x30d38aa` call `0x3d4f3c0` → `0x2f6ca60` → `0x2f6fa30` with `Time`. The 12 bytes are packed date, seconds of day and nanoseconds. `prev_time` begins at `+0x6c`. | `+0x660 → +0x1878 → +0x2e38 → +0x1cd0`, result `+0x60`. The first eight bytes occupy the upper half of the load at `0x332db65`. The last four start the load at `0x332db3d`. |
| `chn`, Locus index 5 | `0x332f373` (`e8a868c0ff`) and map `0x332d195` call `0x2f35c20`. Canonical fixstr reaches `0x3183e50` at `0x2f35cee`, cached `a0` arm `0x31840aa` and name visitor `0x4682470` at `0x31842fb` on the successful string check. | Tag 9 at `+0x600`, payload byte at `+0x601` → R14B at `0x332f380`. Value 4 branches to length operand 5. `0x3331687` stores the byte at `+0x280a`, result `+0xb9a`. |

The name comparisons and second dispatch `0x644ea8` preserve
`Local=0`, `Sandbox=1`, `Testnet=2`, `Mainnet=3`. The restricted wire
profile uses `a5` or `a7` and the exact spelling. The one-byte discriminator
is the decoded representation. See [chain codec](../RE-015-chain-codec-115/README.md),
[positional clocks](../RE-009-node115-positional-context-clock-pair/README.md)
and [Time values](../RE-012-i11358-state-file-times/README.md).

`0x3331588` copies `0xa10` bytes from `+0x2e00` to `+0x1c98`.
Zero remaining at `0x3331698` selects `0x333170b`, copying `0xba0` bytes
from `+0x1c70` to `+0xc70`. After depth restoration `0x333172f` jumps
to `0x332e022`. `0x332e02a` copies `0xba0` bytes to RBX, the caller's
output. The indirect slot `0x64df508` binds dynsym 7, `memcpy`.

### Exchange slot 0

Both parents reject a leading qword of 2. The three selected values fit
inside the separately copied tail `[+0x28,+0xba0)`.

* **Named** — `0x32cb0dc` enters `[0x2fd7260,0x2fe66a2)`. Table
  `0x655820[0]` selects `0x2fd78c1`, with duplicate text `locus`.
  `0x2fd78dc` receives the child at `+0xb38`. The `0xb78`-byte copies at
  `0x2fd7927` and `0x2fd77cf` take `+0xb60 → +0x1f40 → +0x4b60`,
  relative to `+0x4b38`. On selected completion the `0xba0` copies at
  `0x2fda886` and `0x2fe4664` precede the `0x10e8` output copy at
  `0x2fe4c65`. The wrapper moves the tail from `+0x4088` to `+0x9820`.
* **Positional** — `[0x32caf70,0x32d0916)` decrements the outer count
  before `0x32cb193` receives the first child at `+0x1098`. The non-2
  edge `0x32cb1c1 → 0x32cb457` copies `+0x10c0 → +0x7258` at
  `0x32cb46f`, relative to `+0x7230`. R15 retains that tail pointer
  through `0x32cff20`. `0x32cff23` copies to `+0xcb58` and `0x32cbe93`
  copies `0x10c0` bytes to `+0x4088`, relative to `+0x4060`.

On their respective normal completions the `0x27a8` transfers preserve the
same coordinates through `0x32cb7ac/0x32cb870` and `0x32ccb73/0x32ccba2`.

## Reproduce

From the repository root on Linux x86-64 with Python 3.14.10 and Capstone
5.0.7, x86-64 Intel syntax, and the pinned local ELF, run the following.

```sh
set -eu
p=research/work-items/RE-012-node115-i11361-positional-locus
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
```

[verify.py](verify.py) reuses `tools/elf_index.py` and
`tools/fde_extents.py`. It checks the SHA-256 and reads 37 selected FDEs
through their actual CIE encodings and PC-relative starts and extents.
It follows selected direct branches with normal call returns, checks
count operations and exhaustion sentinels, and pairs stack transfers by
register, displacement and width. Three direct CFG checks exclude register
writes between the specified endpoints, assuming callee-saved registers
survive. All 32 independently changed instruction encodings in memory were
rejected after authentication. The unmodified checks passed again.

## Limits

The static paths assume successful child decodes and cleanup, ordinary
nonaliasing buffers and the observed imports. They establish selected
transfers into both enclosing Exchange layouts. They do not establish
full reader behavior, oversized array semantics, complete child defaults
or whole-checkpoint validity.

[The integrated checkpoint tests](../RE-012-node115-i11361-positional-exchange/README.md#in-process-integration-for-11361)
exercise 15- and 16-element Locus arrays, including independent height,
current time and chain checks. The test for a 17th element is limited to
the local framing reader. No captured execution or gate change.
