# RE-007 #3920 · Spot-token deployment and registration

The three DEX request forwarders converge on a single registration function.
This packet covers that function from its first instruction through its two
exception landing pads. It includes one new first-party `dex-registry`
comparison and requests no component gate change.

| Input | Identity |
| --- | --- |
| Linux x86-64 node #115 | `artifacts/node/115/hl-node` |
| SHA-256 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Source baseline | `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07` |
| ELF VA, half-open | `0x3c48b40..0x3c49212` |
| Text file offset | `0x3c47b40`, 1,746 bytes |
| FDE / CIE / LSDA VAs | `0x1244670` / `0x103d604` / `0x2f8774` |
| Target body SHA-256 | `84d1f30971a26651e016176591a20c9d4964b05280d28204ad04f738e74163b8` |
| Object body SHA-256 | `2d52ce6830ee5e01757335357499930f76fe088a9ea0bc68a38b71836b14db26` |

## Reproduce

From the repository root, use Python 3 with Capstone 5.0.7, Rust 1.95.0,
the `x86_64-unknown-linux-gnu` standard library and a POSIX `true` command.
The repo must contain the authenticated ELF and the local sources referenced
in `support.json`. No network or node execution is involved.

```sh
cd research/work-items/RE-007-i3920-deploy-check
cargo +1.95.0 test --jobs 1 --offline --release --locked --target-dir "$(mktemp -d)" -- --test-threads=1
python3 -B verify.py
```

The tests run the independently written Rust on synthetic inputs with the
host allocator. `verify.py` reads the ELF statically, builds twice in separate
temporary workspaces, builds the negative control, and compares all three
checked-in captures. `--write` regenerates those captures. `--registration FILE`
emits a registry delta for the object. The offline log records the actual
host and commands with local paths abbreviated.

The comparison build uses Cargo release, opt-level 3, 16 codegen units,
ThinLTO, checked integer overflow, v0 symbol mangling, `--cfg comparison`
and saved post-LTO objects. `-Clinker=true` deliberately ends after code
generation. This is an object comparison. The caller and external helper
interfaces keep Rust calling conventions. The object-only allocator uses
the size-aware jemalloc interfaces also observed in
[the L1Map scan packet](../RE-007-i3920-l1map-scan-collect-partial/scan.rs).
The two separate-unit calls for asset lookup and the bootstrap name use
external Rust declarations in that configuration. The executable tests
exercise the corresponding local implementations.

## Measurements

| Check | Result |
| --- | ---: |
| Complete FDE, sole complete STT_FUNC in its section | 1,746 / 1,746 bytes |
| Contiguous decoded instructions | 357 / 357 |
| Raw object bytes equal | 1,626 / 1,746 |
| Equal bytes outside emitted relocation fields | 1,618 / 1,618 |
| PC32 data, PLT32 call, GOTPCREL call | 12 + 10 + 10 fields |
| Field width, addend | 4 bytes, -4 throughout |
| Replayed at declared target addresses | 1,746 / 1,746 |
| Existing caller and helper windows independently rechecked | 17 / 17 |
| Unit tests, including three imported map tests | 14 / 14 |

`body.bin` is the raw compiler object section and is the sole registry
candidate. `records.json` preserves the comparison offsets, every relocation,
destinations, dynamic slots, request stores, supporting comparisons and
exception records. `target.asm` retains the full static decode including
the original instruction bytes. The target digest binds the input before
any comparison. No instruction, alignment, local branch or immediate is
masked. All 32 object fields are zero before placement. Eight of their 128
bytes happen to agree with the linked image.

The verifier independently decodes the object and target and requires the
same RIP or direct-call operand sites as the object relocation table. Every
internal jump must land on an instruction boundary. The exported verifier
uses symbol paths or complete constant contents to select a destination
from a declared address map. It applies the signed PC-relative difference
to a copy of the object, checks the target destinations separately and
requires equal bytes. This last result assumes the stated placement. It
does not predict whole-program addresses.

## Observations from #115

The `.rela.dyn` relative relocation on `0x64e7d08` names `0x3c48b40`.
A complete `.text` scan finds three `ff 15 disp32` calls to that slot.
Their enclosing 602-byte FDEs start at `0x2c54de0`, `0x55c7640` and
`0x55c78a0`. The sites are `0x2c54fa9`, `0x55c7809` and `0x55c7a69`.
For each, 13 final stores cover the first 113 bytes of a request at
`rsp+0x40`. The forwarder passes that address in RDX, the state projection
in RSI and the result pointer in RDI. This agrees with the
[forwarder reconstruction](../RE-007-node115-dex-registry-request-forward/README.md).
Other indirect dispatch mechanisms remain outside this scan.

| Request offset | Interpretation used by the Rust caller |
| --- | --- |
| +0x00 | Owned spec, String and decimals at +0x18 and +0x19 |
| +0x20 | Perpetual asset metadata reference |
| +0x28, +0x30 | Two gas words |
| +0x38, +0x40 | Optional full-name pointer and byte length |
| +0x48 | Fee share |
| +0x50 | Three time words, 12 bytes |
| +0x5c, +0x5d | Presence discriminant and 20-byte owner |

The struct rounds to 120 bytes at this ABI. The following order matters
when several conditions hold at once. Static failures write tag `0xee`,
a pointer at result +8 and a length at +16.

| VA or range | Operation |
| --- | --- |
| `0x3c48b82..0x3c48be8` | An optional full name takes 1 through 50 UTF-8 bytes. The fee ceiling is 100,000. |
| `0x3c48c10..0x3c48c4c` | An existing perpetual name rejects the request. A failed lookup drops its owned error through `0x42320d0` and continues. |
| `0x3c48c4c..0x3c48ca0` | After the first token, size decimals must be at most 5 and wei decimals at least size decimals plus 5. |
| `0x3c48caa..0x3c48cdd` | Exact HYPE with a present deployer fails. |
| `0x3c48ce1..0x3c48db1` | Index zero requires USDC with 8 and 8 decimals. Index one requires the exact name PURR. |
| `0x3c48db1..0x3c48eb1` | Later PURR, USDC, USDT, USDH, USD, HL-prefixed names and HYP-prefixed names other than HYPE require a reservation. The deployer tag must equal one and all 20 bytes must match. |
| `0x3c48ec1..0x3c48f44` | A zero flag at state +0x358 enables the duplicate scan. The length at +0x28, also the new index, must be at most 99,998. |
| `0x3c48f70..0x3c49019` | Hash the spec/index pair, keep its first 16 bytes and open the ID map at +0x268. Reject occupied IDs, insert a vacant index and access the stored value. Remove the name from the reservation map at +0x2a8. |
| `0x3c49019..0x3c491cd` | Own the optional full name, initialize the 344-byte record and push it into the vector at state +0x18. Success stores the old length at result +8 and tag `0x1a2`. |

The success path answers the index-update question left open in
[the ID derivation](../RE-005-node115-token-id-derivation/README.md).
The length at +0x28 is the length of the vector passed to
[`Vec<TokenInfo>::push`](../RE-004-i3908-token-info-push/README.md).
The checked Rust implementation uses
[the token ID crate](../../../src/node115-token-id/src/lib.rs) and
[the hybrid map](../../../src/node115-base/src/l1_map.rs). Its record
projection follows the [decoder's field list](../RE-004-node115-token-info-decoders/harness/l/src/trackers.rs).
The partial 112-byte error model retains the String and nested variants
from [the error drop model](../RE-001-i3925-vaults-error-drop/src/tags.rs)
and the observed static error payload. Only the lookup miss and static
errors are constructed in this path. Opaque fields denote intervening
state or unobserved variants. Their underlying types, private names and
the layout of the complete enclosing state remain inferred.

### Binding and cleanup

`support.json` records the previously registered source slices, hashes and
mask pointers. The verifier replays those source comparisons against exact
target FDEs. The nine local destinations cover error drop, owner lookup,
name scan, pair digest, map entry, vacant insertion, occupied access, removal
and vector push. Five GOT destinations reach the two asset/bootstrap
helpers, allocation, sized deallocation and allocation failure. The remaining
GOT calls name `bcmp` and `memcpy` through GLOB_DAT. The last direct call
reaches the `_Unwind_Resume` PLT stub at `0x63f0a50`, which jumps through
JUMP_SLOT `0x64ee178`. Twelve literal sections agree with the referenced
target data in full. The comparison proves these caller edges and replays
the existing helper windows. It does not establish the runtime shared
library implementations or recursively prove every helper dependency.

The exception comparison resolves the CIE personality and FDE LSDA pointer
with `tools/unwind_compare_115.py`. The CFI bytes including padding, CIE,
personality, LSDA bytes and type entries agree. The call-site table gives
`[200,1241)` a cleanup at +1692 and `[1307,1316)` one at +1712.
The first reads the moved spec's capacity and pointer at stack +0x10 and
+0x18. The second reads +0x30 and +0x40 after the move. Both skip freeing
zero capacity, otherwise dispatch sized deallocation at `0x3c49204`,
and resume at `0x3c4920d`. The trailing range `[1316,1746)` has no landing
pad. These are static observations. The host overflow test exercises
unwinding of the safe lookup implementation on synthetic input.

## Negative results and limits

The alternative presence check using `is_some_and` also builds to 1,746
bytes. At `0x3c48e5c` it emits a bit test followed by a zero branch.
The image compares the discriminant with one and branches on inequality.
The control leaves three unequal fixed bytes at offsets 797, 798 and 800.
The retained `repr(u8)` projection reads only its initialized tag and
keeps the HYPE presence check separate. The source cannot be used to
construct invalid enum discriminants. A by-value key experiment with the
repository map emitted an extra key copy and a 1,755-byte body. Passing
the key by reference to the entry boundary reproduced the observed frame.

The verifier flips one bit at each of 1,746 byte positions. The fixed-byte
check rejects the 1,618 outside the masks. The placement check rejects
all 1,746. It also rejects a one-byte start shift, all 32 individual
destination shifts and changed CFI, CIE and LSDA bytes. The synthetic
suite tests both bootstrap indices, decimal and fee limits, UTF-8 byte
lengths, owner mismatches in the first 16 and last four bytes, duplicate
and occupied-ID rejection, the last admitted index, map transitions and
the published ID corpus anchor.

This result is confined to the stated FDE. It provides no full node build,
component identity claim, runtime failure injection into the captured
program or proof of unknown field types. The next independent question
is how the upstream state transition chooses the +0x358 duplicate-name flag.
