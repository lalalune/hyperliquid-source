# RE-004 #3908: quantity adapter output ABI and decimal ownership

Component: assets, bounded cross-component conversion adapter evidence.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `30b0073104b5a4cc04e3615ac38d2c1d1941c382`.
Fetched reference: `a3b36188d` (full revision in verification.log).
New authored Python/Rust/docs: MIT. No gate or whole-function identity claim.

## Missing proof resolved

The prior `RE-004-i3908-assets-ownership-shared-scale` packet stopped at the
optional spot-price staging boundary. This packet follows that value through
the helper call and the successful output construction, identifies all output
slots, and separates three optional quantities from the independent rate and
amount fields. It also establishes the different decimal source used by the
last conversion. These are observations of instructions, not recovered source
type or business-field names.

The enclosing actual FDE is `[0x2f0f3b0,0x2f0f93a)`: 1,418 bytes, 311 decoded
instructions, CIE `0xca6ed8`, FDE `0xda51dc`, no LSDA pointer. All addresses
are ELF VAs; this text's file offsets are VA minus `0x1000`; the two tables'
file offsets equal their VAs. No masks or original machine-code execution.

`r15` receives the first argument (output address) at `0x2f0f3ca`, is saved
at `rsp+0x10` before temporary reuse, and restored at `0x2f0f77b`. Both
return routes copy it to RAX at `0x2f0f7ab`. There are exactly 13 stores
through R15 in this FDE: one failure-tag store, then twelve success stores.
This is a complete local store census, not proof of callers' allocation size.

| Output byte offset | Successful output source/meaning |
| --- | --- |
| `+0x00` | qword tag 1 |
| `+0x08` | bounded integer ratio converted to binary64 and divided by 10^14 |
| `+0x10`, `+0x18` | presence at `rsp+8`, value at `rsp+0x50`: prior spot-search conversion |
| `+0x20`, `+0x28` | presence at `rsp+0x20`, value at `rsp+0x60`: second product conversion |
| `+0x30`, `+0x38` | presence at `rsp+0x28`, value at `rsp+0x70`: first product conversion |
| `+0x40` | helper `0x36a0d80` result, preserved at `rsp+0x38` |
| `+0x48` | `(1 - u64(handle+0x78)/10^14) * (helper_result * output[+0x08])` |
| `+0x50` | `u64(element+0x18) / decimal_table[token_row+0x49]` |
| `+0x58` | `u64(element+8)/10^14` if **32-bit** element tag is 1, otherwise positive zero |

The handle is the incoming third argument saved at `rsp+0x18`; the element
is the join-selected pointer in R13. They are distinct provenances. The
metadata pointer is the fourth argument, saved at `rsp+0x40`. The token key
is the original second argument saved at `rsp` on both join arms.

The two earlier product conversions take floor(u128 product / 10^14),
then convert the fitting u64 quotient to double and divide by the requested
token's `+0x49` decimal table entry. First product fields are element
`+0x40 * +0x58`; second are `+0x78 * +0x60`. Their presence words start at
zero and become one after successful conversion. The first presence/value
pair is written **after** the second pair in the output layout. This ordering
is important for a future reconstruction of this ABI.

At `0x2f0f7a4`, the failure path writes **only** qword tag 2 and returns.
Do not zero or read the remaining payload based on that path. On the success
path the three value slots are copied even when their presence is zero;
those absent payloads can originate in uninitialized stack storage. The
semantic projection treats them as unspecified, not zero or a valid float.
Tag 1 on the outer result does not require each inner presence word to be 1.
This is a layout observation, not a claim that these are standard Rust enum
names or a stable public ABI.

## Data and control-flow closure

The late token bound (`0x2f0f7de` / `0x2f0f7f7`) precedes the token-row read;
out-of-bounds goes to `0x2f0f913`, not the tag-2 return. The row has stride
`0x158`; the last conversion loads its **byte +0x49**, without the prior
spot conversion's quote-zero/base-row subtraction. The complete 256-entry
table at `0x7cab68` equals the earlier `0x643528` table byte-for-byte and is
successive binary64 multiplication by ten. Local table references are
`0x2f0f508`, `0x2f0f5b0`, `0x2f0f877`. This is a three-reference census in
this FDE only; no global table-use count is claimed.

The zero-ratio arm (`0x2f0f7c0`) and the bounded-ratio arm (`0x2f0f7c6`)
join at `0x2f0f7d5`. The latter chooses the unsigned minimum with 10^14,
so its signed integer-to-double instruction is safe for this bounded input.
The three other u64 conversions use the pinned 2^52/2^84 lane constants,
not signed conversion. The output adjustment does **not** clamp the
`1 - handle_field/10^14` factor; oversized fixtures yield negative results.
Its multiply order is helper times ratio, then times that factor.
There are no calls in the success-tail region `[0x2f0f7c0,0x2f0f913)`.
The helper call and all indirect call slots in the FDE resolve via relative
relocations in observations.json. Arithmetic before the selected tail and
panic helpers are not newly reconstructed here.

## Overlap, ownership and reproduction

Consulted prior shared-scale packet, `RE-006-node115-join-callee`, and
`RE-006-node115-join-helper-element`: the latter distinguishes result stores
from element stores, but does not recover this output layout or late decimal
selection. Reviewed fetched main changes for assets/quantity/join packets and
searched selected tail addresses there. Catalogue assets scope and the empty
seed record were consulted; no ownership is inferred from a seed. Shared
metadata/table consumption still does not identify the entire caller's source
module. No old packet, source, registry or generated file is changed.

From repository root, with pinned rustc 1.95, capstone, pyelftools and binutils:

```sh
p=research/work-items/RE-004-i3908-assets-ownership-result-layout
PYTHONDONTWRITEBYTECODE=1 python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--record` explicitly regenerates observations and the compact raw instruction
selection. Replay authenticates the target, parses actual FDEs, compares
recorded full-body hash, completely decodes that body, checks 59 instruction
anchors, output stores, data constants, table contents, local references and
relocations. Raw output preserves the tail and selected earlier anchors;
it is not a whole-node dump. Six corruption controls bypass the outer digest
and reject changes to the outer tag, optional destination, tag comparison,
decimal field, table entry and bound branch.

Independent `tail.rs` builds sequentially at opt levels 0 and 3. Neither
build receives target bytes. Each produces five numerical outputs for
28,672 fixtures (256 decimals, seven unsigned magnitudes including 2^53
neighbors/2^63/u64::MAX, four tags, four bounded ratios). Python independently
projects the statically established formulas and checks every output bit.
This tests a numerical projection with ordinary nearest-even binary64, a
fixed finite helper result 0.125 and already-admitted ratio inputs. It does
not execute/emulate the target, prove earlier arithmetic admission, cover
all helper results/NaNs, encode absent payloads, or establish machine-code
identity. No normalization or aligned-byte metric is used.

## Verification and remaining gaps

`verification.log` records exact commands and versions. `make doctor verify`,
`make reproduce`, focused replay, both Rust builds, six negative controls and
manifest checks pass. Verbose make logs remain under ignored work/. An initial
checker error attempted to format the null LSDA as an integer; the checker now
preserves null and reran successfully. Full suite/catalogue are coordinator
work. No captured executable, external service or public network was used;
the only networking was the authorized origin fetch.

Remaining: caller ownership, field names, complete pre-tail arithmetic/error
admission, element builders, caller consumers, helper closure and full node
identity. No acceptance gate changes. Next follow callers of `0x2f0f3b0` to
identify which consumers inspect the three presence words and which output
fields they expose; preserve the failure tag and unspecified payload rules.
