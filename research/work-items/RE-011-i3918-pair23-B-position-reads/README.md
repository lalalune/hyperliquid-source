# RE-011 #3918 B · What do position reads return on a state miss?

Component `evm`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `979e2fa219541d989738686f494d3d5c00d0d557` and the
[paired Rust change](../RE-011-i3918-pair23-A-position-lookup/README.md).
All target addresses are unre-based ELF VAs with exclusive ends. Static
analysis and offline execution of independently authored Rust only.

A missing user or a missing position produces five ABI words. The first
three are zero. The fourth is the first margin tier's leverage capped at
20, or 3 if the tier map is empty. The fifth is one for nonzero market
mode and zero otherwise. This interpretation assumes valid, immutable
maps and normally returning allocation, initialization and cleanup.

## Evidence

Change types: non-ui

Proof of change: [audit.log](audit.log) contains raw instructions, file
offsets, hashes, FDE/CIE and LSDA coordinates, direct references, loader
relocations, table entries and corruption controls. [defaults.rs](defaults.rs)
uses the audited built-in values and synthetic custom tables to check
the full 160-byte response, gas and provider fallback.

Test results: [before.log](before.log) and [after.log](after.log) give the
same outcome in both debug and release per build. The earlier source
forwarded all 3,600 built-in and 2,304 custom cases. The staged source
matched all 5,904 and forwarded none. It refused all 14 inconsistent
captures, compared with zero before. Counts are per profile.

Runtime logs: [static extraction](audit.log), [baseline](before.log)
and [candidate](after.log). No private or live state is used.

### How the reads reach the lookup

The table at `0x646e4e0` has 21 distinct 20-byte keys, 32-byte stride
and callback pointers at +24. The dispatcher compares two full keys,
branches to `0x38be246` and `0x38be257`, checks the disabled set and
calls `[rax+24]` at `0x38be477` on the enabled path.

| Key | RELATIVE slot | Callback FDE | Descriptor | Call to 0x38bebf0 |
| --- | --- | --- | --- | --- |
| 0x0800 | 0x646e4f8 | 0x38e1060..0x38e1756 | (address,uint16) at 0x79f560 | 0x38e139a |
| 0x0813 | 0x646e518 | 0x38e41f0..0x38e487c | (address,uint32) at 0x79f980 | 0x38e44d2 |

The two calls are the only E8/E9 matches in the entire .text section for
these three entrypoints. Both land on decoded instruction boundaries.
The table slots above are their only incoming R_X86_64_RELATIVE records.
Other forms of indirect calls are outside the scan. Both callbacks
check length at most 2,000 and charge 1,000 + 33 times input length
before decoding. They accept trailing bytes. Final gas is 6,280 + 33
times input length for the five-word output. Short or invalid tuples
produce `Invalid input`. See the [prior input analysis](../RE-011-i3918-precompile-routing/position-inputs/README.md).

The helper splits the unsigned asset ID at 10,000, checks the outer
length, selects a 0x510-byte row, then checks the market count at +16.
Either miss yields error tag 100 before lookup. On admission, `0x38bec7f`
passes row+0x60 to `0x4716be0`. A singleton compares all 20 bytes at
entry+0x80. Larger maps call `0x4717440` with the two key words at
row+0x98 and row+0xa0. The search at `0x3ee6740` uses the top seven hash
bits, scans 16 lanes, checks indices against the user count, and compares
all 20 address bytes in 0x98-byte entries before testing for an empty
lane. Addresses and field names are interpretations of those operands.

### What the earlier helper comparison left open

The [helper packet](../RE-011-node115-position-38bebf0/README.md)
lists a location and vtable in reverse order. The pointer at
`0x648b990` resolves to 37 bytes of `l1/src/dex_registry/clearinghouses.rs`
with line 11, column 29. The object at `0x648c5f8` instead has drop
`0x44e0810`, size 112, alignment 16 and method `0x46ef6d0`. Similarly
`0x648c4c0` points to `std/src/sync/once.rs` line 219, column 20, and
`0x648c498` contains a closure vtable. The earlier evidence is preserved.

1. The load at `0x38bec90` tests the Once word at `0x64fdaf8` even
   on a user hit. On the cold path the +24 slot of that closure vtable
   selects `0x44dd1b0`. Its `call [rbx]` uses the initializer at
   `0x64fda80`, relocated to `0x44e9f40`. The first four output words
   are (0, 8, 0, 0), so the default user's position deque is empty.
   At `0x38beca8` an actual user pointer takes precedence.
2. The indirect call through `0x64e7b48` reaches `0x42051d0`.
   Only capacity 2^63 takes the tree branch. Otherwise `0x455cb20`
   searches a wrapped sequence of 72-byte entries. On success the
   logical index plus head is reduced by capacity at most once. The
   64-byte value starts eight bytes after the key. Both storage forms
   share the miss at `0x42052bf`, calling `0x420adb0`.
3. That helper verifies group equality at row+0x50 and market bounds.
   The 32-byte metadata row contains the u32 table ID at +24 and mode
   byte at +28. Its call through `0x64e6dc0` resolves to `0x3c43150`.
   A group mismatch or missing custom table takes the unwrap path
   (`l1/src/perp_meta.rs` at 163:38 or 247:72). An offline refusal
   models an inconsistent capture without reproducing a native panic.
4. For IDs below 50, the resolver chooses `0x64fb8f0 + 32 * id`.
   The initial relocation selects `0x38dfb50`. The fill at
   `0x38dfba0` repeats (0, 8, 0, 0). The loop starts at 1 and
   tests the saved index against 255, so slot zero stays empty.
   The index byte at `0x38dfc66` becomes the single tier's leverage.
   The [initializer analysis](../RE-007-risk-builtin-tier-init/README.md)
   covers insertion, collection and conversion. These helper internals
   are assumed here.
5. For IDs at least 50 the custom map at row+0x30 uses either u32
   keys starting at tree node+0x2c8 (length +0x2f6, edges +0x2f8) or
   a 72-byte deque searched through `0x4556c50`. Values are 64 bytes.
   At `0x3c43272` the selected tier map begins at value+24.
6. From `0x420ae12` the first tier is the leftmost tree value
   (edge +0x1c8, length +0x1c2) or the first logical deque value
   (40-byte entry, value +8). Empty cases load 3. At `0x420aee1`
   a dword is read at value+24 but only the low byte determines
   leverage. The cap is 20. The branch at `0x420aef1` tests the mode
   byte. Projection through `0x38bedde..0x38bedfb` selects zero for
   the absent signed field. The callbacks sign-extend words one and
   three and zero-extend the remaining words.

## Reproduce

At repository root, Python 3.12.14, Capstone 5.0.7, Bash and Rust 1.95.0.
The logged host is aarch64-apple-darwin. Only the static evidence uses
Linux x86-64 instructions. The comparison compiles `src/evm` with
its existing Cargo.lock and default debug/release flags, then links
the packet probe with rustc. Use a fresh output directory per revision.

```sh
p=research/work-items/RE-011-i3918-pair23-B-position-reads
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/audit.py" | diff -u "$p/audit.log" -
export CARGO_TARGET_DIR="$(mktemp -d)"
bash "$p/check.sh" src/evm > "$CARGO_TARGET_DIR/after.log"
diff -u "$p/after.log" "$CARGO_TARGET_DIR/after.log"
```

For the baseline, pass the baseline checkout's `src/evm` path instead,
use another empty output directory and compare with `before.log`.
Exit 1 is expected on that revision. The probes cover no user, a
different user and a matching empty user. Each uses both suffixes,
two modes, 64 and 67 input bytes, and exact gas, one below and maximum.
All 50 built-ins and two custom IDs (50 and 0x80000001) are covered.
The custom fixtures use both table layouts and eight choices of
tier form or value. They specify selected bytes only.

## Comparison and limits

The existing 651-byte helper object has 567 raw-equal bytes and
559/559 equal outside its 23 four-byte PC32, PLT32 and GOTPCREL
fields. The audit checks the 16 distinct symbol destinations for
consistency. Negative controls shift eight loader destinations,
flip one non-relocation byte, remove one mask, truncate one byte
and alter one repeated-symbol operand. All twelve are detected.
No new placement or linked-body identity is claimed.

The 21 callback FDEs total 43,321 bytes. The baseline comparison
list in `docs/PROGRESS.md` covers 0x0801, 0x0803, 0x0805 through
0x0809, 0x080e and 0x0810 (11,950 bytes). The other 12 include
both reads here, 3,458 of the 31,371 missing bytes. No gate or
comparison registration is requested. The synthetic captures cannot
establish authenticated transaction or block replay, fork identity,
all hash probes, cold initialization, unwinding, or whole-ELF identity.
A missing index or absent metadata in a legacy snapshot can still
require the caller's provider. Next compare the complete 0x0813
callback including cold decode errors and both output drop targets.
