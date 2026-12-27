# RE-001 #3925 · Does 0x3694920 identify a BOLE UserState receiver?

**Keep the published R7 decision.** The registry retains `vaults` weakly for
these 649 bytes. The best semantic lead is `l1-shared`. The new bound is that
every observed use of the user pointer, including the ring search, fits the
first 32 bytes of a 56-byte user value. A reference to the map at offset zero
and a reference to its enclosing state have the same address here. Neither
R4 nor the other [ownership rules](../RE-001-node115-ownership-rules/rules.md)
establishes a move. The weak row gives no proof of vaults ownership either.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `3a2ab957b183a2955a8848616ff36a956d078d9c`. MIT. ELF virtual addresses
and hex displacements, half-open ranges. Static research only.

## Independent witnesses

1. **Locate the split.** Follow the [named reader](../RE-001-node115-foundation-rmp-bole-rows/)
   from `0x3743e90` (User) into `0x306f9f0`. The relocated text at the
   `0x3070ca4` reference says `struct UserState with 2 elements`. Duplicate-key
   paths at `0x3071017` and `0x3070fb9` distinguish `t` and `o`. The reader for
   `t` goes through `0x33c42b0` to `0x3738070`, which passes BoleToken and LegMap.
   On the two-element sequence success path, [verify.py](verify.py) follows the
   individual byte origins from the second payload at frame +0x78 after
   `0x3070409` through `0x30708d6` and `0x3070b94`. They reach output
   [0,0x20) in order. The separate saved lanes reach [0x20,0x38).
   A useful caution is `0x36923b0`. Its o/t writer has the same split and a
   40-byte inner stride, yet `0x417cdea` passes **SideMap**. The layout alone
   cannot supply a nominal LegMap identification. Whether those names refer
   to related representations remains open.
2. **Connect the file to actual fields.** Both relocated Locations for
   `l1/src/bole/user_state.rs:239:44` lead to the eight functions in the
   published R5a ruling. All eight load RDX for a call to `0x36a0040`, where
   the reserve words +0x58 and +0x78 participate in products at `0x36a0055`
   and `0x36a00c2..0x36a00ca`. All eight also call `0x36945b0`, six call
   `0x36939f0`. [offline.log](offline.log) gives each site. In two layouts,
   `0x2bb98a0` and `0x548ebd0`, the old state is saved, and the extra 16+8
   bytes from +0x20 are copied to frame +0x68 and +0x78 above the map at
   +0x48. The latter address goes to both helpers in RDI. The paired helper
   gets the old pointer in RSI too. The copies corroborate one pattern.
3. **Compare operations.** Among 19 FDEs with an E8/E9 reference to the
   40-byte ring search `0x455b7b0`, only three also have an indexed qword
   load at +0x58 and a 10¹⁴ immediate. For a Boolean flag, all three select
   lane `flag XOR 1`, leg word `8 + 16*lane` and reserve word `88 + 32*lane`
   (decimal, relative to values after the key). Their products reach the
   same division slot `0x64dfaf8`. The check below uses the other bodies
   independently of the disputed one.

| FDE | Reserve read | Leg read | Distinction |
|---|---|---|---|
| 0x36939f0 | 0x3693a17 | 0x3693af5 | One user and a preselected reserve, additional threshold call |
| 0x36945b0 | 0x36945e8 | 0x36946df, 0x369484d | Two user inputs against one reserve |
| 0x3694920 | 0x3694a3b | 0x3694b17 | Looks up both values by the same RDX key, returns a conversion |

## What the disputed body can distinguish

The only E8/E9 hit is `0x44a9687`. At `0x44a95da` the caller uses slot
`0x64e6498` for `0x369a210` (20-byte key, store +0x88, tree value stride
0x38, ring stride 0x50 with value at +0x18, default on miss). On the
conversion path RSI holds that result, R8 is store +0x58 and EDX and ECX
are zero. The caller itself searches the same prefix before the call.

The verifier follows register aliases of both arguments down both branch
successors throughout `[0x3694920,0x3694ba9)` and both search FDEs
`0x4556410` and `0x455b7b0`. It checks coverage of every non-NOP instruction
and rejects unhandled pointer uses. Each pointer has six direct qword reads
and five more in its search, all at offsets 0, 8, 16 or 24. Tree and ring
backing storage is separate. With valid, disjoint storage and the normal
SysV register convention, changing only the 24 trailing bytes cannot affect
these accesses. The division call has no tagged argument. This is a static
pointer bound, excluding unwinding, malformed aliases and runtime behavior.

**Why the lead stops here.** R1 has no name or complete UserState field set
in this FDE. R2–R3 do not account for the paired conversion. The map key
and lanes identify the BOLE operation, but even the actual lookup pointer
cannot distinguish a method on the outer record from a helper taking two
maps. The earlier [compiled probe](../RE-001-i3925-vaults-holding-value/harness/l1/src/vault_amount.rs)
uses exactly that second signature. The special Exchange caller test does
not establish this receiver. R5a's line accompanies a reserve check in
other bodies. The disputed body has only a division-slot RIP reference.
There is no P ruling and no equal FDE candidate among the 32 other
649-byte bodies, all with different instruction counts. R5 and R6 supply
leads only. An independent declaration or type-specific reference tying
this exact operation to the outer receiver would justify revisiting R4.

## Provenance and replay

The [handler review](../RE-001-i3925-vaults-handler-owners/) and
[shared-input replay](../RE-001-i3925-vaults-bole-receiver/) are prior evidence.
The latter's rounding and missing-leg differences stand. Its comparison
`0x3692f30` is itself R7 weak in `effects.tsv`. The active
`research/byte-windows/vaults-lead.json` row retains the original 639/649
raw match and prior 649/649 placement. The separate
[617-byte attempt](../RE-001-i3925-vaults-conversion-branches/) remains an
extent mismatch. No new placement, mask, match, owner edit or gate credit.

Captured on Darwin arm64 with CPython 3.12.14, Capstone 5.0.7 (x86-64
Intel detail) and pyelftools 0.33. The verifier cross-checks the header
index against PC-relative FDEs, resolves RELATIVE slots, and confirms
E8/E9 and RIP-relative LEA RDX hits against decoded instructions. This
search cannot exclude computed calls or functions without FDEs. The seven
in-memory controls cross the header boundary in the body and search,
overlap the reader's tail, change a peer leg, and perturb the disputed
reserve, leg and side. Each must fail for its specific reason.

From the repository root after integration, or set P to the absolute packet
directory and add `--root "$R"` for an isolated read-only checkout R.

```sh
P=research/work-items/RE-001-node115-vault-bole-dec27
python3 -B "$P/verify.py" | cmp - "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The capture command was `python3 -B "$P/verify.py" --root "$R" --emit > "$P/offline.log"`.
Normal replay also checks the exact three-entry manifest and compares the full log.
