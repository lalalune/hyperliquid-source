# RE-006 #3915 · Optional time in force and order ID in pretty JSON

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference dd7786539d. Can the two field writers be rebuilt with their
by-value inputs, including the absent time-in-force case? Static only.
No gate change.

## Evidence

All addresses are ELF VAs in hex. Each row spans one complete .text FDE,
end exclusive. The callers in each row share that body.

| Field | FDE | Call sites | Equal before → after placement |
|---|---|---|---|
| Optional Tif | 260cdc0..260cedb | 25dc2b0+4b4, 25dd560+3af | 251 → 283 |
| Order ID | 44f43f0..44f44b1 | 449a510+2ad, 4499740+2ad | 162 → 193 |

The first pair loads ECX from byte +10d or +a5. RSI and EDX supply
`t` at 5f151e with length one or `tif` at 5f14a3 with length three.
Both paths call the same writer. At +56 the writer compares BL with
five. Equality leads to the four-byte store of `null` at +73. The
other arm zero-extends BL and calls [the lower Tif
writer](../RE-006-i3915-lower-tif-json/) at +87. Its five table entries
give Alo, Ioc, Gtc, FrontendMarket and LiquidationMarket in that order.
Tags beyond five remain outside the valid Rust domain.

The [BookOrder callers](../RE-006-book-order-449a510/) load RSI from
the word at +f0. The shared helper supplies the key `o` internally
and calls the unsigned writer 37be790 at +5a. Both field bodies emit
the two bytes 3a 20 before their value. The Rust types, field names
and original inlining decisions are inferred. The probe exposes the two
key lengths and both market specializations. No caller credit here.

## Reproduce

Use Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools
0.33 and Capstone 5.0.7. From the repository root with work/i149/paired
absent, run the following offline. No built program or captured binary runs.

~~~sh
p=research/work-items/RE-006-book-fields-260cdc0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/compare.py" >work/i149/replay
cmp "$p/offline.log" work/i149/replay
python3 -B -m unittest tests.test_orderbook_serde_types_115
~~~

The build stages the locked RE-002-node115-trading-state-encoders harness,
the earlier BookOrder implementation, [fields.rs](fields.rs) and
[probe.rs](probe.rs). Upstream license terms apply. The staged serde_json
1.0.154 copy changes seven inlining attributes only. In particular the key
and integer writers stay out of line. The earlier order ID probe emitted
70 bytes. An intermediate optional newtype probe produced 283 bytes but
used LEA before the separator store. The by-value enum helper here lets
the caller pass the option directly. These are code generation hypotheses.
Both fresh Cargo targets use opt-level 3, overflow checks, ThinLTO, 16
profile CGUs, one binary CGU and save-temps. Staged input SHA-256 values
are printed by build.sh.

| File | SHA-256 |
|---|---|
| Cargo.lock | 0fedf245a7058bba028daa9679832f617976c6885fde1481a22a78acee81f340 |
| book.rs | 0df48527a0c73f7b3a4710fbcdee8c9750ebdd5b2ce4ec122b61ae64ec840ac9 |
| one.rs | 76faaac1983d4238b3804d90deb510419f603a0ad022ac4752c3df44cc795c2a |
| ser.rs | 227f165216ed0b70c7478d60e51ad506f7ea2d5602e545103e019fc5301bf19a |

## Implementation and comparison

[compare.py](compare.py) requires a unique match per compiled function
among all FDEs of that size outside object RELAs. It checks operands
and places S−4−P using five PC32, seven PLT32 and four GOTPCREL fields.
The two builds agree on both raw.bin and bodies.bin in table order,
all 476 placed bytes equal, no masks. See records.json for decimal offsets
and raw differences, offline.log for hex operands and frame bytes.
Use --write to regenerate records or --register to invoke the existing
hyperliquidity-points registrar before make catalogue.

Placement is target-assisted. For Tif, take the shared destinations from
25dc2b0 and the variant writer from 2598f40+2fc. For ID use the common
fields in both core wrappers 44f44c0 and 44f4ba0, the oownership context
at 7d0929 and the integer call from 4498c50+33a. No subject displacement
sets its own destination. Check two zero GOT slots and RELATIVE targets,
the panic string and the two serde_json Locations at 664:42. Object and
target path prefixes need not coincide.

Both 52-byte FDEs at d2e8a0 and ec5b64 and their zR CIE at ca6ed8 agree
after frame placement, with no LSDA or padding change. Reject four frame
mutations per function, 476 single-bit changes, four length changes,
16 individual destination shifts and the six other matching integer
writer addresses in each build.

## Limits

The integer writer matches outside its relocations. Other helper sizes
differ in this build, key 517/520, reserve 127/142 and Tif 174/218
(object/target bytes). No transitive helper, runtime, vtable, data,
whole-component or ELF identity claim. Next resolve the early TwapId
load in the 1,649-byte OrderDescription probe against 1,670 at 4498c50.
