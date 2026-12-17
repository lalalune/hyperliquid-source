# RE-011 #3918 · first-frame transfer and rollback translation

Component evm. Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4a2a91e2d0d052f690fd180001ce8ebd45654d19 began at the provider.
Independent MIT src/node115-transient-rollback-branches/reserve.rs now
applies the preceding transfer to resolved account fields and journal,
then passes the live frame to the provider or reverts immediately.
Source SHA-256 changed from
d318ac87fd12a10c74f57d33ec46b6564028cc26148935e9663ec270844a5294 to
17d647ca3d7593a045aca9fe596ac592085544e50268675b4b018fffd0de09ce.
Address-growth tracks the live hash after ten historical replays.

## Reproduce

From root on Linux x86-64, work/ present, locked crates cached, versions
in offline.log. Only independent Rust and offline checks execute.

```bash
d=research/work-items/RE-011-node115-transient-rollback-branches/transfer-frame-i3918
python3 "$d/replay.py" >work/transfer.log
cmp work/transfer.log "$d/offline.log"
bash "$d/check.sh"
```

## Evidence

offline.log records FDEs and raw Capstone instructions (VA minus 4096
for text file offsets). Complete linear decode of 0x2970750..0x2970eab,
451 instructions / 1883 bytes, all jump destinations, nine calls and one
return. Selected caller and emitter slices only. At 0x2983fa4 mode one
bypasses this helper. Otherwise rbp+184, +164 and +8 provide two
20-byte identities and four little-endian limbs to 0x2984015.
The debit and credit identify source and destination respectively.

Equal identities reach 0x2970b99 for a borrow comparison times three,
without touching either row. Distinct zero touches destination only.
For distinct nonzero, 0x29709c5 conditionally journals tag 2 and sets
bit 4 before subtraction. Underflow returns 0 before balance stores.
The stores at 0x2970a84 precede destination touch at 0x2970d48 and
the two overflow checks at 0x2970dd6 and 0x2970ddf. Either returns 1
without credit or tag 4. Thus even failure can expose a debit at the
helper boundary. No claim about the final transaction balance follows.

Success writes the credit, then an 88-byte tag 4 with keys at +1/+21.
Stack +56 holds amount, copied from +49 into row +41 with a final
overlap at +72, hence amount occupies +48..79. Padding is opaque.
Four growth calls use RELATIVE 0x64e6cf0 to 0x43bc980. Test spec 3
takes the immediate return of 0x29714f0 via S+294 below 14. Enabled
emission is excluded (see RE-011-burn-log-flush-115).

At 0x298401c code 3 continues. Other observed codes call 0x29710e0
with the saved triple before selecting a byte of 0x2f3012. The low byte
stored via rsp+32 reaches rsp+256 at 0x2985233 on the selected join.
Only 0 and 1 are modeled failures (0x12 and 0x30). No case credits
0x2f or assigns an invented helper return.

## Comparison and limits

Python whole integers versus two rustc -O four-limb builds. Per build
5,408 cases across 13 balances, 13 amounts, two recipient selections,
two address relations, four touch combinations and provider 2 or 5.
2,496 insufficient, 736 overflow, 2,176 proceed. Compared helper
balances and flags, journal payloads and prefix, translated failures,
provider collection, reverse callback rows and final depth and lengths.
Seven mutations rejected. tests.log includes locked focused tests,
formatting, Clippy and ten historical comparisons.

Successful account lookup and sufficient replacement storage assumed.
Probe/growth internals, missing keys, account reversal callback effects,
other provider setup, unwind and transaction output remain open.
No compiled byte comparison, masks, placement or gate requested.
Next resolve tag 2 and 4 account reversal at 0x5be3400 against these
actual journal fields, including the spec-dependent exception.
