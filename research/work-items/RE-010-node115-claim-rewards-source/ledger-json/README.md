# RE-010 #3924 claimRewards LedgerUpdate JSON

Action-dispatch, Linux x86-64 node #115, ELF virtual addresses.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 055ad828974dbd5b915d98a41cf92775a0bc499c delegated the whole event
encoder. Independent MIT src/node115-claim-rewards/ledger.rs now supplies
the object to ImmediateWriter with calendar display delegated.

## Reproduce

Offline from root, Python 3.12.3, Capstone 5.0.7, binutils 2.42,
rustc 1.95.0. Only the reconstructed Rust tests run. tests.log omits
the checkout prefix and trailing blank line.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
c=src/node115-claim-rewards
python3 -B $p/verify.py | diff $p/verification.json -
for x in account-credit event-quantity event-label event-record event-delivery immediate-writer ledger-json; do
  python3 -B $p/$x/replay.py | diff $p/$x/static.log -
done
for mode in '' --release; do cargo test --offline --locked --manifest-path $c/Cargo.toml $mode; done
sha256sum -c $p/MANIFEST.sha256
```

## Evidence

static.log includes FDE hashes, selected raw instructions, relative slots,
jump table words and field bytes. The line call at 0x50e253e reaches
0x51cb290. It supplies time (+232), hash (+200) and inner (+0) in order.
0x57a6f10 formats date, T, then time at +4. For the nonnegative recipient
capacity, 0x51cbc66 selects table index 3 at 0x91dd4c. Its LedgerUpdate
arm takes users from the vector and delta from +24. At 0x53d3014 the
negative claim tag loses bit 63 and selects index 17 at 0x9237b4.
0x53d39eb emits type rewardsClaim and jumps to 0x53d4058. Amount comes
from delta+32, token from delta+8. 0x53d3fe9 closes delta, 0x5241950
closes both nested objects and 0x51cb360 closes the envelope.

0x4e1c25d clears the optional leading-nibble suppression before calling
0x2eabb50 for 32- and 20-byte slices. 0x50a3510 uses the escape
and hex tables at 0x946dcc and 0x946ecc. 0x57cdcf0 quotes the string
returned via 0x64e5bd8. 0x44a61d0 formats with descriptor 0x459898,
retains the zero in .0 during trimming and canonicalizes -0.0.
Fixed ten-place display is inferred from the precision path at
0x1688768 and a fresh compiled descriptor comparison. The literal
probe in replay.py reproduces 8/8 bytes with no masks versus 7/8 for
nine places. This is constant data only, no function registration.

## Results and limitations

15 tests per profile. Both builds match all 256 lines against an
independent Decimal model using observed keys, values and byte tables.
The probe reports float bits as inputs. The writer separately checks LF.
Changing precision breaks 49 lines, clearing the quote escape breaks
one and removing type value quotes breaks 256. Adjacent index 16 routes
elsewhere. Zero and multiple recipients, negative zero and arbitrary
labels extend beyond ordinary singleton claims. Callback failure
suppresses submission. The callback supplies synthetic calendar strings.
Valid display text is assumed. No native execution, unwind, allocator,
machine-code, complete helper or whole-ELF equivalence claim. No gate
requested. Next check the date and fractional-second paths via slots
0x64e1158 and 0x64e1160 against actual event state words.
