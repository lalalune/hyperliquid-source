# RE-010 · #3912 · Twenty standalone typed signer checks

Linux x86-64 `artifacts/node/115/hl-node`, release #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a80c2cdbd`. Non-UI change. The question is whether the twenty user
checks reached from [the standalone dispatcher](../RE-010-i3912-standalone-signer-match/README.md)
can be reconstructed from the nearby [wallet field layouts](../RE-001-node115-wallet-result/README.md).

## Observations

Removing the already compared [outer MultiSig](../RE-010-node115-action-signer-entry/README.md)
from the dispatcher's 21 typed GOT destinations leaves twenty distinct
FDEs. They start at the next 16-byte boundary after their wallet partners.
The two families use the same nonce and chain offsets and call the same
pair-specific preparation functions. Both links are observed in this
binary. The earlier wallet analysis used this family to resolve the
preparation links, so the paired call is a consistency check.

The standalone functions return on the first failed condition. These exits
write only a two-byte tag. The order agrees with the existing
[admission matrix](../RE-005-node115-action-signing/admission.tsv).

| Condition | Offset | Tag |
| --- | --- | ---: |
| Chain byte differs from DL | Action specific | 147 |
| Vault bit set | Context +24, bit 0 | 21 |
| Nonce differs | Action specific and context +16 | 96 |
| Expiry present | Context +0, nonzero word | 144 |

On the remaining path, preparation failure passes the 24-byte error
to `0x4303490`. Success forwards all 32 digest bytes and the signature
pointer through GOT `0x64e0ad8` to `0x1536a90`. Both error sources return
tag 126 and an error word at +8. Recovery success returns tag 418, byte 1
at +2 and the address at +3. No tested path returns an absent address.
In particular, a successful all-zero address remains present.

## Rebuild and tests

[typed.rs](typed.rs) instantiates one Rust body for each recovered field
layout. Keeping the preparation error as a string-sized value and converting
it with `?` preserved the observed stack copies. The [verifier](check.py)
joins each receiver to the standalone table and checks that the compiler
emitted a whole STT_FUNC equal in extent to the exact FDE. It uses the
[existing archive build and placement checks](../RE-010-i3912-multisig-payload-match/verify.py).
The executable links the same measured object. A separate build reverses
the nonce load choice in each arm. Nineteen use an early copy, while
index 75 uses a borrow. The alternate build gives the same replies but
fails byte comparison in the nonce checks for every arm.

| Complete FDEs | Raw equal | Equal outside RELA | Equal after placement |
| ---: | ---: | ---: | ---: |
| 18 × 311 bytes and 2 × 317 bytes | 6,012/6,232 | 5,992/5,992 | 6,232/6,232 |

The only masked bytes are three four-byte compiler RELA fields per body,
all with addend −4. The two PLT32 operands identify preparation and error
conversion. The GOTPCREL operand identifies public recovery. Every binding
must reproduce the corresponding operand exactly. [Records](records.json)
preserve target bytes, hashes, raw differences and relocations for the
[unplaced rebuild](rebuilt.hex) and [alternate](alternate.hex).

[Offline results](validation.txt) cover two identical builds and 1,280
static instruction comparisons per build. Each of the 20 checks is exercised
with all 16 guard combinations and four child replies. Tests include a
high-bit nonce change, a high-bit expiry word, vault bytes 254 and 255,
nonzero and zero addresses, preparation failure and recovery failure.
A shifted binding at each of the 60 fields and a one-byte truncation per
function are rejected.

Only independently built Rust executes. Preparation, conversion and curve
operations use synthetic replies. The request tail supplies test data,
and the context exposes the observed words and flag byte. These do not
establish the original source types, child implementations, validity of
any signature, or component identity. The 20 windows exclude the caller,
the MultiSig check, and all prior wallet windows.

```sh
d=research/work-items/RE-010-i3912-standalone-typed-checks
uv run --offline --with pyelftools==0.33 python -B "$d/check.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
