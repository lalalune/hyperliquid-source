# RE-010 · #3912 · Ten fixed-size multisig payload checks

Linux x86-64 `artifacts/node/115/hl-node`, release #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `45f360b1e`. Non-UI change. This follows ten typed calls from the
[multisig payload dispatcher](../RE-010-i3912-multisig-payload-match/README.md).
Indices 11, 34, 50, 61, 62, 63, 73, 76, 77 and 85 have fixed-size fields.
The other ten calls, which have owned data, remain separate work.

## Observations and reconstruction

The receivers build a new payload from the action, payload multisig user
and outer signer. The two addresses come from RCX and R8 respectively.
Chain, vault, nonce and expiry checks use the order seen in the
[standalone family](../RE-010-i3912-standalone-typed-checks/README.md).
The first failing condition returns tag 147, 21, 96 or 144 respectively.
The first condition compares DL with the chain byte. The last three use
bit zero at R9+24, the nonce word at R9+16 and the expiry tag at R9+0.

Each receiver passes the signature from the stack and the new payload
to a distinct 584-byte function. The callee's call at +28 resolves to
the [previously observed EIP-712 wrapper](../action-wire-signing-digest-115/actions.tsv)
for this action with the two extra addresses. The indirect call at +80
uses slot 0x64e0ad8, which resolves to 0x1536a90. On failure the receiver
returns tag 126 and the word at +8. On success it returns 418, a present
byte and the 20-byte address, including an all-zero address.

[layout.py](layout.py) joins the Rust action schema to the paired field
records and uses the [module's selectors](../../../src/action-wire/src/eip712.rs).
[receivers.rs](receivers.rs) declares the two addresses first on the
augmented Rust type. Rust orders the physical fields. Using the declared
selector enums also gives the different chain/abstraction order for
index 77. This is one source-level reconstruction of the measured layouts.
The original declarations are unknown.

## Proof and limits

| Complete FDEs | Raw equal | Equal outside RELA | Equal after placement |
| ---: | ---: | ---: | ---: |
| 10 | 3,194/3,224 | 3,184/3,184 | 3,224/3,224 |

[check.py](check.py) compares complete Rust STT_FUNC sections with exact
target FDEs. Each has one four-byte PLT32 field with addend −4. All ten
bindings must reproduce the target bytes. [Records](records.json) retain
each target, unmasked differences, placements and field offsets for the
[unlinked Rust code](rebuilt.hex). The ten child addresses are measured
from the target calls and checked against their wrapper and recovery links.
Their bodies receive no credit.

[Offline log](validation.txt) compares two independent builds of the
same object and checks that it is the object linked for the Rust cases.
Static instruction replay and Rust agree in 480 cases across every
combination of the four guards, with 450 rejections before recovery.
The successful paths compare every named field, including both addresses,
against the [direct and payload layouts](../action-wire-signing-digest-115/layouts.tsv).
The checks reject a changed byte at each of 3,184 unmasked positions,
all ten shifted call destinations, and truncation in each body.
Recovery replies are synthetic. Only independently built code executes.
The check does not establish signature validity or module identity.

```sh
d=research/work-items/RE-010-i3912-payload-fixed-checks
uv run --offline --with pyelftools==0.33 python -B "$d/check.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
