# RE-010 · #3912 · Multisig payload receivers with owned data

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ae67d17ece`. This non-UI change covers the ten calls left by the
[fixed-size checks](../RE-010-i3912-payload-fixed-checks/README.md).
Together they account for all 20 typed slots reached from the
[multisig dispatcher](../RE-010-i3912-multisig-payload-match/README.md).

## Field and lifetime evidence

[layout.py](layout.py) joins the dispatcher's GOT records to the
[action schema](../../../src/action-wire/src/user.rs) and the
[paired EIP-712 offsets](../RE-005-node115-action-signing/README.md).
Indices 1, 29, 40, 48, 49, 51, 53, 54, 69 and 75 create a temporary
payload containing the multisig user and outer signer, in that order.
The time fields of SpotSend, UsdSend and Withdraw supply the nonce check.

The receiver copies nonempty strings into independent allocations sized
to their lengths. A present empty string gets a zero capacity, pointer
one and zero length. An absent ApproveAgent name retains the high-bit
niche in its first word. These copies precede even the chain rejection.
Normal exits release nonempty copies in field order, including all four
guard failures, the child error and both tested success addresses.
Each simulated null allocation reaches the allocation error with alignment
one and the failing length before recovery or a guard result.

For SendToEvmWithData, the 32-byte value at +0x60 is the data field.
The earlier [callback inference](../RE-005-node115-d1-address-encoding-bridge/README.md)
missed the intervening serializer calls. The later
[signing analysis](../RE-005-node115-action-signing/README.md) identifies
addressEncoding at +0xb4 on the direct action and +0xdc on the payload.
The receiver calls through the data vtable at 0x442d192. The independent
selector and byte-string samples exercise both encodings with empty and
nonempty data. The static replay follows borrowed clone 0x161bd20 and
release 0x161bce0 via table 0x6403fc0. Other ownership modes remain open.

## Reconstruction and validation

[receivers.rs](receivers.rs) reconstructs the temporary record and its
checks. [text.rs](text.rs) supplies a separate Rust compilation unit for
a string wrapper with derived Clone. A plain String probe gave 682 bytes
for UsdSend against 684 and moved the final string stores. A bytes::Bytes
probe for index 75 had the correct length with 247 differences outside
RELA. The locked ethers-core Bytes wrapper reproduced the observed copy
order. These are working source forms. Original Rust declarations and
crate boundaries are unknown.

| Complete FDEs | Raw equal | Equal outside RELA | Equal after placement |
| ---: | ---: | ---: | ---: |
| 10 | 6,931/7,475 | 6,919/6,919 | 7,475/7,475 |

[check.py](check.py) compares whole STT_FUNC sections from two independent
ThinLTO builds to exact target FDEs. The test executable's functions must
agree with those sections outside the same four-byte fields. The 139
GOTPCREL and PLT32 fields all have addend −4. Their destinations include
allocator slots, memcpy, the ten different 584-byte recovery children,
payload drops and unwind support. Each child must reference its paired
EIP-712 wrapper and curve slot. [Records](records.json) preserve raw target
bytes, [object code](rebuilt.hex) offsets, differences and placement data.
The checks reject a flipped bit at each unmasked position, a one-byte
shift in each destination and a truncation of each function.

The [offline log](validation.txt) covers 7,536 matching cases per build.
[Static replay](ownership.py) exercises all empty/nonempty string subsets,
the missing optional name, all 16 guard combinations and three child replies.
It verifies 16,704 copies and frees and 348 additional allocation failures.
The guards report chain, vault, nonce and expiry errors in that order.
The successful guard path checks every forwarded field and the signature
pointer. Only the reconstructed Rust executes. Allocation, memcpy and
recovery use synthetic replies in the static model. The comparison stops
at the allocation error boundary. It gives no byte credit to callees,
exception tables or the whole component and proves no signature validity.

Run from the repository root with rustc 1.95.0, LLVM 22.1.2, Python and
pyelftools 0.33. The dependency build reuses the locked sv1 target directory.

```sh
d=research/work-items/RE-010-i3912-payload-owned-checks
bash "$d/dependencies.sh"
uv run --offline --with pyelftools==0.33 python -B "$d/check.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
