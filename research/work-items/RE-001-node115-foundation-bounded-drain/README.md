# RE-001 #3906 | Bounded receiver cleanup behind the subscriber channel

Foundation dependency comparisons, Linux x86-64 node #115, ELF VAs in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f62b66a1daa20ef7f8ccf9348310fead150a3c91. New evidence MIT.
Static analysis only. No gate change.

## Observation

The caller at 0x5a59630 passes fields +0x38 and +0x60 at 0x5a59673
and 0x5a5970f. Both calls go to the first complete .text FDE below.
Its cleanup call at +0x239 identifies the second. Both functions use
the same queue pop, permit release, contended lock, shared allocation
and exceptional item cleanup destinations. The [log](offline.log)
records both incoming call encodings, the FDE locations, CFI, LSDA
and every linked field. The [records](windows.json) also retain both
body digests and all resolved operands.

| Half-open extent | Dependency | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: |
| [0x5aab270, 0x5aab4bc) | Tokio Rx drop | 537/588 | 520/520 |
| [0x5a48320, 0x5a483ea) | rust-core guard drop glue | 180/202 | 174/174 |

At +0x11 the receiver tests channel byte +0x1b8 and sets it if clear.
The semaphore at +0x1c0 is closed even when the byte was already set.
After notification, an atomic update at +0x110 can lead to an indirect
call at +0xf3 through table offset +0x18. The drain passes channel
+0x1a0 and +0x80 to 0x58193b0. It stops for either 1000000000 or
1000000001 in the dword at returned offset 16. For an item it returns
one permit at 0x5ce5310 before decrementing the strong count. A zero
count calls through 0x64e4cb8. The ordinary exit runs the guard's
drain too. The exceptional path can call 0x5a43180 on the outstanding
item before dropping the guard.

## Model and controls

[Build](build.sh) checks the vendored Tokio 1.53.1 source hash and
the RE-008 sender packet, using its locked dependencies. The
[model](model.py) works on scratch copies. Both variants retain
private methods by address, keep semaphore close and Rx drop out of
line, and inline drain. With the original drain the two lengths are
638 and 220. On the normal path it retests the two sentinels after
adding a permit. On #115 the count decrement follows directly.

The adapted [drain](drain.rs) loads the three guard references before
the loop. A pop wrapper returns a ManuallyDrop slot. The Pending guard
owns cleanup during permit return. After success the slot still holds
the same value and the guard is disarmed before dropping the payload.
This models the single discriminant decision and preserves exceptional
cleanup. It is a build witness, not a claim about original source.
The Arc of a byte vector and Instant layout follows the
[subscriber channel](../RE-001-node115-foundation-subscriber-channel/).
The caller is a consensus lead. Both comparisons here are dependency
work on the receiver side of the same channel layout, with no first-party
credit or repeated credit for queue pop, Arc, or option drop.

## Reproduce

From repository root on Linux x86-64 with Bash, Python 3, pyelftools
0.33, Capstone, binutils and Rust/Cargo 1.95.0. Only the locked fetch
may need network access. Neither linked executable is run.

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml
p=research/work-items/RE-001-node115-foundation-bounded-drain
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5aab270 --stop-address=0x5aab4bc artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a48320 --stop-address=0x5a483ea artifacts/node/115/hl-node
```

The [check](check.py) requires two identical linked images and uses
the sibling header-index scanner. Each pair of builds was byte-identical
within its checkout. In a second checkout the linked SHA-256 was
`38b18e54e3c7a038e002d2fa64abb7dca06398610f06c254d44e58dbd47d5299`
instead of the hash in offline.log. Comparing ELF section contents with
pyelftools showed differences only in .note.gnu.build-id, .debug_info,
.debug_line, .debug_line_str and the two debug relocation sections.
The packet bytes and windows.json reproduced unchanged across checkouts.
All 24 fields are four-byte PLT32
or GOTPCREL records with addend -4. It checks operands independently,
including RELATIVE addends and the unwind PLT. It rejects shortened
and extended bodies and a bit flip at every byte including masked fields.
Both CFI and LSDA agree exactly. [Compiled bytes](bodies.bin) contain
the Rx body followed by the guard. Registration uses the same command
with `--register` followed by `make catalogue`.

## Limits

Two of two relocation-qualified, zero raw-equal, zero unmatched.
LLVM force-import-all emits 363 failed external import diagnostics per
link here with rustc exit 0. Samples are logged. Full diagnostics stay
under work/re001-bounded-drain/{plain,first,again}/diagnostics.log.
The 33-byte item and 57-byte Arc cleanup controls agree outside checked
fields. The 198-byte semaphore close control also
agrees outside five checked operands with equal unwind metadata.
Panic cleanup outgoing edges remain open. Notify, pop, permit release
and contended lock differ in length in the adapted build. The waker referent, actual payload type, CIE,
personality, data layout beyond these offsets and whole-ELF identity
remain unresolved. The original drain control yields a
478-byte pop matching 469 raw and all 466 non-field bytes with equal
CFI and the same list.rs:416:45 panic site but different path lengths.
The adapted wrapper is 458 bytes and has different CFI. Next isolate
the permit-release difference (1070 versus 988 bytes).
