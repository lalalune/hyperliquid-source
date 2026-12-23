# RE-010 #3924 — arm 18 expiry routing on AccountState

Component `action-dispatch`. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. MIT Rust.
Before this change, `accounts.rs` admitted a schedule into the tracker and
the handler test called `collect_due` directly. The new
`src/action-dispatch/src/accounts/scheduled.rs` continuation routes those
entries through the book handoffs and conditional reset on the same state.
The separate hl-node integration in RE-010-i3929-schedule-cancel and the
static handoff work in RE-010-schedule-cancel-core-115 and
RE-010-node115-scheduled-cancel-unwind predate this implementation.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7
and rustc 1.95.0, use the existing action-dispatch Cargo.lock and default
test profile. No captured executable runs.

```sh
p=research/work-items/RE-010-node115-schedule-cancel-source/account-expiry-routing
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test scheduled_expiry --test handler_admission
sha256sum -c "$p/MANIFEST.sha256"
```

## Evidence

Change types: non-ui

Test results: See tests.log for the focused Rust runs. The replay reads the
authenticated ELF, checks seven unwind extents and decodes from the two
enclosing FDE starts. trace.txt retains 262 instructions (1,222 bytes),
31 selected checks and a rejected last-byte bit flip for each check.
Coordinates are unrebased ELF VAs, ends exclusive.

Proof of change: The driver at 0x2be22c0..0x2be24b3 finishes its scan and
saturating writes before walking a vector in 20-byte steps. Its 0x2be2411
call supplies rdx=2, r8d=15, r9d=0. Normal return advances to the next key.
On the selected timing continuation 0x2be249d compares +0x6c against +0x60
and skips 0x2dceaf0 for signed greater or equal. The logical projection uses
canonical CE days from Moment, ignoring sub-day differences for this guard.

Runtime logs: trace.txt is a static comparison. At 0x2bf9910..0x2bf998e
selector 2 takes the count at +0x7d0. Zero goes directly to 0x2bf9c76.
At 0x2bf9afc..0x2bf9d4f the four-wide loads start at 0xf80 minus 0xf30,
advance by 0x510 and repeat after 0x1440. The tail also reads +0x50.
The resulting qwords are consumed in order, including repeated indices.
Each unsigned index below +0x3ad0 picks a 0x200-byte record. The calls
0x22f2000 then 0x2419810 occur per index before the final pair 0x22f2160
then 0x241a3c0. Both visitors receive the user and bytes 0,15 at stack
+0x74,+0x75. Perpetual, spot, reason and trigger labels follow the prior
book study. At equality or above, 0x2bf9d21 builds a diagnostic with 0x156,
calls indirectly and jumps to 0x2bf9d7b..0x2bf9d7d (ud2) if it returns.

## Implementation and comparison

The three new tests exercise a five-index vector with duplicates, empty
perpetual selection, equal and future deadlines, a saturated count, no due
keys, same/backward/advanced dates and two out-of-bounds indices after a
valid prefix. MissingBook represents interruption without reproducing panic
machinery. It preserves all due writes and prior visits and skips reset.
The input indices are a stable snapshot. Each callback spans a visitor and
its application. Across users only independent effects are covered since
the tracker projects native iteration into sorted keys.

## Results and limitations

No claim about bucket entry, marker publication, diagnostic or timing paths,
allocation, native user order, actual order removal or physical layout.
No compiler-byte comparison, masks, relocation or whole-ELF credit, new
registration or gate. Next resolve the per-book order ID walk behind
0x22f2000 and 0x22f2160 for the action-dispatch continuation.
