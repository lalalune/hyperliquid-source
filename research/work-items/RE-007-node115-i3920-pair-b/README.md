# RE-007 #3920 · Reserve-weight exception handling in two DEX registry layouts

Component `dex-registry`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static observation with conditional placement. New verifier and text under MIT.
Initial base `c46f43fc0e5afb0a7209083e0039c82aabd73194`. The shared checkout advanced
to `ad09a43daae7968257e53642b9a83bf38569deaf` with the relevant inputs unchanged.
Checked the local origin/main snapshot `9c8238245076173cb64643b9d5e19dc931df79d1` offline.

The [pair iterator packet](../RE-007-node115-dex-pair-iterator/README.md) already
checks the setter dispatch arms. The [reserve-weight probe](../RE-007-i3920-dex-registry-reserve-weight/README.md)
from `fd0196d444d3a7a7fc2cf25528ecdd0f6d657e52` leaves unwind metadata open.
The [bulk ledger](../RE-002-node115-unwind-comparison/open.tsv) lists these two
starts as `not-built` with 168 FDE bytes and 66 logical exception bytes.
Does the same Rust source produce the cleanup edges and exact frame records for both?

## Evidence

- Change types: non-ui
- Test results: [Offline replay](validation.log) on Linux x86-64, two identical builds and 327 rejected controls.
- Proof of change: [Two previously open records](records.json) match through both landing pads and every placement field.
- Runtime logs: [Static comparison](validation.log) includes the digest, command, versions and outcome.

All coordinates are ELF VAs, with exclusive ends. The caller column gives a direct
call decoded from its 153-byte caller FDE. The state prefix comes from the
compiled vector length displacement at +0x19 less 16. It distinguishes the
instantiations before matching. Object FDE order is the reverse of target order.

| Prefix | Call | Registered extent | Header row VA | FDE VA | LSDA VA |
|---|---|---|---|---|---|
| 0x1330 | 0x58c23ca | 0x55f5af0..0x55f5cb5 | 0xc704bc | 0x135ec00 | 0x3b629c |
| 0x7c0 | 0x58c232a | 0x55f5cc0..0x55f5e85 | 0xc704c4 | 0x135ec54 | 0x3b62c0 |

Each language-specific data area (LSDA) has four call-site entries. The verifier
decodes all instructions in each extent and associates calls by return PC minus one.
Offsets below are relative to either start. Names follow compiler symbols and the
earlier probe's operand bindings. Their business meaning remains inferred.

| Protected range | Calls | Landing pad and action |
|---|---|---|
| [0,0x183) | Eight ordinary calls including the normal drop at +0x43 | None |
| [0x183,0x1a8) | +0x1a2 via 0x64df6a0, unwrap failure | +0x1aa, cleanup only |
| [0x1ad,0x1b7) | +0x1b2 drops the temporary via 0x44e0810 | +0x1bf, action 1 with filter -1 |
| [0x1b7,0x1c5) | +0x1ba resume via 0x63f0a50 and +0x1bf panic via 0x64df4c0 | None |

In both tails the tag 0x156 is stored at rsp+0x30. The first landing pad saves
rax in rbx and passes that stack address to the drop call. Normal return from
drop passes the saved value to `_Unwind_Resume`. The second landing pad calls
`panic_in_cleanup`. The two pad pairs are 0x55f5c9a / 0x55f5caf and 0x55f5e6a / 0x55f5e7f. Thus two calls to the same drop target have different
exception dispositions. The three-byte gap at +0x1aa contains the register save.

## Implementation and comparison

[Raw records](records.json) include the object, placement and target bytes,
relocation offsets, mismatches, caller instructions, tail bytes and decoded sites.
[verify.py](verify.py) compiles two clean copies of the pinned MIT probe and its
local support crate. It requires identical complete ELF objects containing
both functions, matches each STT_FUNC to its registered bytes and checks all
15 RELAs per body against the previous records. Raw code matches 808/906
bytes and all 786 outside the four-byte fields. Reapplying their pinned
destinations checks the code association only. No new code or helper credit.

The layout inputs are the observed VAs and header indices. No metadata bytes
are masked. For each 84-byte FDE the verifier recomputes the backward CIE
distance at +4 and applies the two compiler PC32 relocations at +8 and +17
as S + A - P for text and LSDA. It retains every call-frame instruction and
padding byte. Each exception section is 33 logical bytes plus three alignment
zeros. Both 36-byte sections match raw.

The shared 32-byte zPLR CIE at 0x103d604 has one indirect PC32 at +19.
Its compiler DW.ref slot has an absolute 64-bit relocation to
`rust_eh_personality`. The file slot at 0x64efa28 contains eight zeros.
A unique R_X86_64_RELATIVE at 0x15f798 binds it to 0x5cad7b0. All 1,439 bytes
there match the registered [standard library excerpt](../RE-002-node115-std-vtable-link/README.md).
Each search row uses signed text and FDE deltas from 0xb9ea40. The two rows
and the dynamic relocation are derived linker records, with no raw object baseline.

## Results and limitations

Both frames compare equal. Of 280 distinct object bytes, 254 agree raw.
The 26 differences are confined to the listed pointer fields. All 280 agree
after placement, plus 16 header and 24 dynamic relocation bytes, for 320/320
across nine physical ranges. The shared CIE, slot and relocation count once.
The comparator rejects 320 single-bit changes, one at each byte, and six
redirects to the other text, table or FDE. A separate ELF r_info substitution
directs an object FDE to its sibling's identical LSDA. The symbol check rejects it.

Placement is conditional on observed addresses. This does not establish linker
ordering, other frames, support bodies, panic behavior at runtime or whole-node
identity. No registry or acceptance gate change requested. Next compare the
drop routine at 0x44e0810 and its own cleanup table with an independent rebuild.

## Reproduce

From the repository root on Linux x86-64 use Python 3.14.10, Capstone 5.0.7
and locally installed Rust/Cargo 1.95.0. The locked release profile uses
opt-level 3, overflow checks and 16 codegen units. Cargo runs offline with
one job, incremental off, empty temporary homes and `-Csave-temps`. Only
`work/i3920-pair-b/` is used for scratch. Neither executable runs.

```sh
p=research/work-items/RE-007-node115-i3920-pair-b
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The default command compares a fresh report against the saved JSON.
Use `--emit` to print a freshly computed report. The coordinator handles
repository-wide checks. No hosted or runtime checks are claimed.
