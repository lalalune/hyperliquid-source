# RE-011 #3922: non-string storage-slot admission

Component: evm-rpc. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54` (coordinator snapshot).

## Change and ownership

Recover the missing non-string branches of `parse_slot_param` in the existing
`src/evm-rpc/src/handlers.rs`: unsigned JSON integers through u64::MAX become
32-byte big-endian slots; arrays must contain exactly 32 integer bytes. Each
array byte must fit 0..=255. Negative numbers (including -0), decimals,
exponents, oversized integers and other JSON kinds fail admission. Existing
string decoding remains the previously recovered, wider U256 grammar.

The implementation is independently authored from static instructions. No new
crate or dependency, no target execution/emulation, no network, no shared file
or gate edits. `research/components.json` assigns this existing crate to evm-rpc.
The storage-read and slot-text packets already establish the two variant
attempts and string grammar; those findings are credited inputs. Their stated
non-string gap, the active string-only function, relevant packet search and
available Git history were checked before selection. Prior pinned-read and
storage-key work is not restored or repeated. The seed catalogue has no seeds.
This packet does not register previously mapped dependency bodies as new bytes.

## Static evidence

`observations.json` records nine whole FDE extents with body SHA-256, file offsets,
FDE/CIE/LSDA records, four jump tables, 260 selected instruction witnesses,
96 call sites and 14 actual ELF relocation slots. `target.asm` is compact raw
instruction output with original linked ELF VAs, not rebased process addresses.
Replay authenticates the full target, checks the unwind header against FDEs,
fully decodes these bodies and verifies internal direct branch destinations.
This is bounded static analysis, not full CFG or indirect-call closure.

| Original ELF VA (end exclusive where shown) | Observation and interpretation |
| --- | --- |
| `0x2666d20..0x2666ec2` | Slot reader calls JSON-content reader `0x1d6ca70`, fixed decoder `0x21cf920`, then numeric decoder `0x21cfe10` on fixed failure. Existing ownership evidence is retained. |
| `0x1d6ca70..0x1d6d0fc` | Number reader result tags are mapped with immediate `0x08040a`: float/unsigned/signed become Content 10/4/8. Positive sign flag is 1, negative flag 0. Array dispatch calls `0x21e1710`. |
| `0x1d76380..0x1d76506` | Leading-zero rejection and u64 accumulation limit. Prefix 1844674407370955161 accepts final digit <=5; overflow routes to float parsing through relocated slot `0x64e1340`. |
| `0x1d75ea0..0x1d761e2` | Decimal point and E/e select float branches. Positive integer terminal returns tag 1. Negative zero takes the float conversion (NEG then JS does not branch for zero); negative integers return signed tag 2. |
| `0x21e1710..0x21e192a` | Each array element calls the same content reader at `0x21e17bc`; successful vector receives Content tag 20 at `0x21e187d`. |
| `0x21cf920..0x21cfc04` | Fixed decoder jump table `0x5e45b4` sends tag 20 to the array path and tag 4 to an invalid-type branch. Array path calls `0x26935b0` and additionally checks no elements remain. |
| `0x26935b0..0x26936ce` | Calls `0x1fb0ae0` to collect exactly 32 bytes, rejects early exhaustion, probes a 33rd element, and copies the bytes in original order. The outer remaining-elements check prevents a failed extra-element read from admitting an overlong array. |
| `0x1fb0ae0..0x1fb0be8` | Integer Content tags 1..8 dispatch via `0x5d8be4`; unsigned U64 loads +8 and compares to 255. Signed forms require nonnegative byte range. Other kinds fail. JSON -0 is floating, so is not the signed-zero case. |
| `0x21cfe10..0x21d00c8` | Numeric table `0x5e4664` maps tag 4 to `0x21cfe6e`, copying the u64 to the low limb and zeroing three higher limbs; signed and floating tags route to errors. |

The raw instruction/table facts are observations. JSON type names and their
composition into the owned handler API are supported interpretations of the
above producer/consumer chain. Assumptions: valid JSON as admitted by the existing
parser, ordinary valid Content representations, successful allocations. The
owned `JsonVal::Number` stores text, so the new helper preserves native unsigned
classification without converting through binary64. It also rejects malformed
manually constructed number text; that is an API guard, not an added target claim.

## Reproduce and results

From repository root:

```sh
make doctor > work/worker44/doctor.log 2>&1
make verify > work/worker44/verify.log 2>&1
make reproduce > work/worker44/reproduce.log 2>&1
python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-slot-values/replay.py
CARGO_TARGET_DIR=work/worker44/slot-values/debug cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/evm-rpc/Cargo.toml --test handlers_and_routing --test integration
sha256sum -c research/work-items/RE-011-i3922-evm-rpc-rebuild-slot-values/MANIFEST.sha256
git diff --check
```

Linux x86-64; Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42,
rustc 1.95.0 (`59807616e`, 2026-04-14). Existing locked offline Cargo graph;
at most two jobs. Replay takes no arguments and writes only ignored work/.
Only independently authored Rust is executed. The prior static ELF reader is
reused, not its target interpreter or previously generated semantic results.

- Four authored handler tests pass in debug and release: 782 request checks per
  profile. They plant nonzero data at expected slots and check actual returned
  values, including all 64 scalar bits, all 256 byte values, each array position,
  byte-order sentinels, lengths 0/1/20/31/33/64, u64 limits, and 12 invalid values
  at each of 32 array positions. String forms guard numeric/string distinctions.
- Two compiled base-function probes fail as expected for integer and array
  inputs; the recovered function passes both. Baseline uses the exact base
  function in a minimal typed scaffold; full-base RPC execution is not claimed.
- Ten static operand/table corruptions are rejected with outer digest checks
  bypassed for those controls. Four compiled source mutations (little endian,
  short array, truncating byte conversion, floating admission) each fail their
  expectations; the identical unmodified scaffold passes.
- Initial staged whitespace check found two disassembly trailing spaces and a
  trailing blank log line; these were removed and the check rerun.
- Existing regression suites: 10 handler/routing and 5 integration tests pass.
- `make doctor`, `make verify`, `make reproduce` pass. Existing unused import in
  global-constants is reported by Cargo and remains unchanged. Logs are retained
  in `verification.txt` and `regression.txt`.

No raw/normalized compiler-to-target body identity is claimed; no normalization
masks, relocation score, whole-component denominator or gate change. Actual
call/relocation records support the static provenance, not helper equivalence.
Native serde error payloads, allocation and unwind behavior, named-parameter
handler integration, external storage semantics and complete request-parser
identity remain open. The handler keeps its existing invalid-params projection;
it does not reproduce native untagged-variant error text. Full suite/catalogue
checks remain coordinator-owned. Next: recover that native error projection and
named storage parameters without conflating this admission recovery with ABI or
whole-RPC identity.
