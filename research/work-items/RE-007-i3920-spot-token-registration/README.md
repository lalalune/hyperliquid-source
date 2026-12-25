# RE-007 · #3920 · Signed spot token registration

Component `dex-registry`, Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet covers the two token-registration arms of signed `spotDeploy`
after block admission. It links the verified wire forms to the common
registration call and the fee writes that follow it. The implementation is
independent Rust in [spot_token_deployment.rs](../../../src/hl-node/src/spot_token_deployment.rs).
The signed block adapter passes in the signer, current ledgers and deployment
snapshot. It turns a returned status into applied or rejected. The spot token
ID map retains the new index.

## Integrated replay

The [current Linux run](../RE-007-i3920-node-deployment/offline.log) covers
all eight module tests on source
643000d3535e95bf432329c5947aa6152815bc6e7fab05934fada7705c6c658b.
It also includes the signed listing through collateral selection and
the late fee rejection that leaves a registered ID. Historical logs below
retain the earlier build and fixture details.

## Reproduce

Run from the repository root with the pinned node in `artifacts/node/115/hl-node`,
Python 3.12.14 and Capstone 5.0.7. The checker reads the ELF and never loads
or executes target code. It uses the repository's `unwind_compare_115.Image`
to read the FDEs, sections and relocation source. On Linux with the repository
Cargo cache and native RocksDB build prerequisites, the focused test command
builds and runs the reconstructed library only.

```sh
packet=research/work-items/RE-007-i3920-spot-token-registration
python3 -B "$packet/verify.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline -j1 --manifest-path src/hl-node/Cargo.toml \
    --lib spot_token_deployment::tests -- --test-threads=1
```

[offline.log](offline.log) retains the relevant Linux test output from the
integration based on `6809e8dd17ab1d30fe1e281a802d21f17c193950`. All eight
tests passed in both the 28-test selection and the 283-test library run.
The port to the newer block API adds `effective_user: signer` and an empty
`staking_links` to the test fixture. The production prefix is byte-identical
through the line before `#[cfg(test)]`. The log distinguishes the historical
test module and the current module. Its hashes and the static check cover
this change separately from the historical test executions.

## Static observations

Addresses below are linked VAs. [records.json](records.json) records exclusive
ends and SHA-256 for all 15 FDE bodies, the four signed-dword tables with their
raw bytes, and the source and fixture hashes. All 12,873 bytes in those FDEs
decode into 2,876 instructions. [anchors.tsv](anchors.tsv) retains the exact
encoding, disassembly, RIP target and applicable relocation addend of the 367
selected instructions. Each site must start on a decoded boundary. The 11
distinct selected slots must each have one `R_X86_64_RELATIVE` record with the
observed addend. The checker also reads both referenced diagnostics and checks
the registration body against the target record of
[RE-007-i3920-deploy-check](../RE-007-i3920-deploy-check/README.md) from
`f5fadd401451dc21bbc9854da6865a86e0a1fbf6`.

| VA | Observation and interpretation |
| --- | --- |
| `0x2948729..0x29487fa` | Switch byte +0x42ac can reject with `0x108`. After the owner check the class-4 and other class flags are +0x7b8 and +0x7b9. A closed class returns `0x185`. Cases 0 and 1 in the owner and outcome tables at `0x60aeac` and `0x60ae6c` both land directly on success stores. Neither arm has an existing token subject. |
| `0x5fe5f4` | The dispatch table sends case 0 to `0x29487fc` and case 1 to `0x2948c73`. Both successful paths store variant 8 and the returned index at result +8. Rejection uses variant 15. |
| `0x25d5bb0`, `0x2c56db0` | Case 1 first rejects a present full name of at least 101 bytes with `0x158`. Both callers use `0x4308890` for the short name (`0xfb`) and require size decimals ≤ wei decimals ≤ 10 (`0xee`). Case 1 then rejects gas ≥ `0x0ccccccccccccccc` with `0x154`. R8 carries 100,000 in both calls to `0x2c51f20`. R9 distinguishes absent and present limits. |
| `0x2c51f41..0x2c51fd7` | An existing native token and the four bytes HYPE yield the diagnostic at `0x60e648`. The auction lives at +0x3a00. Both extra flags at +0x2c and +0x2d of the charge request are zero. Quote failure exits before registration. |
| `0x2c4e2c0` | An all-zero sender skips payment with discriminant 2. A payer missing an auction gets `0x190`. The non-reserve path calls `0x3be5790` for the price. Sold, future and invalid floor give `0x18c`, `0x18d` and `0xc4`. Only a price strictly above a supplied cap yields `0x18e`. The balance helper at `0x3bf4fa0` rejects overflow or a hold plus price above total (`0x18f`). |
| `0x2c54de0` | With discriminant 2 the gas words are zero and the native index, falling back to zero. Otherwise the forwarder copies the quote and its token. The selected-validator test through `0x64e4e38` runs after the quote. A validator or zero sender lacks a deployer. Other senders have tag 1 plus their 20 bytes. The request at RSP+0x40 carries the spec, main market, gas words, full name, share, time and deployer into `0x3c48b40` via `0x64e7d08`. |
| `0x3c48b40..0x3c49212` | A present full name now needs 1 through 50 bytes. Perpetual name, decimal, bootstrap, reserved-name, duplicate and index checks precede the ID lookup. Only a vacant ID reaches index insertion, removal of the name reservation and the token push. Success returns the old token count. The linked deployment packet details these guards and the independent object comparison. |
| `0x2c52057..0x2c523ca` | On registration success a payer tries the hold at `0x2c52209`. Its failure exits with `0x18f` after the registry writes. The bound check at `0x3bf4b10` precedes the zero-price shortcut. Success marks the auction paid, debits total and hold via `0x3bfa910`, then credits the fee map with saturation. The event tag ends in `0x13`. Case 19 at `0x7bf998` takes the drop path at `0x3fbb38e`. |

The checker traces eight ordered paths and four exits in the decoded control
flow. It starts at each selected arm, or at the ordinary quote branch for the
non-reserve case. Each later site must be reachable and must become unreachable
when the preceding site is blocked. Conditional branches take both edges,
calls fall through within an FDE and terminal calls stop. The analysis excludes
unwinding and makes no claim about unselected indirect branches. The 30
negative controls independently perturb seven case offsets, eleven operands,
eleven relocation addends and one branch that would let a hold bypass
registration. [records.json](records.json) lists each rejection.

## Rust mapping and boundaries

- `Request::decode` uses the existing nested action decoder.
  [RE-005-node115-spot-deploy](../RE-005-node115-spot-deploy/README.md)
  supplies 192 fixture rows. With both compact and named forms, the test
  accepts 24 inputs per arm, rejects 336 other inputs and rejects all 384
  versions with a trailing byte.
- `DeployGate`, `token_name_valid`, `Slot::quote` and
  `spot_hold_fits_total` supply admission and pricing. The tests cover
  precedence among switch, class, 100-byte, name, decimals, gas, auction,
  affordability and 50-byte checks, including UTF-8 lengths and equality.
  Missing replay inputs are local errors. A known empty auction has its
  own target rejection.
- `validate_spec_policy`, `MAX_INDEX` and `token_id` come from
  `node115-token-name-gate` and `node115-token-id` via locked path
  dependencies. The standalone registry's private set cannot import the
  existing spot-send IDs. The node therefore checks and inserts in its
  existing ID-to-index map. The tests distinguish a perpetual collision,
  a duplicate spot name and a preloaded ID. They also check a reservation
  owner differing in byte 20 and a paying validator without a deployer.
- The node saves the spec, paired-market token row, gas, time, full name
  and reservation changes. `pay_registration_fee` performs the hold,
  debit and fee credit. The auction receives its paid price on success.
  A zero-price hold on an out-of-range token tests the late refusal and
  preserves the inserted row. The checkpoint test checks saturation,
  round-trip, truncation and invalid time. The checkpoint encoding is local
  replay state.

## Limits

The block adapter records the success or rejection tag. It does not emit the
original variant-8 response payload. As in
[RE-010-i3929-staking-withdrawal](../RE-010-i3929-staking-withdrawal/README.md),
`native_token` infers the index from the first HYPE row. These paths read
the native-index option but do not establish where #115 writes it. A concrete
next question is when a newly registered HYPE becomes visible at +0x80.
This scope excludes the dropped event's token-name alias formatting, original
container layouts, independent checks of signer recovery, complete block
replay and runtime comparison against the captured node. There is no new
object, byte mask, two-build result, link equivalence or progress gate here.
