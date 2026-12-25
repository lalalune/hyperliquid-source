# RE-010 #3924 · Disabling a linked trader in a signed block

Component `action-dispatch`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial reference `9060a07a466f2897a6b14ce25233029a82fb0c11`.

## Question and scope

Can the staking peer disable a trader immediately after finalization, and
which subsequent actions still get past the restriction? The
[original trader analysis](../RE-010-node115-disable-trader/README.md)
established the arm 85 link check and dispatch admission. The
[link block tests](../RE-010-i3924-link-staking-block/README.md) end with
both link rows in the node. On the reference, a signed
`stakingLinkDisableTradingUser` refused the whole block as unimplemented.

This comparison follows all three outer and three nested paths through
actual insertion, including a leaf split. It feeds the resulting tree to
each outer admission path. The Rust change covers the local block runner
and its checkpoint. The comparison adds no matched windows or gate credit.

## Observations

[verify.py](verify.py) checks the digest, FDE extents, relative call bytes,
selected relocations, and the classifiers. Addresses are virtual addresses.
Each row lists the two direct calls from the router pair and the wrapper's
call into its handler. Lengths come from FDEs.

| Copy | Outer call → wrapper (bytes) | Nested call → handler (bytes) | Wrapper call |
|---|---|---|---|
| Central | 0x2bdaef3 → 0x2c149b0 (1061) | 0x2bdc5ef → 0x2cfe960 (704) | 0x2c14c8c |
| Timed | 0x54a4133 → 0x55188d0 (1906) | 0x55fa4eb → 0x58c3680 (421) | 0x5518ee0 |
| Recording | 0x54a36c3 → 0x5526f10 (1906) | 0x55fb5bb → 0x58c3830 (421) | 0x5527520 |

Index 85 has tag 0xdb. The signer table at 0x79dd60 has byte 2.
The routines at 0x36c2fa0, 0x36c5a80 and 0x36c30f0 return 2, 1 and 0.
The trader is 20 bytes at payload +0x28. The relationship index is at
exchange +0x40a0. The restriction set is at +0xb78. Add 0xb70 to both
offsets for the recording copy. A wrapped compact store and a tree leaf
exercise the two search branches at 0x4559130 and 0x35bdc20.

The trader's row must have tag 1 and match the caller across all 20 peer
bytes. The one-sided inputs isolate this read. They do not establish
which corrupt maps can be reached by signing actions. An absent, reversed,
pending or mismatched row gives tag 15, code 0x16f and the 40 bytes
`Trading user is not linked to this user.` The handler checks the
relationship even if the trader is already restricted. Success gives
tag 14. The comparison uses 0x1a2 as its label for that success tag.
The link header and backing bytes stay unchanged.

Insertion through 0x26dc590 or 0x51d3200 preserves the ordered keys.
With eleven keys, every gap accepts a twelfth, allocating 232 and 328
bytes and raising the height from zero to one. A repeat reaches the same
result without further allocation on success. [results.tsv](results.tsv)
stores 59 inputs, with 27 successes and 32 refusals per path. All six
entries, two layouts and two attempts give 1,416 observations. Fields
use decimal final bytes after the fixed prefix 01 through 13 hex.
A tag or mismatch of -1 means no row or no flipped peer byte respectively.
A dash denotes an empty sequence. The status is hexadecimal. Height and
allocation sizes describe the first attempt.

## Next action

[gates.tsv](gates.tsv) has 107 inputs × six account relationships, each
run against the three outer copies. Every invocation starts with a fresh
successful arm 85 split. A 0x120 return prevents the handler call.
A continuation address records only the next direct call. The comparison
stops there, before selection or any delegated write. All status words
and addresses in the three result columns are hexadecimal.

- `direct` checks the restricted user. `source` maps that user to an
  unrestricted leader. Both refuse a noop.
- `leader` and `leader2` follow one and two entries at +0xa18. `sub` and
  `miss` reach +0x3ca0 with an empty vault index or an unrelated row.
  The offset adjustment for recording applies here as well. Separate
  controls show that a third leader is ignored and a first vault hit
  takes precedence over a conflicting sub-account owner.
- A single non-reducing row or a zero-valued fixture for each of 92
  indices leaves only 3, 4, 18 and 35 continuing. The nested action
  for 52 is a noop in that pass. Replacing it with cancel continues.
  Flags 1 on indices 12 and 36 continue. For 2 and 14, empty and
  all-reducing batches continue. A zero in either position refuses.
  `0x10000` and `0x10001` in the **flags** column denote runs of 10,000
  and 10,001 zeros. The former returns 0x120, the latter 0x158.
- An unrestricted noop succeeds before insertion. The same account's
  next noop returns 0x120, as does its attempt to disable the peer.
  The wrapper stops before examining that second relationship.

## Local implementation and limits

The block planner uses the existing signed decoder. The handler shares
`selection::check_trading_link` with dispatch. The live restriction set
is checked on the resolved account and its effective owner after replay
admission. The local tests compare all 59 outcomes and resulting sets,
and 19 cancellation, schedule, order and modification cases. They also
check a request followed by finalization, agent nonces, named accounts,
the original account and both vault depth boundaries. An optional sorted
key vector extends the local ledger format. Its absence preserves previous
bytes. Duplicate, out-of-order and truncated keys fail restoration.
The RE-006 ledger source pin follows this encoder change.

The engine test uses synthetic signed records, an injected local store
failure, retry and checkpoint restore. Its nonce and durability checks
apply to the reconstructed runner. No private keys or captured processes
are involved. No upstream checkpoint representation is inferred.

The verifier uses the repository's x86 interpreter and the
[arm tables and memory hooks](../RE-010-node115-dispatch-arm-emulation/emulate.py).
Only comparison, byte copies and bounded allocation use synthetic
substitutes on the writer paths. The gate inputs supply fields consumed
up to the stop, without asserting that every zero fixture has a wire
encoding. Seven in-memory single-byte controls change the two tag checks,
the error word, peer comparison, restriction rejection, reduce-only
offset and batch limit. The original artifact is unchanged. Deeper trees,
allocation failure, unwinding, hook implementations, downstream calls and
unsupported signed actions remain outside the result. No ELF or full-node
equivalence is claimed.

## Reproduce

Run from the repository root with authenticated artifacts and cached build
dependencies. The [offline output](offline.log) includes the original
failure with only the new integration test applied to the initial reference.
Local versions were Python 3.14.10, pyelftools 0.33, GNU objdump 2.47,
Rust 1.95.0, GCC 16.2.1 and OpenSSL 3. Focused disassembly used
`objdump -d -Mintel --no-show-raw-insn` bounded to the FDEs above.
The default verifier compares both tables byte for byte. Its `--write`
option regenerates both from the pinned ELF.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/work/dispatch-goal/cargo" CARGO_PROFILE_TEST_DEBUG=0
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
export OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 OPENSSL_LIB_DIR=/usr/lib/openssl-3
export CXXFLAGS="-include cstdint"
p=research/work-items/RE-010-i3924-disable-trader-block
python3 -B "$p/verify.py"
python3 -m unittest tests.test_action_dispatch_behavior_emulation_115 tests.test_link_staking_path_115 tests.test_cloid_tracker_restore_115
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission --test replies --test behavior_emulation_115
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- block_actions::tests trades::tests ledgers::tests modify::tests vault_address::tests user_vaults::tests sub_accounts::tests engine::evm_kv_atomicity_tests
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test trades --test block_actions --test account_settings
sha256sum -c "$p/MANIFEST.sha256"
```
