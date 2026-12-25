# RE-009 #3910 · Contract writes from two EVM producers

**The prior contract read never supplies the replacement reference in either
observed call to the updater.** One producer is the account being committed.
The other is a system contract installer with three known initial inputs.
Only the installer gives a concrete receiver bound at the six serializer
sites. [All six global sets remain open](conditional.tsv).

Linux x86-64 node #115, ELF virtual addresses, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This result extends the [Bytes receiver proof](../RE-009-i3910-evm-receivers/README.md).
It changes no existing ownership, byte coverage, acceptance gates or decoder
classifications. The node was read as a file. No node or embedded code was run.

## When a contract row changes

| Input condition | Account commit at `0x38c2a40` | Installer at `0x434d2c0` |
| --- | --- | --- |
| No code or zero logical length | No contract write | All three inputs are nonempty |
| Existing code under the key has different bytes | A successful pin skips the update | Calls the updater to replace the code |
| Existing code matches but the account hash is stale | The pin still skips a contract update | Calls the updater, which skips an equal prefix, then repairs the account |
| Missing code row | Calls the updater for nonempty code | Calls the updater |
| Matching bytes and matching account hash | The pin skips a contract update | Returns before the account and wrapped-HYPE slot writes |

[Account checks](account.py) follow the 168-byte bucket copy in `0x38c3240`.
A touched, non-self-destructed account passes the record at stack +0x2e0
through slot `0x64e9530`. The Arc word is record +0x48, at bucket +0x88.
The writer checks for null and zero original length. For nonempty code,
a zero key or the empty Keccak digest selects the code's cached or freshly
computed hash. With no usable code the all-zero key becomes the empty
digest and a supplied nonempty key survives. These are separate decisions
from deleting the account.

The pinned lookup at `0x38c2bfd` calls `0x3d5e960`. Its ordinary result uses
the signed minimum and a presence word. The present branch releases the pin
and jumps around `0x38c2c57`, regardless of the stored bytes. The missing
and error paths can reach that call. The Arc reloaded from stack +8 is
incremented and passed by reference at stack +0x60. Releasing the temporary
decrements the Arc count. This operation alone does not clone its inner
`Bytes`. The inherited account object's original owner remains unknown.

For the normalized account, nonzero nonce or balance bypasses the final
digest test. Otherwise `0x38c2cf0` branches on equality with the empty
digest. Equality calls `0x3c27ba0` at `0x38c2d1b`, then `0x3c27d10` at
`0x38c2d49` with the account's 20-byte address and DB +0x1210. The account
put is mutually exclusive. The caller tests the returned record again.
At `0x38c3497` equality selects cleanup without processing pending slot
mutations for that account. This covers the observed empty-account case,
including a zero-length code object with an empty hash.

## The installer has a different guard

[The producer checks](producer.py) locate three `.data` descriptors in
`0x434bda0`, verify their RELATIVE pointers, authenticate the complete
`.rodata` inputs by SHA-256 and check static table `0x646e188`. The existing
[system contract metadata](../../../src/evm/src/system.rs) agrees. The lengths
below are bytes. JSON length includes the `0x` prefix and excludes quotes.

| Address byte ×20 | Descriptor | Logical | Backing | MessagePack header | JSON length | LtHash element |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| `33` | `0x64fd8f8` | 544 | 545 | `c5 02 20` | 1090 | 576 |
| `22` | `0x64fd918` | 122 | 123 | `c4 7a` | 246 | 154 |
| `55` | `0x64fd938` | 2041 | 2042 | `c5 07 f9` | 4084 | 2073 |

* The installer derives a key from the descriptor via `0x467ed80`.
  `0x4350478` calls the Once implementation with mode one. This bypasses
  two dispatches on the alternate mode. Slot +32 of `0x64875e8` selects
  `0x434fe30`, which checks length +80 against +64 and uses the original
  prefix at +56. The two hash paths share rate 136, padding byte 1, terminal
  bit 0x80, 32-byte output, and the [linked absorb and squeeze routines](../RE-002-node115-tokio-revm-keccak/README.md).
  A separate [pure Python Keccak](../../../tools/action_wire_usd_send_digest_115.py)
  computes the three keys in [records.json](records.json). Each differs from
  the empty digest and from the hash with the extra padding byte.
* A present old row first compares lengths and then uses `bcmp` for equal
  lengths. Only both matching code and matching account hash take the
  short return at `0x434d518`. This also skips the three writes to wrapped
  HYPE metadata. If installation proceeds, the address check selects only
  `55` repeated twenty times. The nonzero packed values at slots 0, 1 and 2
  represent Wrapped HYPE, WHYPE and 18. Calls at `0x434d706`, `0x434d7d8`
  and `0x434d868` reach `0x3c287d0`. An unchanged installation therefore
  preserves independently changed slot contents.
* The static clone `0x3913e90` returns its own table, pointer, length and
  zero owner word. Builder `0x4325cd0` passes the clone to `0x5bde030`.
  The signed byte comparison skips PUSH data only for 0x60 through 0x7f.
  A linear scan gives 353, 61 and 1,194 opcode positions, respectively.
  Each ends exactly at the buffer end on an opcode other than STOP and
  outside 0xe6 through 0xe8. Consequently the carry calculation requests
  one zero byte. Each allocation requests N+1, copies N, writes the zero
  and has length equal to capacity. Neither the unmodified static input
  nor the unequal-capacity path reaches the output on these inputs.
* The 128-byte Arc stores the new table at +48, backing length at +64,
  owner word at +72 and preserved N at +80. The installer passes a counted
  reference to that same Arc at `0x434d598`. The table is `0x64040c0` or
  `0x64040e8` by allocation parity. The proof retains both alternatives.
  Cloning calls `0x161c5d0` or `0x161c620` and produces table `0x6404008`.
  Its drop is `0x161bc50` on both ordinary and exceptional cleanups.
  Promotion can change the original owner word while preserving the
  promotable table. The prior linked clone, promotion and drop checks run
  again here. No occurrence of an allocation parity or unwind is asserted.

## From borrowed replacement to persisted bytes

[The read path](channels.py) tracks success tag 9 in the decoder through
`0x3d484f0` to tag 5 in `0x3d48830`. The updater `0x3c28a90` uses this
object for comparison and subtracting the old checkpoint element. An exact
logical-prefix match skips subtraction, addition and the store. A non-null
changed row subtracts first. A missing or non-success result bypasses the old
element. All ordinary store paths add the incoming element, the 32-byte
key followed by the logical prefix. See also [the LtHash analysis](../RE-009-i3923-abci-lthash-bytecode/README.md).

The updater preserves entry RDX through R14 and writes that reference at
row +32. `0x3d48af0` spills it at stack +0xa0 and reloads it for both routes.
The optional journal uses a copy at +0x80 in the record beginning at +0x60.
`0x452a3e0` passes that record to `0x38dc850`, which follows record +32 and
then the Arc. The persisted route passes the reference directly to
`0x3916360` at either `0x3d48ece` or `0x3d48fed`. Mode residues 23, 26, 27
and 28 modulo 32 select the latter setup. Both serializer words leave byte
+10 zero. The MessagePack path uses `0x4199e30` and the journal uses
`0x4592490`. Both replace the clone length with the original prefix length.

On success the batch put at `0x3d49026` receives the encoded vector. Its
other operand path uses a zero-length value on serialization error. A null
row reference can reach batch submission while bypassing the put and both
encoders. No claim about durable write success, reader consistency across
calls, crash recovery or all backend error behavior follows.

## Checks and limits

The [direct scan](witness.py) tests every text offset for E8/E9 rel32 and
FF15/FF25 RIP-relative transfers through RELATIVE slots, then checks the
decoded instruction from the enclosing FDE. The 12 calls into eight entries
exclude no computed addresses, register calls or other alias paths. There
are 35 linearly decoded FDEs. Register origins, explicit stack writes and
guard checks include the recovered LSDA edges where applicable. The 41
[ordinary return traces](paths.py) enumerate reachable effects under the
recorded branch constraints. They are conditional checks. Equal-size stale
bytes and a stale key have the same post-conjunction branch. The 36 negative
controls perturb single decoded instructions or single relocation entries
in memory. The tests retain the prior zero-prefix fallback and the earlier
alternative-owner negatives. In particular the six sites receive no new
unconditional destination claims.

Assumptions include valid Rust values, recovered ABI and aggregate layouts,
the initial system descriptors remaining intact, valid cached hashes,
callee-save discipline, no unmodeled alias writes, and the prior non-returning
helpers. A static descriptor is in writable data. The scan cannot certify all
runtime producers of account code. It does not prove a complete installer or
commit implementation.

From the repository root with Python 3.12 and Capstone 5.0.7 run

```sh
p=research/work-items/RE-009-i3910-contract36
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
shasum -a 256 -c "$p/INPUTS.sha256"
python3 -BO "$p/replay.py"
```

Use `--export` with a scratch directory to generate fresh JSON and TSV files.
[Static logs](offline.log) agree on macOS and Linux. The isolated Linux
copy initially lacked the indirect import `tools/reproduce.py`. The
[final input list](INPUTS.sha256) includes it.

## Initial Rust comparison

[The Linux test extract](rust.log) records a separate, earlier Rust patch
with [113 frozen inputs](RUST-SNAPSHOT.sha256). The snapshot identifies the
tested files at that step. It is historical and independent of the static
replay. The original adapter stored an empty contract row for an explicitly
empty deployment and the installer retained stale data under an existing
key. Two new tests failed on those cases. The ordinary account skip test
passed. With the initial fix all 75 selected tests passed, including the
system gas suite's 708 calls and nine installation fixtures. This run tested
the independently authored Rust, whose system contract bytes and hashes
differ from the embedded ones. It preceded the additional empty-account
deletion and wrapped-slot bypass checks above. Those changes require their
own validation. The first isolated build lacked the token adapter's
path-selected `node115-sponge-permutation/lib.rs`. The snapshot includes it.

```sh
CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 RUST_TEST_THREADS=1 \
cargo +1.95.0 test --manifest-path src/evm/Cargo.toml --locked --offline -j1 \
  --lib --test contract_storage_115 --test fork_state_adapter \
  --test system_contract_gas_115 --test transaction_execution_115
```
