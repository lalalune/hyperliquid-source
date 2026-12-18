# RE-012 · #11361 · Fresh userRole lookup for agents

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

For a key present in the reverse agent tracker, a fresh `userRole` lookup
returns HTTP 200. Its JSON object has `role` equal to `"agent"` and
`data.user` equal to the owner's full lowercase 0x-prefixed address.
The first lookup is sufficient for this case, including when the agent
itself has no named agents.

## Static observations

The trace in `observations.txt` records link-time VAs, selected instructions
and raw bytes, complete FDE bounds and hashes, dispatch tables, literals
and relocated targets. It applies no masks.

1. Request label 30 reaches `0x297652a` and the in-place poll
   `0x2969e50`. On a cache miss the comparison at `0x2969f1a` sees
   byte 5, carrying zero into refresh. See the
   [freshness analysis](../RE-001-node115-role-cache-freshness/README.md)
   for the separate cache-hit path. Refresh polls two boxed futures via
   slots `0x64433a8` and `0x6442d38`, reaching `0x2978580` and
   `0x29c4580`. Both timed paths in `0x2a55500` call `0x2b7cdb0` with
   the state pointer from +0xb00 and the requested 20-byte address.
2. `0x2b7cdd5` addresses state +0x46f0. The
   [restored tracker](../RE-010-node115-agent-tracker-restore-link/README.md)
   is at +0x4660 in this layout. Its
   [third field](../RE-010-node115-agent-tracker-sequence-form/README.md)
   at +0x90 is `agent_to_user`. The narrow lookup at `0x55fedd8` uses
   +0x3b80, likewise +0x90 from its tracker at +0x3af0. Both call
   `0x4716b00`. Its single-entry branch compares the 16-byte prefix
   and four-byte suffix. The indexed path checks the returned index.
   Both hits select the value at +0x1c of a 48-byte entry.
3. On a hit the returned owner is copied to result bytes 1 through 20
   and byte zero becomes 2 at `0x2b7cdfa`. A miss takes the separate
   branch at `0x2b7cde7` to further state checks. After normal refresh
   and cache update, the ready result becomes HTTP response variant 33
   at `0x2976618`.
4. Table `0x642598` takes variant 33 to `0x2f010fa`. The HTTP builder
   `0x2efddf0` invokes `0x2ee27b0` and the role table at `0x64230c`
   takes tag 2 to `0x2ee2894`. The first field uses `role` and the
   relocated variant name `agent`. The second uses `data`, passes the
   payload at +1 and writes an object with the single key `user`. The
   [address writer](../RE-012-node115-vault-summaries-response/README.md)
   uses the same 20-byte input, 42-byte scratch and lowercase alphabet
   as that packet's vault address. Clearing r8d preserves leading zero
   nibbles. The builder sets status 200 at `0x2efe0d8`.

## Local reconstruction and limits

The handler reads `NodeEngine::agent_owner` directly. This engine has no
role cache, so every supported query uses the fresh state. Cache hits and
staleness can yield a different native result. A miss leaves the local
500 response intact until the remaining user, vault, sub-account and
missing-role checks are recovered. This packet makes no claim that
native misses return 500. There is no new cache, tracker or block logic.

The existing offline agent test uses a fixed signature and no private
key. It restores a checkpoint, exercises the local agent mapping and
queries the reconstruction over loopback. The added checks cover the
exact owner encoding, a reversed lookup, an unknown key, malformed and
absent addresses and the unchanged engine root. Before the handler
change the agent query returned 500. No captured binary was executed,
no public network or chain was used and no byte or completion gate
changes.

## Offline checks

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 and Rust 1.95.0, run the following. The new replay rejects 17
one-bit changes in memory. The prior verifiers independently check
the restore, field order, refresh path and address writing.

```sh
set -eu
p=research/work-items/RE-012-i11361-agent-role
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-010-node115-agent-tracker-restore-link/verify.py
python3 -B research/work-items/RE-010-node115-agent-tracker-sequence-form/verify.py
python3 -B research/work-items/RE-001-node115-role-cache-freshness/verify.py --controls
python3 -B research/work-items/RE-012-node115-vault-summaries-response/verify.py --controls
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
    --test agents --test info_request --test info_state --test delegations --test margin_table --lib
```
