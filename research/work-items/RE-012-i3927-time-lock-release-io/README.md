# RE-012 #3927: the server, gpg and disk side of the time lock alerters

- Issue: #3927 (node-runtime)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, checked in the target bytes by `verify.py` or in the packets named below, except where marked
- Scope included: what the two `time lock alerter` threads (`0x5a35f50`) ask of the binaries server, of gpg and of the
  disk, and an implementation of it in `hl-node`
- Scope excluded: the rules of the alerter, which are in
  [RE-012-node115-time-lock-monitor](../RE-012-node115-time-lock-monitor/README.md)

## Reproduce

    python3 research/work-items/RE-012-i3927-time-lock-release-io/verify.py
    (cd src/node-runtime && cargo test --offline --locked --test time_lock_release)
    (cd src/hl-node && cargo test --offline --locked --test time_lock_alerter)

## What #115 does

`<server>` is `visor_remote` of `api_secrets.json` or the default of the chain. All requests are
`curl -fsS --max-time 300` commands from `0x1535930`, which has nine callers. Six of them serve the alerter:

| Request | Function | `--connect-timeout` |
| --- | --- | --- |
| `<server>/<staging>/active`, a decimal index | `0x15880c0` | none |
| metadata of a visor release | `0x1585990` | none |
| metadata of a publisher visor release | `0x1586d10` | none |
| binary of a release | `0x15a3800` | 5 s |
| `<binary>.asc` | `0x15a12e0` | 5 s |
| the active visor | `0x5a35f50` | 5 s |

Every request is repeated after 1, 3 and 10 s if curl fails, and so is `gpg --verify <asc> <binary>`. What the text means
is not retried: `0x15880c0` parses the index after the last attempt, with the errors of `u64::from_str`.

| Release | Metadata | Binary | gpg |
| --- | --- | --- | --- |
| visor | `<staging>/<index>/visor_metadata.json` | `<staging>/<index>/hl-visor` | yes |
| publisher visor | `<staging>/<index>_metadata.json` | `<staging>/<index>` | no |

The staging directories are `visor_staging_NOT_READY_FOR_USE` and the same name below `validator-publisher/`. The steps are
from the byte matches of [the release records](../RE-012-i3912-release-records/README.md),
[the signed download](../RE-012-i3912-signed-indexed-download/README.md) and
[the binary download](../RE-012-i3912-binary-download/README.md):

1. Metadata that cannot be loaded, or that the two signer lists of the chain do not accept, is a warning. The release goes
   on without an expected hash.
2. The index must be higher than the previous one.
3. The binary, then its signature, are stored in `/tmp` and removed when the alerter has saved its record.
4. The Keccak-256 of the file must be the expected one, if there is one. Only then is `quorum_verified` set.

So a publisher visor without accepted metadata is recorded without any check. The three days and the operator's
`socially_verified` are what protects from it.

## Implementation

- `src/node-runtime/src/time_lock/release.rs`: the files of a release, and the hash from signed metadata.
- `src/hl-node/src/time_lock.rs`: `TimeLockIo` over the HTTPS client of `hl-node`, and the start of the two threads, before
  the state is loaded as in #115 (`0x2aebe8a`, `0x2cb74aa`). The end of a thread ends the node.
- `src/hl-node/src/http_client.rs`: `download`, a GET with the rules of the curl command.

**Differences from #115, on purpose:**

- #115 starts the threads on Mainnet under `run-validator` without any setting. `hl-node` starts them only if
  `hyperliquid_data/spawn_visor_time_lock_alerter` holds `true` and `api_secrets.json` names a `visor_remote`.
- The client of `hl-node` opens loopback connections only, so the server must be on the same machine.
- No shell. gpg gets its arguments directly.
- The active visor stays in memory. #115 writes it to `/tmp/<target>-monitoring` and reads it back.
- The files in `/tmp` must be new and only the node's user can read them.
- A bad `api_secrets.json` ends the start with its position in the file. The panic of #115 can quote a value.

## Tests

`time_lock_alerter` runs `hl-node` with a TLS server on localhost and a shell script in place of gpg: one pass of both
threads, with a new release, an active visor that is known and verified, and an active publisher visor that is too new. It also
covers the retries, a wrong and a missing signature, an unknown certificate, hosts outside this machine, and nodes that are not
configured, which send no request.

`verify.py` rejects five changed copies: other timeouts, waits, a file name and the gpg flag.

## Limits

- No key of the signers is available, so `quorum_verified: true` is tested only with replaced signature recovery.
- gpg itself is not run. Which keys it trusts depends on the operator's key ring, in #115 too.
- Proxy variables and the configuration file of curl have no counterpart.
- The text of curl's own errors is not reproduced.
- On the local chain, metadata that parses ends the thread and then the node, as the panic at `0x14cdae1` does.
- No byte window is added, and no gate of `node-runtime` changes.
