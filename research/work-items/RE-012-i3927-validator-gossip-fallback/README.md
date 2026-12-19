# RE-012: what node #115 run-validator does when its gossip file is missing or broken

- Component ID: `node-runtime` (issue #3927, task RE-012). The issue lists the item "missing and
  corrupt configuration ... compare each exit path with the native one". This packet answers it for
  `override_gossip_config.json`, in the run-validator mode only.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `origin/main` `5de5e7f0fb`. New code is MIT. No external or unlicensed source was used.
- Claim status: `verify.py` re-derives every observation from the pinned ELF: slot relocations,
  the census of slot readers and direct callers, jump tables, mode tests, arm reachability, state
  stores, instruction bytes, strings and Locations. Mode 1 = `run-validator` and mode 2 =
  `run-non-validator` come from [RE-008-parent-mode-bytes-115](../RE-008-parent-mode-bytes-115/README.md)
  and [the mode-2 route](../RE-012-node115-nonvalidator-mode2-startup-route/README.md). Field names
  come from [the field-types packet](../RE-012-node115-gossip-config-field-types/README.md).
- Scope included: who calls the two gossip-config loaders, the mode partition of both startup
  futures (`0x2af0660`, `0x2cbbbe0`), the error arm of `0x5644c40`, the default value and second
  load in `0x57d2200`, and the loader's failure classes in `0x5644fd0`. Scope excluded: the join path
  inside `0x2b41b70` (its roots come from [gossip-join-roots](../RE-012-node115-gossip-join-roots/README.md)
  and are not re-derived), the log sink `0x150b310` output format, `0x57d25e0` internals, and
  runtime behaviour. No byte window. No gate change.

## Result

In #115, `run-validator` never stops on a missing or undecodable `override_gossip_config.json`. It
writes a warning and continues with an empty configuration that watches the file. Only a file
for the wrong chain, or a file with no roots, stops it, and those are panics.

| Input (validator, mode 1) | #115 | Evidence |
| --- | --- | --- |
| No regular file, chain Testnet or Sandbox | built-in roots, no message | `0x5644fd0` chain table `0x9287b4` |
| No regular file, chain Mainnet or Local | WARN `using default gossip config: Missing config file: ...`, then an empty watcher | tag `0x40` at `0x56454d1`, then `0x5644c93` |
| Regular file that does not decode | ERROR `failed to load gossip config file at {path}: {err}`, WARN `using default gossip config: ...`, `could not load file, using default value. Error: {err}`, empty watcher that keeps the error | `0x56451ec`, tag `0x41` at `0x56453db`, `0x5644d7f`, `0x57d23e0` |
| File for another chain | panic, `assert_eq!` at `node/src/gossip_config.rs:86:13` | `0x5645c56` to `0x5645d74` (`assert_failed` `0x5a5d3b7`) |
| File with no roots | panic, `assertion failed: !res.read().root_node_ips.is_empty()`, `gossip_config.rs:87:13` | `0x5645dce` |

### 1. Which mode calls which loader

| Slot | Target | Readers in `.text` (all `call [rip+d]`) |
| --- | --- | --- |
| `0x64e74d0` | `0x5644fd0`, fallible loader `(out, chain, &Option<Vec<Ipv4Addr>>)` | `0x2af46b4` (in `0x2af45f0`), `0x2cbbda8` (in `0x2cbbbe0`), `0x5644c70` (in `0x5644c40`) |
| `0x64e7480` | `0x5644c40`, load-or-default `(chain) -> Arc` | `0x2af1310` (in `0x2af0660`), `0x2cbc9e5` (in `0x2cbbbe0`) |

Each function is the addend of exactly one RELATIVE relocation, which is its slot. The census scans
`ff 15`/`ff 25` and `mov r64,[rip+d]` forms over all of `.text` and checks that every hit decodes as
a call in its FDE.

Both startup futures test the mode byte at state 0 (`0x2af06d9 cmp dl,2`, `0x2cbbc5e cmp cl,2`).
Normal-flow reachability, with every call assumed to return, partitions each future:

| Future | Mode-2 arm (run-non-validator) | Other arm (run-validator) |
| --- | --- | --- |
| `0x2af0660` | from `0x2af06e2`: 80 instructions, stores states 4 and 1. It calls `0x2af45f0` (`0x2af072f`) with roots absent (child `+0x28` = `i64::MIN`). With resumes: 84 instructions, no `0x2af1310`. | from `0x2af07eb`: 1,922 instructions, stores states 3 and 1. It reaches `0x2af1310`. With resumes (tables `0x6042bc`, `0x6042d0`, `0x6042e0`, `0x6042f0`): 1,999 instructions, no `0x2af072f`. |
| `0x2cbbbe0` | from `0x2cbbc67`: 150 instructions, stores states 4 and 1. It calls `0x2cbbda8` with roots absent (`0x2cbbc87`). With resumes (table `0x60bc24`): 169 instructions, no `0x2cbc9e5`. | from `0x2cbbdfb`: 1,861 instructions, stores states 3 and 1. It reaches `0x2cbc9e5`. With resumes (tables `0x60bc34`, `0x60bc48`, `0x60bc58`, `0x60bc68`): 1,948 instructions, no `0x2cbbda8`. |

Each stored state value is the immediate `mov al, k` before each edge into the state store. Resumes
are the outer-table entries of those states, followed through every jump table met to a fixpoint.
A table is read until it reaches the next table base of the same FDE, or until an entry leaves the FDE.
The validator result is stored without a test: `0x2cbc9eb mov [rbx+0x4e8], rax`.

`0x2af45f0` has two direct callers, `0x2af072f` and `0x2b42429`, and no RELATIVE reference. The
second is the join path of `0x2b41b70`, which the validator arms call (`0x2af0a5f`, `0x2cbc06b`) and
the mode-2 arms do not. [gossip-join-roots](../RE-012-node115-gossip-join-roots/README.md) shows that
`0x2b42429` always passes a root vector, so it never selects the file. That result is cited, not
re-derived here. **Inference:** the file is loaded with absent roots only through `0x5644c40` in
run-validator, and only through `0x2af45f0`/`0x2cbbda8` in run-non-validator. A failure stops
run-non-validator at `startup.rs:355:17`
([gossip-startup-roots](../RE-012-node115-gossip-startup-roots/README.md)).

### 2. `0x5644c40` never returns an error

The function stores `i64::MIN` (roots absent) at `0x5644c4c` and calls the loader at `0x5644c70`. Tag
`0x44` returns the loaded pointer at `0x5644c92`. Any other tag goes to `0x5644c93`:

1. WARN line: template `0x43460d` (`{} WARN >>> {} @@ {}`), message pieces `0x44f836`
   (`using default gossip config: `) and the NodeError Display `0x564ad60` (slot `0x64e6e88`).
2. `0x57d2200(&{"override_gossip_config.json", create: false}, &chain, Location 0x64aaef8 = gossip_config.rs:113:93)`
   at `0x5644e73`. `0x5644e55` stores create = 0.
3. A `0xb0`-byte Arc of the watcher, then the error is dropped. Return at `0x5644eea`.

The only returns are `0x5644c92` and `0x5644eea`. The other exits are `handle_alloc_error` and
unwinding. [gossip-config-fallback](../RE-012-node115-gossip-config-fallback/README.md) matched most
of this body (partial, 159/161 masked).

### 3. The default `0x57d2200` builds

The create flag is `[rsi+0x18]` (`0x57d221d`). `is_file` (slot `0x64e0950` to `0x1500d20`) selects the branch:

| Field (watcher offset) | No regular file (`0x57d2274..0x57d22a9`) | Regular file, load failed (`0x57d2469..0x57d2498`) |
| --- | --- | --- |
| `n_gossip_peers` `+0x0` | None | None |
| `root_node_ips` `+0x10` | empty (cap 0, ptr 1, len 0) | empty |
| `reserved_peer_ips` `+0x28` | empty (root None, len 0) | empty |
| `try_new_peers` `+0x40` | true | true (`mov word [rbx+0x40],1`) |
| `split_client_blocks` `+0x41` | false | false |
| `chain` `+0x42` | argument | argument |
| check interval `+0x60` | 5.0 s | 5.0 s |
| last error `+0x78` | None | the failed load |
| stamp `+0x80` | `0xf6401a` (1970-01-01) | `0xf6401a` |

The failed second load (`0x57d2392` to `0x57d25e0`, Err tag 2) is reported with `0x43dc01`
(`could not load file, using default value. Error: `). It goes to the log sink `0x150b310` (slot
`0x64e0b18`) with Location `base/src/file_mod_time_tracker.rs:119:17`. The body does not reference
the root assertion text `0x92a75d` or its Location, so the empty default is never checked. A
successful second load (`0x57d249e`) copies the loaded watcher, again without the chain or root check.

### 4. The loader's failure classes

| Class | Site | Result |
| --- | --- | --- |
| No regular file, chain byte 0 or 3 | table `0x9287b4` entries 0 and 3 = `0x56454a8` | tag `0x40` (`0x56454d1`) |
| File load failed | `0x56451ec` template `0x43f557`, printed with `{} ERROR >>> {} @@ {}` (`0x43aaa0`) | tag `0x41` (`0x56453db`) |
| Chain mismatch | `0x5645c56` | `assert_failed` slot `0x64e74c8` to `0x5a5d3b7`, Location `gossip_config.rs:86:13` |
| Empty roots | `0x5645dce` | `panic` slot `0x64df730`, `gossip_config.rs:87:13` |

## Implementation

- `GossipStartup::for_validator` ([startup.rs](../../../src/node-runtime/src/gossip_config/startup.rs))
  models `0x5644c40`. It returns the configuration and the lines #115 writes, as `StartupReport::{Error, Warn, Log}`.
  It returns `Err` only for the two assertion cases (#115 panics).
- `GossipConfigReloader::validator_fallback` ([gossip_config.rs](../../../src/node-runtime/src/gossip_config.rs))
  models `0x57d2200` with create = false. It holds the empty default without the root assertion and starts at the
  epoch stamp. It loads a regular file again, and on failure reports it and keeps the error.
- `hl-node` (`src/hl-node/src/main.rs`) uses it for `run-validator --dry-run` and `--http-bind`. It prints the
  reports to stderr as `gossip ERROR|WARN|LOG: ...`. Before this change, a bad file stopped validator dry-run
  with exit 4. A missing Mainnet file was also silent and selected no roots. For Testnet and Sandbox, the
  validator now gets the built-in roots, as `0x5644fd0` does.
- Local deviation: the two assertion cases exit with code 4 and print `error: gossip configuration failed`,
  as the non-validator path already does. #115 panics. The timestamp and program fields of the ERROR and WARN
  templates are not printed. The `Log` line's sink format is not mapped.

## Reproduce

From the repository root, with Python 3.12, Capstone, and Rust 1.95.0:

```sh
p=research/work-items/RE-012-i3927-validator-gossip-fallback
python3 $p/verify.py                 # about 2 minutes, 12 corruption controls
python3 $p/verify.py --write         # regenerate records.json (deterministic)
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test gossip_validator_fallback
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test gossip_override
bash $p/mutants.sh                   # 5 source mutants, each must fail the tests
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` loads the ELF and graph helpers from the mode-2 route packet's `verify.py` only if that
file's SHA-256 is `dbb2898a...ed1887`. It uses `tools/fde_extents.py` for extents. The 12 corruption
controls each patch one site in an in-memory copy, and each is rejected for its stated reason (see
`records.json`): the mode immediate, a mode-2 jump into the validator arm, mode-2 pending state 3, validator
state 4, an extra slot reader, an extra `0x2af45f0` caller, create = true, default discovery off,
default root capacity 1, the Location line, chain table entry 3 retargeted, and the missing tag.
[offline.log](offline.log) has the outputs.

## Results and limitations

- Observed: the mode partition and the warning-and-default behaviour above. 6 new runtime tests, and the extended
  `gossip_override` CLI test, cover missing (Mainnet, Local), built-in (Testnet, Sandbox), corrupt then repaired,
  valid, chain mismatch, empty roots and directory-at-path. The 5 source mutants (epoch stamp, absorbed assertions,
  no second load, warning text, discovery off) each fail at least one test.
- Not shown: the join-path roots at `0x2b42429` are cited. The log sink format, the program and time fields, and
  what the validator does next with an empty root list are not mapped. Running #115 was not done.
- No byte window and no gate change.

Next question: what does the validator's gossip client do with the empty watcher, and does it ever wait for the
file to gain roots? Start from the reader of `[rbx+0x4e8]` in `0x2cbbbe0`.
