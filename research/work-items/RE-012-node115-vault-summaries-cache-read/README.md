# RE-012: node #115 vault-summary cache: refresh rule, record sources, `leader` filter and read clone

- Component ID: `info-api` (issue #3921, task RE-012)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: repository base `be26ebf7501846b46718d75566b1fc01fa71ce9a`; no external reference source
- Claim status:
  - observations are bound to instructions, relocations and data, and `verify.py` re-derives them;
  - emulated vectors come from `tools/x86_115.py` interpreting target bytes with declared stubs;
  - inferences are labelled, and open items are listed at the end.
- Scope included:
  - the five operations that the `vaultSummaries` future `0x2969340` runs after it copies the request;
  - the cache object, its lock word and its record vector;
  - the per-vault record builder `0x2ed78c0`, and which record field it computes;
  - the read path through `0x29bb680`, `0x2a4a560`, `0x235d840` and `0x294ef80`, including the `leader` filter;
  - the creation cutoff and its clock;
  - the Rust model in `src/info-api/src/response/vault_summaries.rs`.
- Scope excluded:
  - the body of `Vault::vault_equity` `0x44aad40` (see [RE-007 vaults closure](../RE-007-node115-vaults-closure/README.md));
  - what the three builder context words hold;
  - lock tracking, timing and metrics side paths;
  - the vault table's key type and which of its two representations is live;
  - concurrent requests;
  - every other request kind.

This packet answers the two open items of the [response packet](../RE-012-node115-vault-summaries-response/README.md): what `0x2969340` returns, and what `leader` does. It also corrects one binding in the [final-query binding packet](../RE-001-node115-vault-query-future-binding/README.md); see [Correction](#correction).

## Result

Names used below:

| Name | Value |
| --- | --- |
| `O` | the handler's owner, `[[future + 8] + 8]` |
| `C` | the cache object, `O + 0x708` |
| `S` | the state object that the `num_vaults` and compute payloads lock |
| `Q` | the vault table owner, `[S + 0xb00]` |

Each lock wrapper receives a `LockId` at `+0x130` from the object it locks: `O + 0x838` for `C`, and `P + 0x140` for `S = P + 0x10`, where `P` is `[[inner future]]`.

### Request flow in `0x2969340`

| Step | Label (VA, length) | Call | Lock wrapper → payload | Effect |
| --- | --- | --- | --- | --- |
| request copy | none | `0x2969372..0x296937e` | none | Copies the 21-byte `Option<[u8; 20]>` (tag byte, then address) from future `+0x10` to `+0x26`. |
| `num_vaults` | `0x60172a`, 10 | boxed future: vtable `0x6442ed0` (poll `0x297ec20`), inner vtable `0x6442c20` (poll `0x2979780`) | `0x29d7770` → `0x2a366a0` | Returns the vault table length `[Q + 0x15a0]`, read under the state lock. Ready returns it in `rdx` (`mov r12, rdx` at `0x296942d`). |
| `small_vault_summaries_get_len` | `0x601734`, 29 | `0x29694af` | `0x29b8740` → `0x2a42560` | Returns the cached record count `[C + 0x6c0]`, read under the cache lock. |
| count check | none | `cmp rax, r12; je 0x2969615` at `0x29694b4` | none | Equal counts skip the next two steps. |
| `compute_small_vault_summaries` | `0x60170d`, 29 | boxed future: vtable `0x64430f0` (poll `0x297f560`), inner vtable `0x6442ac0` (poll `0x2979c10`) | `0x29b1d20` → `0x2a58040` | Builds a new record vector from the vault table. |
| `small_vault_summaries_update` | `0x601751`, 28 | `0x2969610` | `0x29d5ae0` → `0x2a5c2e0` | Takes the write lock, drops the old records and stores the new vector at `C + 0x6b0`. |
| clock and cutoff | none | `0x2969618..0x29696d3` | none | Reads the clock through GOT `0x64e0990` → `0x1629690`, converts with the inlined `unix_millis`, floors at 0 and applies `saturating_sub(7_200_000)`. |
| `small_vault_summaries_get` | `0x60176d`, 25 | `0x296973e`, synchronous | `0x29bb680` → `0x2a4a560` | Clones the cached records that pass the filter. The 24-byte vector becomes the future's result (`0x2969743..0x2969751`). |

Each `LockId::track` wrapper calls its payload on both the bypass and the tracked path. The call sites are listed in `records.json` under `stages`.

### Cache object `C`

| Offset | Meaning |
| --- | --- |
| `0x6a8` | Lock state word. Readers add `0x10` (`lock cmpxchg` at `0x2a4a5f8`). The writer swaps 0 for 8 (`lock cmpxchg` at `0x2a5c32e`) and releases with a `lock cmpxchg` from 8 to 0 at `0x2a5c4d1`. Readers release with `lock xadd -0x10`; when `old & 0xfffffffffffffff2` equals `0x12`, the slow release runs. |
| `0x6b0`, `0x6b8`, `0x6c0` | Record vector: capacity, pointer, length. Records are `0x78` bytes. |

### Read path (`small_vault_summaries_get`)

`0x2a4a560` takes the shared lock and builds the iterator `{ptr, ptr + len * 0x78, &leader, &cutoff}`. It calls `0x235d840` on both timing paths (`0x2a4a6af` and `0x2a4a9cf`), then releases the lock.

`0x235d840` returns `{0, 8, 0}` when the first `next` yields `None` (tag 3). Otherwise it allocates four records (`0x1e0` bytes) and grows the vector through `0x231e050`.

`0x294ef80` is `next`:

- If the request tag byte is 1 (`cmp byte ptr [rsp], 1` at `0x294efde`), a record is kept when its 20 bytes at `+0x5c` equal the request address. The comparison uses a 16-byte `pcmpeqb` and a 4-byte `movd` lane, then requires `pmovmskb == 0xffff`. The creation time is not read on this path.
- Otherwise, a record is kept when `[record + 0x40] >= cutoff` (`cmp; jae` at `0x294efb0`, an unsigned comparison).
- A kept record is cloned field by field, and every field keeps its offset:
  - the name gets a fresh allocation whose capacity equals its length;
  - for relationship tag 2, an empty child set is rebuilt empty;
  - a non-empty child set is cloned by `0x245e760` after its root is unwrapped. The unwrap's panic Location is std `collections/btree/map.rs:306:46` at `0x64304c0`.

No field is computed on the read path.

### Record builder (`compute_small_vault_summaries`)

`0x2a58040` takes the state lock and iterates the vault table at `Q + 0x1588`. It collects the records through `0x2382fa0`.

The table has two forms. In one, `[Q + 0x1588]` holds a capacity and the table is a deque of `0xd0`-byte entries with the value at entry `+0x18`. In the other, `[Q + 0x1588]` is `i64::MIN` and the walk goes through `0x2390bf0`.

For every entry, `0x2382fa0` first requires `[Q + 0x1340] != 0`. Otherwise it panics with "called `Result::unwrap()` on an `Err` value" (`0x7d3212`) on error word `0x156`, at Location `l1/src/dex_registry/clearinghouses.rs:11:29` (`0x648b990`). It then passes the context `{[Q + 0x1338], Q + 0x80, Q + 0x670}` and calls GOT `0x64e5098` → `0x2ed78c0`.

| Record field (offset) | Source in the vault value | Computation |
| --- | --- | --- |
| relationship (`+0x00..+0x20`) | `+0x00..+0x20` | Clone. For tag 2 the clone uses `0x2f0be20`, with a root unwrap at `btree/map.rs:306:46` (`0x6461750`). |
| name (`+0x20..+0x38`) | String pointer `+0x28`, length `+0x30` | Fresh copy; capacity equals length. |
| tvl (`+0x38`) | none | `vault_equity(value, context)` through GOT `0x64e7920` → `0x44aad40`, then `cvtsi2sd` and `divsd` by the f64 `1e6` at `0x4599a0`. |
| createTimeMillis (`+0x40`) | Date `+0x80`, seconds `+0x84`, nanoseconds `+0x88` | Inlined `unix_millis`: Unix milliseconds, floored at 0 (`cmovg` at `0x2ed7a43`). |
| vaultAddress (`+0x48`) | `+0x8c` | Copy. |
| leader (`+0x5c`) | `+0xa0` | Copy. |
| isClosed (`+0x70`) | byte `+0xb4` | Copy. |

Three millisecond sequences are compared:

- the builder's at `0x2ed79a0..0x2ed7a47`;
- the handler's at `0x2969629..0x29696bf`;
- the standalone `node115-base` `time::unix_millis` body at `0x1567998..0x1567a37` ([RE-001 foundation UTC conversions](../RE-001-node115-foundation-utc-time/README.md)).

All three are the same 41 instructions under one register renaming. The renaming is seeded by the date, seconds and nanoseconds registers. The handler's copy stops before the clamp and then floors with `cmovle`.

### Emulated vectors

`emulate.py` interprets the following target code with `tools/x86_115.py`:

- `0x1567990`;
- the handler window `0x296961e..0x29696d8`;
- the builder `0x2ed78c0`;
- `0x235d840`, with the real `0x294ef80`.

Every external call goes to a declared stub:

- an allocation arena;
- memcpy;
- the equity callee, which returns the case value and has its arguments checked;
- a subtree clone that returns marker values;
- vector growth, with its layout checked;
- an unwrap panic that raises.

`verify.py` compares every vector with an independent model:

| Vector set | Cases | Model matched |
| --- | --- | --- |
| `unix_millis` | 9 dates: the epoch, below 1 ms, exactly 7,200,000 ms, negative, a leap second, year -401, year 262,143 | Proleptic Gregorian milliseconds floored at 0. The model is checked against Python `datetime` for years 1 to 9999. |
| cutoff | 9 | `max(m - 7_200_000, 0)` |
| builder | 13 equities, including `i64::MIN`, `i64::MAX`, `2^53 + 1`, and 5, 15, -15 and 123,456,789,012,342 | `tvl` has the bits of `equity / 1e6`. createTimeMillis equals the standalone `unix_millis` of the same date. |
| selection | 10 queries over 6 records, plus two empty caches | Tag 1 keeps records by leader equality alone. Tag 0, even with address bytes present, keeps records whose creation time is at least the cutoff. |

### Correction

The [final-query binding packet](../RE-001-node115-vault-query-future-binding/README.md) makes three statements about the final get call at `0x296973e`: `rdx` and `rcx` are zero, the call constructs a future, and that future's poll slot `0x6443108` resolves to `0x297f560`. The bytes contradict all three:

- `rdx` is the environment pointer (`mov rdx, rsp` at `0x2969739`). Only `ecx` is zero (`0x296973c`).
- The call is synchronous. `0x29bb680` is a `LockId::track` wrapper, and both of its paths call `0x2a4a560` directly.
- The handler stores vtable `0x64430f0` at `0x2969524..0x296952b`, right after the `compute_small_vault_summaries` label. That vtable's slot `+0x18` is `0x6443108`, which resolves to `0x297f560`, so `0x297f560` polls the compute stage. `verify.py` derives this owner.

The earlier packet is left unchanged.

### Inferences

- `0x1629690` is Chrono `Utc::now`. It calls `Timespec::now` with clock id 0, which reaches `clock_gettime` (GLOB_DAT `0x64e1248`). It panics with "system time before Unix epoch" and adds 719,163 days. The RE-001 UTC packet maps the same entry.
- `0x44aad40` is `Vault::vault_equity`, per the RE-007 vaults closure packet.
- The lock word follows the `parking_lot::RawRwLock` protocol.
- `0x235d840`, `0x294ef80` and `0x2382fa0` have the shapes of std `Vec::from_iter` over `filter().cloned()` and over `map()`.
- The builder-context guard looks like an inlined `Result::unwrap` on a first-clearinghouse lookup. `[Q + 0x1338]` would be a vector pointer and `[Q + 0x1340]` its length.
- Consequence of the refresh rule: while the vault count is unchanged, a request returns the `tvl` computed at the last rebuild. The reference census found no other direct caller of the update. Inlined or indirect writers are not excluded.

### Rust model

`src/info-api/src/response/vault_summaries.rs` adds:

- `RECENT_CREATION_WINDOW_MILLIS` and `TVL_SCALE`;
- `creation_cutoff` and `tvl_from_equity`;
- `VaultSummarySource` with `VaultSummary::from_source`;
- `select_vault_summaries`;
- `VaultSummaryCache` with `refresh` and `get`.

The model takes the creation time already converted by `node115-base` `time::unix_millis`, and the vault equity as a value, because `info-api` depends on neither crate.

For the last four equities, `equity / 1e6` and `equity * (1 / 1e6)` round to different doubles. The target builder gives the quotient: equity 5 yields `0x3ed4f8b588e368f1`, while the reciprocal product is `0x3ed4f8b588e368f0`. The first nine equities give identical bits under both forms. A review of `df1092088` showed that a model using the reciprocal still passed with only those nine, so the four were added. `verify.py` now fails if no builder vector separates the two forms.

`src/info-api/tests/vault_summaries.rs` reads this packet's `records.json` and checks every vector bit for bit: 9 cutoff, 13 builder and 10 selection vectors. It also requires exactly four builder rows to reject the reciprocal form.

## Reproduce

Static analysis only. The binary was not executed natively; `tools/x86_115.py` interprets its bytes. No network was used.

Tools:

- Python 3.12.3, Capstone 5.0.7, and NumPy 2.3.5 (reference census only);
- Ubuntu LLVM 18.1.3 `llvm-objdump`;
- rustc and cargo 1.95.0;
- Linux x86-64;
- `tools/x86_115.py` with SHA-256 `9bcfa7339e2ba137e47f7be9172dc14fd22a135e5352e9647961a9e97b346a0f`.

```sh
python3 research/work-items/RE-012-node115-vault-summaries-cache-read/verify.py --controls
python3 research/work-items/RE-012-node115-vault-summaries-cache-read/export_disassembly.py   # regenerates disassembly.llvm.txt
(cd research/work-items/RE-012-node115-vault-summaries-cache-read && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=4 cargo test --offline --locked --manifest-path src/info-api/Cargo.toml
CARGO_BUILD_JOBS=4 cargo clippy --offline --locked --manifest-path src/info-api/Cargo.toml --all-targets -- -D warnings
```

`verify.py` fails when `records.json` differs from what it derives. `--write-records` regenerates the file.

## Evidence

- Coordinates are linked ELF virtual addresses. FDE extents come from `.eh_frame_hdr` and are half-open. Capstone decodes each listed FDE linearly, and the decode must end exactly at the FDE end.
- `verify.py` checks the following against the target:
  - 22 FDEs and 594 instruction obligations;
  - 8 strings, 18 RELATIVE relocations and 18 data qwords;
  - 1 GLOB_DAT symbol, 3 jump-table entries and 3 panic Locations.
- It computes the following from decoded operands rather than restating them:
  - offsets and the stage chain;
  - the filter and the clone map;
  - the builder sources, the cutoff and the refresh rule;
  - the renaming equivalence.
- Reference census:
  - Method: in `.text`, every E8/E9 rel32 and every RIP-relative disp32 whose field ends an instruction, plus RELATIVE addends.
  - Every payload and wrapper in the chain has only the callers listed in `records.json`.
  - `0x2ed78c0` is reached only through GOT `0x64e5098`, from two call sites in `0x2382fa0`.
  - `0x44aad40` has four GOT call sites: `0x2be530a`, `0x2ed7922`, `0x54afbba` and `0x54bc29a`.
  - Not covered: register-indirect calls, other vtables, and references whose displacement is followed by an immediate.
- `disassembly.llvm.txt` holds 31 `llvm-objdump` windows. Whole FDEs cover the handler, the polls, the builder, the filter, the collector, the clock and `unix_millis`. The lock wrappers and the large payloads are covered by their call windows.

## Implementation and comparison

- The Rust model is described above. No compiled-byte comparison is claimed; the model is tested against the emulated target vectors.
- Negative controls in `--controls`:
  - 26 single-site corruptions of bytes, relocations, data or a Location, all rejected by the static derivation;
  - 12 code or data mutations applied to the interpreter runs, each of which changes a vector set or stops the interpreter.
  - One of them turns the builder's `divsd` by 1e6 into `mulsd` by 1e-6 (opcode byte `0x2ed7a4e`, constant `0x4599a0`). With the original nine equities this mutant was accepted. With the four added equities, the builder vectors reject it.

## Results and limitations

- Measured: 22 complete FDEs with checked extents. Instruction claims cover only the listed sites.
- Emulation covers, with stubbed callees:
  - the whole functions `0x1567990` and `0x2ed78c0`;
  - `0x235d840` together with `0x294ef80`;
  - the handler window `0x296961e..0x29696d8`.
- Open:
  - What the builder context words `[Q + 0x1338]`, `Q + 0x80` and `Q + 0x670` hold.
  - Which vault-table form is live at run time, and its key type.
  - The get payload's call through GOT `0x64e1028` → `0x1562120` with `edi = 0x32`, which runs when a local flag is set and `[C + 0x6a0] == 1`.
  - The slow-lock report (3.0 s, the f64 at `0x459608`) and the metrics paths. None of the open side paths writes the result vector.
  - Concurrency: two requests can both see a count mismatch and both rebuild. Each update replaces the whole vector under the write lock.
- No acceptance gate is requested.
- Next question: does any other path write the vector at `C + 0x6b0`, for example a block-end hook, or is a changed vault count the only rebuild trigger?
