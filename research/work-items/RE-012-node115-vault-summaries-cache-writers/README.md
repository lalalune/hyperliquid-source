# RE-012: node #115 vault-summary cache writers: startup construction, the single runtime replacement and the builder context

- Component ID: `info-api` (issue #3921, task RE-012)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: repository main `524f4b8e6c3582222bc9abdcafddcd9e38e03987`; no external reference source
- Claim status:
  - observations are bound to instructions, relocations and data, and `verify.py` re-derives them;
  - emulated vectors come from `tools/x86_115.py` interpreting target bytes with declared stubs;
  - inferences are labelled, and open items are listed at the end.
- Scope included:
  - every function that stores the record vector of the cache object `C`: its constructor, the runtime update payload and the drop glue;
  - how the constructor is reached at startup, and the value it stores;
  - how the startup `C` becomes the handler's `C`: the `ArcInner` move chain in both init futures and its drop;
  - a census of exclusive acquisitions of `[R + 0x6a8]` lock words and of every call to the exclusive slow path;
  - a census of every way the address of a `+0x6a8` word leaves its function, and of the writes to `+0x6a8..0x6c9` that are not lock instructions;
  - the `.data` byte that the constructor copies into `C + 0x6c8`;
  - the three context words the per-vault summary builder receives, the guard in front of them and the field names they belong to.
- Scope excluded:
  - pointers to the vector itself (`+0x6b0`) passed to callees (see [Results and limitations](#results-and-limitations));
  - the lock-id and metrics blocks of `C` (`0x154c700`, `0x47721f0`) and the tracked-lock path of the update payload;
  - the bodies of `Vault::vault_equity` `0x44aad40` and of the calls inside `0x44a9430`;
  - every other request kind.

This packet answers the open question of the [cache-read packet](../RE-012-node115-vault-summaries-cache-read/README.md): whether anything other than the request handler's `small_vault_summaries_update` stage writes the vector at `C + 0x6b0`. It also names the three builder context words that packet left open.

## Result

Names follow the cache-read packet: `O = [[future + 8] + 8]` is the handler's owner, `C = O + 0x708` the cache object, and `Q` the state that owns the vault table. §1 shows that `O` is the pointer `A` to an `ArcInner` whose data starts with a user-role cache and holds `C` at `A + 0x708`.

### 1. Startup construction

`0x2504af0` (FDE `0x2504af0..0x2505032`, 1,346 bytes) builds `C` in place at `rdi` and returns it in `rax`. Emulated with stubbed callees, it writes exactly these bytes of the `0x6d0`-byte object:

| Offset | Value written |
| --- | --- |
| `0x00` | 0 |
| `0x10..0x28` | a fresh copy of the name: capacity, pointer, length |
| `0x128` | dword `1_000_000_000` (the nanosecond niche that encodes `None`) |
| `0x12c..0x158` | 4 stack bytes, then the 0x28-byte result of `0x154c700` (GOT `0x64e1078`), which receives a second copy of the name and the caller's `r8` |
| `0x158..0x400`, `0x400..0x6a8` | the results of `0x47721f0` (GOT `0x64e5c00`) with `ecx = 1` and `ecx = 0` |
| `0x6a8` | lock word 0 (`movups` at `0x2504e93`) |
| `0x6b0..0x6c8` | the 24 bytes at `rsi`: capacity, pointer, length (loaded at `0x2504b27..0x2504b36`; the capacity is stored with the lock word at `0x2504e93`, the rest at `0x2504e8b`) |
| `0x6c8` | `setne` of the `.data` byte `0x64fdc1c` (`0x2504f46`) |

Bytes `0x08..0x10`, `0x28..0x128` and `0x6c9..0x6d0` are not written. A negative name length reaches the capacity-overflow call (GOT `0x64df498`).

The rel32 census finds two callers, `0x2aed998` in `0x2aeaef0` and `0x2cb8fb8` in `0x2cb6500`. Neither future is address-taken. `0x2aeaef0` is called twice from `0x2ae41e0` (`0x2ae4627`, `0x2ae548c`), and `0x2cb6500` twice from `0x2cde430` (`0x2cde6f4`, `0x2cdf58b`). Both callers cite the same eight `node/src/hl_node.rs` Locations (lines 165 to 289).

Reaching definitions over every path into each call were computed through direct jumps, fallthrough and the futures' resume jump tables. They give:

| Register | `0x2aeaef0` | `0x2cb6500` |
| --- | --- | --- |
| `rdi` (`C`) | `rbx + 0x13e0` | `rbx + 0x13e0` |
| `rdi` of the user-role-cache constructor `0x25055d0` | `rbx + 0xcd8` | `rbx + 0xcd8` |
| `rsi` | `rsp + 0x1880` | `rsp + 0x3e0` |
| `rdx`, `rcx` | `"info_handler_small_vault_summaries"` (`0x604ed9`), 34 | `0x60c298`, 34 |
| `r8` | `0x6446358` | `0x644ca00` |

`rbx` is each future's self pointer: `rdi` at entry, spilled once to `[rsp + 0x10]` (`0x2aeaf57`, `0x2cb6567`) and reloaded from there; `verify.py` checks that every `lea` base above resolves to one of the two.

The vector argument is the Ready output of one poll, copied unchanged into the argument slot:

- `rsi` points to an unchanged copy of the Ready output of the poll at `0x2aed8cc` (`0x2cb8eec`). No stack store overlaps the output between the poll and the copy.
- That poll calls `[rax + 0x18]`, where `rax` is either `0x6442ac0` or the vtable reloaded from `[rbx + 0x13f0]`. The only store to `[rbx + 0x13f0]` writes `0x6442ac0` (`0x2aed8b8`, `0x2cb8ed8`).
- RELATIVE slot `0x6442ad8` holds `0x2979c10`, the inner compute poll of the request path. It calls `0x29b1d20` (`0x2979c5c`), which calls the compute payload `0x2a58040` on both tracking paths (`0x29b1d99`, `0x29b25a2`).
- A first output word of `i64::MIN` means Pending; the future then stores state 3 and returns.

Inference: at startup the cache already holds a complete `compute_small_vault_summaries` build, not an empty vector.

#### From the future to the long-lived object

After building a third object `X` with `0x25034f0` (`rdi = rsp + 0x3e0`, resp. `rsp + 0x730`), each future moves the three objects into one `ArcInner` image. `verify.py` derives every operand below from reaching definitions at the calls (memcpy is GLOB_DAT slot `0x64df508`, here called through `r13`):

| Step | Future 1 | Future 2 |
| --- | --- | --- |
| copy the user-role cache, `0x6f8` bytes from `self + 0xcd8` | to `rsp + 0x3210` (`0x2aedc14`) | to `rsp + 0x3210` (`0x2cb91fe`) |
| copy `C`, `0x6d0` bytes from `self + 0x13e0` | to `rsp + 0x3908` (`0x2aedc2b`) | to `rsp + 0x3908` (`0x2cb9215`) |
| copy `X`, `0x6c0` bytes | from `rsp + 0x3e0` to `rsp + 0x3fd8` (`0x2aedc43`) | from `rsp + 0x730` to `rsp + 0x3fd8` (`0x2cb922d`) |
| store strong = 1, weak = 1 | at `rsp + 0x3e0`, `+ 0x3e8` | at `rsp + 0x730`, `+ 0x738` |
| copy the `0x1488` staged bytes behind them | to `rsp + 0x3f0` (`0x2aedc6e`) | to `rsp + 0x740` (`0x2cb9258`) |
| allocate `0x1498` bytes (slot `0x64df480` → `0x6355830`) | `0x2aedc76` | `0x2cb9260` |
| copy the `0x1498`-byte image into the allocation `A` | `0x2aedc98` | `0x2cb9282` |
| `lock inc qword ptr [A]` (strong count) | `0x2aedca6` | `0x2cb9290` |

No other stack store touches the staging area or the image between the `X` constructor call and the increment. The layout is therefore `ArcInner { strong @0, weak @8, data @0x10 }` with data `{ user-role cache @0, C @0x6f8, X @0xdc8 }`, that is, `A + 0x10`, `A + 0x708` and `A + 0xdd8`.

Two observations confirm it:

- The `ArcInner` drops `0x2a966c0` and `0x2c84910` receive the image (landing pads at `0x2aef359` with `rdi = rsp + 0x3e0` and `0x2cba91d` with `rdi = rsp + 0x730`). Each calls the user-role cache drop (`0x2aa1fe0` / `0x2c8dee0`) on `+0x10`, the `C` drop glue (`0x2a9d3c0` / `0x2c8a8e0`, §3) on `+0x708` and the `X` drop (`0x2a9da10` / `0x2c8abe0`) on `+0xdd8`.
- Each object's flag byte is its last field: the constructors store it at `0x6f0`, `0x6c8` and `0x6b8`, and `flag + 8` equals the copied sizes `0x6f8`, `0x6d0` and `0x6c0`.

The vaultSummaries handler loads `O = [[future + 8] + 8]` (`0x29695c6`, `0x29695ca`) and takes `C = O + 0x708` (`0x29695ce`). Inference: `O` is `A`, the `ArcInner` pointer, so the handler's `C` is the startup `C` after the move.

> **Correction** (review of `c27d39314b`): the first version named `rbx + 0xcd8`, the user-role cache, as `O` and derived `C - O = 0x708` from the future frame. In the frame the user-role cache ends at `rbx + 0x13d0`, and `C` starts `0x10` bytes later (the byte at `rbx + 0x13d8` in between is set at `0x2aed804` and cleared after the move at `0x2aedcb0`). That `0x708` is a frame coincidence. In the long-lived object the user-role cache sits `0x6f8` before `C`, and `C` is `0x708` past the `ArcInner` pointer because of the 16-byte header. The census of `[R + 0xdc0]` ("`O` behind an `Arc` header") used a displacement that no container of `C` has; it is replaced by `[R + 0xda0]`, `C`'s lock word seen from the data pointer `A + 0x10`.

### 2. The only runtime replacement

`0x2a5c2e0` (FDE `0x2a5c2e0..0x2a5c7e0`, 1,280 bytes) is reached only by the jump at `0x29d5b6c` and the call at `0x29d62d3`, both in the `LockId::track` wrapper `0x29d5ae0`. The wrapper's only caller is `0x2969610` in the `vaultSummaries` handler future `0x2969340`, which is the `small_vault_summaries_update` stage.

Emulation covers the untracked lock path (`[C + 0x128] = 1e9`, the value the constructor stores) in six cases:

| Case | External calls, in order | Writes into `C` |
| --- | --- | --- |
| uncontended, flag 0 | element drop on `C + 0x6b0` (old vector, lock word 8), dealloc `(old ptr, cap * 0x78, 0)` | `0x6a8..0x6c8` |
| flag 1, `[C + 0x3f8] = 1` | the same, then `0x1562120(0x32)` | `0x6a8..0x6c8` |
| flag 1, `[C + 0x3f8] = 0` | element drop, dealloc | `0x6a8..0x6c8` |
| old capacity 0 | element drop only | `0x6a8..0x6c8` |
| a reader holds the lock (word `0x10`) | exclusive slow path `0x5bb2440(C + 0x6a8, 1e9)`, element drop, dealloc | `0x6a8..0x6c8` |
| a parked waiter at release | slow path, element drop (word 9), dealloc, `0x5bb35f0(C + 0x6a8, 0)` | `0x6a8..0x6c8` |

In every case the new 24-byte vector ends at `C + 0x6b0`, the lock word ends at 0, and no other byte of `C` changes. The old vector's elements are dropped while the write lock is held.

Census of `[R + 0x6a8]` lock words: in the FDEs whose code mentions `[R + 0x6a8]`, 121 FDEs contain a qword `lock cmpxchg` whose address resolves, through reaching definitions, to `[R + 0x6a8]`:

| Operation | FDEs |
| --- | --- |
| exclusive acquire (0 → 8) | 14 |
| exclusive release (8 → 0) | 10, all among the 14 acquirers |
| shared acquire (`+0x10`) | 107, none of them an acquirer |

No other kind occurs on `[R + 0x6a8]`. The remaining `cmpxchg` addresses do not resolve:

- 14 FDEs release 8 → 0 through a pointer reloaded from a stack spill or set in a landing pad. All 14 are the exclusive acquirers.
- `0x1737fc0` and `0x2b0cc50` exchange `0xcc` → `0x84` on a pointer clobbered by a call (inference: the tokio join-handle state, not a lock word).

The same census for the containers of `C` finds no lock operation on either displacement:

- `[R + 0xdb0]` (`C`'s lock word from the `ArcInner` pointer `A`): the two `cmpxchg`s, both in `0x17457f0`, use a pointer loaded from memory, not that displacement;
- `[R + 0xda0]` (from the data pointer `A + 0x10`): no qword `lock cmpxchg` at all.

The slow-path census below also rejects any exclusive slow-path call whose `rdi` is on either displacement.

Every exclusive writer reads one flag byte from the locked object before it acquires the lock:

| Flag offset | Writers |
| --- | --- |
| `0x6c8` | `0x2a5c2e0` |
| `0x6b8` | `0x2a5cc50` |
| `0x6d8` | `0x4fcbe60` |
| `0x6e8` | `0x4fca1c0`, `0x4fccd50` |
| `0x6f0` | `0x2a5d0f0`, `0x4fcc810` |
| `0x718` | `0x2a5c7e0`, `0x2a5d6a0`, `0x4fca680`, `0x4fcb120` |
| `0x730` | `0x4fcc3a0` |
| `0xb20` | `0x4fcb590` |
| `0xb40` | `0x4fcac10` |

Only `0x2a5c2e0` reads `+0x6c8`, and only it calls the summary element drop `0x23297e0`.

The exclusive slow path `0x5bb2440` (GOT `0x64e0ff0`) has 40 call sites:

- 28 pass `lea [R + 0x6a8]`, and all 28 are inside the 14 writers;
- the other 12 pass a static lock (`0x64f00b0`, `0x64f0130`, `0x64f0160` or `0x64fdb00`) or `[R + 0x10]` or `[R + 0x18]`.

### 3. Drop

`0x2a9d3c0` and `0x2c8a8e0` (each 336 bytes) do the same three things:

- call the element drop on `rdi + 0x6b0`;
- free `[rdi + 0x6b8]` with size `cap * 0x78`;
- reach that free through GOT `0x64df4a0`.

The rel32 census finds six callers of each.

### 4. The flag at `C + 0x6c8`

`0x64fdc1c` is a `.data` byte with initial value 1. Its only reference is RELATIVE slot `0x64e5bf8`. All 21 RIP-relative loads of that slot, in 11 functions (among them the two constructors `0x2504af0` and `0x25055d0`), are followed by a byte read. The census found no store.

In `0x2a5c2e0` the flag is copied at entry. Together with `[C + 0x3f8] == 1`, it gates a call to `0x1562120` (GOT `0x64e1028`) with `edi = 0x32` after the lock is released, and the call's result is not read. `0x1562120` uses a thread-local block buffer refilled with `esi = 6` (inference: a ChaCha-based thread RNG).

### 5. Builder context

The guard in the summary collector `0x2382fa0` (at `0x2383024` and `0x23833a4`) is an inlined `Clearinghouses::get(0)`:

- it tests `[Q + 0x1340] != 0` and then loads `[Q + 0x1338]`;
- its failure path builds the same error word `0x156`, message `0x7d3212`, vtable `0x648c5f8` and Location `0x648b990` (`l1/src/dex_registry/clearinghouses.rs:11:29`) as the standalone `0x446b2f0`;
- `0x446b2f0` returns `[list + 8] + idx * 0x510` when `idx < [list + 0x10]`, and unwraps `Err(0x156)` otherwise;
- `0x446b3f0` is the `:17:33` (`get_mut`) twin.

The key `cls` (`0x92936d`) is referenced by four serializers. `0x5480950` and `0x55e9430` take `cls` from `+0x7c0`, and `0x5481900` and `0x55e98c0` from `+0x1330`, so two state layouts exist 0xb70 bytes apart. The checkpoint writer `0x5481900` serializes four three-byte keys of the `+0x1330` layout:

| Key | Field offset | Serialized at |
| --- | --- | --- |
| `cls` | `+0x1330` | `0x5481aae` |
| `scl` | `+0x80` | `0x5481afe` |
| `blp` | `+0x670` | `0x5481beb`, written by `0x5674790` |
| `vlt` | `+0x1588` | `0x5481c73`, written by `0x5673e00` |

These offsets match the builder context exactly:

| Context word | Value | Meaning |
| --- | --- | --- |
| `ctx[0]` | `[Q + 0x1338]` | `&cls[0]` (`cls` is a vector at `+0x1330`: capacity, pointer, length) |
| `ctx[1]` | `Q + 0x80` | `&scl` |
| `ctx[2]` | `Q + 0x670` | `&blp` |

The vault table is `vlt` at `Q + 0x1588`, and its count is at `+0x15a0` (`0x2a5813d`, `0x2a58165`, `0x2a3677d`).

The context pointer reaches the vault amount routine unchanged:

1. `0x2383081` passes it in `rdx`;
2. the builder keeps it in `r13` (`0x2ed78ce`);
3. `0x2ed791f` passes it to `vault_equity` in `rsi`;
4. `vault_equity` keeps it in `rbx` (`0x44aad4e`);
5. `0x44aad5b` passes it to `0x44a9430` in `rdi`.

In `0x44a9430`:

- `ctx[0] + 0x60` goes to `0x4716be0`;
- `ctx[0] + 0x148` goes to `0x3beb980`;
- `ctx[1] + 0x370` goes to `0x4716cc0`;
- `ctx[2]` goes to `0x369a210`, and `ctx[2] + 0x58` to `0x3694920`;
- an unsigned division by 100 is added to the result.

Inferences: `cls`, `scl`, `blp` and `vlt` are the clearinghouse list, the spot clearinghouse, the borrow-lend pool and the vault table. `vault_equity` combines the first clearinghouse's account value, a spot balance and a borrow-lend position. The serialized key names are observations; these meanings are not.

### 6. Where a `+0x6a8` address goes, and plain writes of the word

A writer could take a `C` lock inside a callee that receives the lock address, or write the word without a lock instruction. `verify.py` closes both routes for the 151 FDEs whose code mentions `[R + 0x6a8]` (R not `rsp`/`rip`):

- They hold 363 `lea r, [R + 0x6a8]`.
- `.text` has 6 `add r, 0x6a8` (not `rsp`), and their FDEs are added to the scan.

For every call and tail jump, reaching definitions give each argument register that can hold such an address. Each callee is then classified by what it does with that register:

- the memory offsets it loads or stores through the register. Every operand form is parsed (`[rdi + 8]`, `[rbx - 0x10]`, `[rax + rcx*8 + 0x20]`). Offsets are followed through copies, `add` and `sub` of a constant, base-only `lea` and `cmov`. A `lea` operand only computes an address and is not an access; the loads, stores and forwards that use the computed address are;
- whether it loads the qword there and dereferences it;
- whether it reads the register at all, following unchanged copies into the calls it makes, two levels deep;
- which addresses derived from it (argument plus an offset) it passes on. Such an address counts as an access at that offset unless the receiving callee does not read the register.

An address computed from the argument with a variable (pointer arithmetic or an indexed `lea`), or the argument used in an indexed operand, makes the callee unresolved, and `verify.py` fails. A shift or multiply of the address (the parking_lot bucket hash) yields a number, not an address, so the bucket accesses it indexes are not accesses through the argument. A word-only callee must pass the unchanged address only to code that does not read it, to an import that does not take it, or to another word-only callee. C library imports are named from their GLOB_DAT symbols.

| Class | Callee (argument) | Sites | Meaning |
| --- | --- | --- | --- |
| word only | `0x5bb1a60` (slot `0x64e0fd8`), `0x5bb2110` (`0x64e0fe8`), `0x5bb2440` (`0x64e0ff0`), `0x5bb35f0` (`0x64e1000`), all `rdi` | 107, 105, 28, 10 | the parking_lot slow paths access only `[arg + 0]`; the copies they pass on reach `sched_yield` or functions that never read them |
| not read | `0x5bb2110` `rcx`, `0x5c842e0` `rcx` | 8, 8 | `rcx` is not read; its only onward use is `rcx` of `0x5bb6400` (not read) or of `clock_gettime` (2 arguments) |
| pointer field | `0x5a8c9f0` (slot `0x64e7270`), `0x5ce86d0` (`0x64dfdb8`), `0x5ce8da0` (`0x64dfdc8`) | 4, 2, 2 | loads `[arg]` and dereferences it (`Arc` drop paths; `0x5a8c9f0`: `lock dec qword ptr [rbx + 8]` at `0x5a8ca06`), so the `+0x6a8` qword is a pointer, not a lock word |
| beyond C | `0x15b9940`, `0x172f2b0`, `0x2a9a390`, `0x5628d20` | 2 each | load or store past the `0x28` bytes from `C`'s lock word to its end: `[arg + 0x60]` (`0x15b9994`, `0x172f304`); `+0x30`, `+0x40`, `+0x49` (`0x2a9a3b4..0x2a9a3bc`) and a byte store at `+0x59` (`0x2a9a3a8`); `[arg + 0x458]` and `[arg + 0x460]` (`0x5628d2f`, `0x5628d4e`). The first three also read `+0x0..0x20` (`0x2a9a390` also `+0x1`); all pass on `arg + 0x8` or `arg + 0x28` and more |
| beyond C | `memcpy` destination in constructors `0x2505040`, `0x5649680`, `0x567bd50` | 3 | copies `0x88` or `0x478` bytes, which is more than `0x28` |
| btree node | `memmove`, fed by `add rdi, 0x6a8` in `0x1caed00`, `0x34c4f80`, `0x34df190` (twice) and `0x4c37410` | 5 | non-constant sizes, in functions whose panic Locations are `alloc/.../btree/node.rs` (inference: edge arrays of B-tree nodes) |

`verify.py` fails on any other class (`inside C`, `negative offset`, unresolved forms, a callee that only passes the address on to code that reads it), any unresolved callee, or any copy of such an address stored outside the stack frame. The 120 copies are all stack spills: 112 in shared readers and 8 in the exclusive writers. `beyond C` needs a load or store of the callee's own at or past `+0x28`. An address computed there, or a derived address passed on, does not qualify; such a callee falls to `inside C` and fails.

> **Correction** (review of `c27d39314b`): the first version matched only `[reg]` and `[reg + 0x..]` operands of the unchanged argument register. It missed decimal displacements (`[rbx + 8]` at `0x15b995b`, `0x172f2cb`, `0x2a9a6b9`, `0x2a9a7dd`; `[rbx + 1]` at `0x2a9a6b1`), negative and indexed forms, and accesses through `add`- or `lea`-derived registers (`lea rbx, [rdi + 8]` in `0x5628d20`). It also accepted a callee that only passed the address on, and analysed only the first eight forwards. With the corrected method every class and site count is unchanged; the offsets above now include `+0x1` and `+0x8`.

> **Correction** (review of `a193b878db`): that version still counted `lea` operands of the argument as accesses, and it decided `beyond C` before `inside C` on any offset at or past `+0x28`. So a callee that only computed an address past `C`'s end hid a real write inside `C`: `lea rax, [rdi + 0x28]; mov [rdi + 8], rsi` was classed `beyond C`, and that callee writes `C + 0x6b0`, the vector capacity. Now `lea` operands are not accesses, and `beyond C` needs a load or store at or past `+0x28` (rule above). Classes and site counts are unchanged, because each of the four callees loads or stores there (table). The records drop the offsets that only a `lea` produced:
> - `+0x28` and `+0x30` of `0x15b9940` and `0x172f2b0`;
> - `+0x28` of `0x2a9a390`;
> - `+0x8` of `0x5628d20`.
>
> `0x5a8c9f0`'s first dereference moves from `lea rdi, [rbx + 0x10]` (`0x5a8c9f7`) to `0x5a8ca06`.

Of the 11 functions that read the flag byte `0x64fdc1c`, ten store it with `setne` at one object offset each, and `0x24b7920` stores none:

| Flag offset | Constructors |
| --- | --- |
| none | `0x24b7920` |
| `0x6b8` | `0x25034f0` |
| `0x6c8` | `0x2504af0` |
| `0x6d8` | `0x2504590` |
| `0x6e8` | `0x2504010` |
| `0x6f0` | `0x25055d0`, `0x567c260` |
| `0x718` | `0x2503a40` |
| `0x730` | `0x2505040` |
| `0xb20` | `0x567bd50` |
| `0xb40` | `0x5649680` |

Every constructor offset is the entry flag offset of at least one exclusive writer in §2, and every writer's offset belongs to a constructor. Inference: the flag sits right after `RwLock<T>`, so its offset is `0x6b0 + size_of::<T>()`. Only `0x2504af0` initialises a `+0x6c8` flag, and only `0x2a5c2e0` reads one.

Writes into `[R + 0x6a8, R + 0x6c9)` that are not lock instructions occur in 16 FDEs:

- Seven are the constructors above. Only `0x2504af0` has flag `+0x6c8`.
- Three write values that cannot be a lock word:
  - `0x2ae7fd0` and `0x2cb37d0` store a `movsd` double at `+0x6a8`;
  - `0x2cad9b0` stores a byte at `+0x6a8` and `+0x6a9` and a word at `+0x6aa`.
- Six store a register qword at `+0x6a8`:
  - in `0x15c5390`, `0x1737fc0` and `0x2b0cc50` (hyper-fork client, futures-util select), the same functions pass `+0x6a8` addresses to the beyond-C callees above;
  - `0x2ad7140`, `0x5a64aa0` and `0x5a806f0` are the residue: they pass no `+0x6a8` address on. Their panic Locations are chrono, rocksdb and tokio `poll_evented`, `base/src/lu.rs` and `net_utils/src/tcp/read.rs`.

`verify.py` types each residue store (records `pointer_census.residue`). Each stores a copy of another field of the same object (loaded through the same base) or the constant 9, never the constant 0 that initialises a lock word. The base is the FDE's own argument, and a load or store through it reaches past `C`'s end (`+0x6d0`). Only accesses count whose base definitions are a subset of those at the store and include that argument; a `lea` does not count.

| FDE (object) | Store at `+0x6a8` | Value | Stores at `+0x6b0..0x6d0`, same base | Farthest access |
| --- | --- | --- | --- | --- |
| `0x2ad7140` (`rsi`) | `0x2ad936d` | `[rbx + 0x5e0]` | `0x5c842e0(edi = 1)` result: `rax` at `+0x6b0`, `edx` as a dword at `+0x6b8`; `0x605c55` (`"EvmKvsMsg"`) or `[rbx + 0x6d0]` at `+0x6c0`; 9 or `[rbx + 0x6d8]` at `+0x6c8` | `[rbx + 0xff8]` (`0x2ad726e`) |
| `0x5a64aa0` (`rsi`) | `0x5a68f1d` | 9 or `[r8 + 0x678]` | `0x3d0900` or `[r8 + 0x680]` at `+0x6b0` | `[r8 + 0x8da]` (`0x5a65601`) |
| `0x5a806f0` (`rdi`) | `0x5a80c8d` | `[rbx + 0x678]` | `[rbx + 0x680]` at `+0x6b0` | `[rbx + 0x918]` (`0x5a808c9`) |

`0x5c842e0` calls `clock_gettime(edi, &ts)` through GLOB_DAT `0x64e1248` and returns `tv_sec` in `rax` and `tv_nsec` (checked `< 1e9`) in `rdx`; `edi = 1` is `CLOCK_MONOTONIC`. In `0x2ad7140`'s object, `+0x6b8` receives a dword and `+0x6c0` a pointer to the 9 bytes `"EvmKvsMsg"` (or a copy of `+0x6d0`). In `C`, `+0x6b8` is the vector pointer, `+0x6c0` the vector length and `+0x6c8` the flag byte. `0x5a64aa0` and `0x5a806f0` copy the qwords at `+0x678` and `+0x680` into `+0x6a8` and `+0x6b0`; `0x5a64aa0` may store the constants 9 and `0x3d0900` (4,000,000) there instead. Inferences: `0x2ad7140` stores a monotonic timestamp (`tv_sec`, `tv_nsec`) and a `&'static str` name with its length; all three objects are other types, not a `C`. For `0x5a64aa0` and `0x5a806f0` this rests on the copies and the reach.

`verify.py` fails unless `0x2504af0` is the only FDE that both stores a whole qword or wider word at `+0x6a8` and a byte at `+0x6c8` without a lock instruction (a `C`-like initialiser). `0x2ad7140` stores a qword at `+0x6c8` (`0x2ad9408`), not a byte.

Writes through a register that holds `lea [R + 0x6a8..0x6c8]` occur in 9 FDEs:

- six exclusive writers, under their lock. `0x2a5c2e0` writes `+0x6b0` and `+0x6c0` through `r12 = rbx + 0x6b0`.
- the same three non-lock-word FDEs: `0x2ae7fd0` and `0x2cb37d0` at `+0x6c0`, and `0x2cad9b0` at `+0x6aa` and `+0x6b2`.

This scan uses the same operand parser and derived-pointer tracking, and fails on an indexed or computed form. A lock instruction on the word itself through such a register is the lock protocol of the 107 shared readers and is left to the lock census.

## Reproduce

Static analysis only. The binary was not executed natively; `tools/x86_115.py` interprets its bytes. No network was used.

Tools:

- Python 3.12.3, Capstone 5.0.7 and NumPy 2.3.5;
- Ubuntu LLVM 18.1.3 `llvm-objdump`;
- Linux x86-64;
- `tools/x86_115.py` with SHA-256 `9bcfa7339e2ba137e47f7be9172dc14fd22a135e5352e9647961a9e97b346a0f`.

```sh
python3 research/work-items/RE-012-node115-vault-summaries-cache-writers/verify.py --controls
python3 research/work-items/RE-012-node115-vault-summaries-cache-writers/export_disassembly.py   # regenerates disassembly.llvm.txt
(cd research/work-items/RE-012-node115-vault-summaries-cache-writers && sha256sum -c MANIFEST.sha256)
```

`verify.py` fails when `records.json` differs from what it derives. `--write-records` regenerates the file. A run takes about 45 seconds; `--controls` re-derives once per control and takes about 15 minutes.

## Evidence

- Coordinates are linked ELF virtual addresses. FDE extents come from `.eh_frame_hdr` and are half-open. Capstone decodes each FDE linearly, and the decode must end exactly at the FDE end.
- `verify.py` checks the following against the target:
  - 27 FDEs with 227 instruction obligations (new: the residue stores of `0x2ad7140` and the clock call `0x5c842e0`);
  - 12 strings;
  - 14 RELATIVE relocation slots (GLOB_DAT imports are named from `.dynsym`);
  - 2 panic Locations;
  - the `.data` flag byte and every reference to it.
- It derives the following from decoded operands rather than restating them:
  - the startup arguments, using reaching definitions over direct jumps, fallthrough and bounded jump tables;
  - the `ArcInner` move chain, its drop and the handler's `C` offset, the poll vtable and the Ready-output copy;
  - the lock census, the writer flags and the slow-path census;
  - the context offsets and the field offset after every `cls` key reference;
  - the reference census.
- Reference census:
  - Method: every E8/E9 rel32 and RIP-relative disp32 in `.text` (an immediate of 0, 1, 2 or 4 bytes may follow the field), decoded inside its FDE, plus RELATIVE addends.
  - Not covered: register-indirect calls whose target is not a RELATIVE slot.
- Reaching definitions:
  - Calls are assumed to return and to clobber the System V volatile registers.
  - A `nop` or `int3` with no predecessor is treated as unreachable padding.
  - A jump table ends at the next table base of the same FDE, or at the first entry that is not an instruction start.
  - Definitions that pass through a stack spill, a landing pad or an unlisted indirect entry are reported as unresolved.
- `emulate.py` runs `0x2504af0` and `0x2a5c2e0`:
  - Stubs are keyed by the authentic relocation targets (memcpy by its GLOB_DAT slot `0x64df508`) and log every external call; all memory writes are logged.
  - It adds one local decode, `cvtsi2sd xmm, r/m32`, which the shared interpreter refuses. The shared interpreter is unchanged.
- `disassembly.llvm.txt` holds 71 `llvm-objdump` windows:
  - whole FDEs for the constructor, the update payload, both drop glues, both `ArcInner` drops, `Clearinghouses::get` and `get_mut`, and `0x44a9430`;
  - each init future's self-pointer spill, `ArcInner` move chain and landing-pad drop, and the handler's `C = O + 0x708`;
  - the cited call windows and each writer's entry;
  - the pointer-census callees `0x5a8c9f0`, `0x15b9940`, `0x172f2b0` and `0x5628d20`, the entries of `0x5ce86d0` and `0x5ce8da0`, two `add rdi, 0x6a8` sites, the constructor `memcpy` and flag, and the nine non-constructor plain stores.

## Implementation and comparison

- Rust: `VaultSummaryCache` in `src/info-api/src/response/vault_summaries.rs` no longer derives `Default`, an empty cache that the first request with any vaults rebuilds. `VaultSummaryCache::from_startup_build` creates it holding a complete build, as `0x2504af0` does at startup, and `InfoStateSnapshot::new` passes the build of an empty vault table. A request whose vault count still equals the startup count therefore serves the startup records and their `tvl`, as the target does.
- `startup_build_is_served_until_the_vault_count_changes` in `src/info-api/tests/vault_summaries.rs` binds this to `records.json`: both futures' `inner_poll` `0x2979c10`, the constructor calls `0x2aed998` and `0x2cb8fb8`, and the constructor's vector store. It also binds to the cache-read packet's compute stage (inner poll `0x2979c10`) and its equal-count branch target `0x2969615`. Two mutants of the cache type fail it: `refresh` always rebuilding, and a startup build that keeps no records.
- `request_serves_the_startup_build_while_the_vault_count_is_unchanged` in the same file covers the request path. It posts `{"type":"vaultSummaries"}` to `InfoApiServer::handle_post`:
  - The startup cache holds two records built at equity `2.5e6` (`tvl` `2.5`), the second for a closed vault, and the same two vaults now hold `7e6`. Two requests return the startup body.
  - A third vault changes the count, so the next request rebuilds every vault, the closed one included, from the current equity (`tvl` `7.0`).
  - A later equity change at the same count does not change the body.
  - The test binds to the cache-read records of the comparison at `0x29694b4`: `cmp rax, r12` with `r12` from `mov r12, rdx` (the `num_vaults` result) and `je 0x2969615`. It also binds to the single `table_len` `5536` (`0x15a0`), which the cache-read `verify.py` derives from both `num_vaults` loads (`0x2a3677d`, `0x2a36866`) and both compute-stage loads (`0x2a58165`, `0x2a58292`), and to the builder's isClosed copy (vault `+0xb4` to record `+0x70`, `0x2ed78d7` and `0x2ed7a9a`; the builder `0x2ed78c0` has no branch on it).
  - Three handler mutants fail it: `refresh(usize::MAX, ..)` and `refresh(vaults.len() + 1, ..)`, which rebuild on every request, and `refresh(vault_cache.len(), ..)`, which never rebuilds.
  - > **Correction** (review of `756ef9dafb`): the first version tested `VaultSummaryCache` directly. No test sent a request through the handler, so handler mutants that rebuild on every request passed every suite.
- `request_selects_by_the_requested_leader_or_the_wall_clock_cutoff` posts requests with and without `leader` to a five-vault table. The wall clock (`vault_now_ms`) is `10_000_000` and the exchange time `20_000_000`:
  - without `leader`, or with `"leader":null`, the records created at or after `now - 7_200_000` are returned, including the record created exactly at the cutoff and the closed vault's record; the one created 1 ms earlier is dropped;
  - with `leader`, every record of that leader is returned whatever its creation time, and an unknown leader returns `[]`.
  - It binds to the cache-read records: the request copy to future `+0x26` (`request_copy_offset` `38`), `leader_some_tag` `1`, `leader_match_skips_cutoff`, and the clock (GOT `0x64e0990` → `0x1629690`, which calls `clock_gettime`).
- Five more handler mutants fail these two tests, each applied alone to the `vaultSummaries` arm of `src/info-api/src/handler.rs`: counting only open vaults (`vaults.iter().filter(|v| !v.is_closed).count()`), building only open vaults, `get(None, cutoff)`, a cutoff from `exchange_time_ms`, and `get(leader.as_ref(), 0)`. The three mutants above still fail.
  - > **Correction** (review of `1490b27b86`): that version used only open vaults, no `leader` and a cutoff of 0, so these five mutants passed every info-api test.
- Compiled-byte comparison is not yet measured.
- Negative controls in `--controls`:
  - 33 static controls and 9 emulation controls. Each names the check it must trip (`CONTROL_EXPECT`, `EMULATION_EXPECT`): text of the first line of the `AssertionError` it raises, or for an emulation control a vector claim that `check_emulation` names as broken (it lists every claim a vector breaks). A control fails if no check rejects it, if another check rejects it, or if it only changes the derived records.
  - > **Correction** (review of `c27d39314b`): the first version counted a control as rejected whenever the derived records differed from the unmutated run, without checking which assertion fired, and compared emulation vectors instead of checking their claims. Its `C`-like initialiser check could not fire: the constructor-flag check rejects any second `+0x6c8` constructor first. Each of the 38 earlier controls trips its intended check.
  - Three of the static controls touch bytes that carry no instruction obligation, so the all-paths and census logic must catch them: the two resume-path `lea` of `C` (`0x2aee48f`, `0x2cb99bf`), and writer `0x2a5d6a0`'s flag read moved to `+0x6c8`. Three more test the pointer census:
    - constructor `0x2505040`'s flag moved to `+0x6c8`;
    - its `memcpy` size cut to `0x20`;
    - the `Arc` drop `0x5a8c9f0` made to use its argument directly instead of loading it.
  - Four controls test the `ArcInner` link (review of `c27d39314b`):
    - the lock of an unrelated RwLock (FDE `0x5ce7380`, word `[rdi + 0x130]`, sites `0x5ce74b0`, `0x5ce74c9`, `0x5ce7517`, `0x5ce74d3`, `0x5ce74ef`) moved to `[rdi + 0xda0]`, and in a second control to `[rdi + 0xdb0]`;
    - future 1's user-role cache copy shortened from `0x6f8` to `0x700` bytes (`0x2aedc0c`, no obligation);
    - the `ArcInner` drop `0x2a966c0` pointed at `+0x710` instead of `+0x708` for `C` (`0x2a966d0`, no obligation).
  - Eight controls test the operand forms (reviews of `c27d39314b` and `a193b878db`). The shared slow-path slot `0x64e0fd8` (107 sites) is redirected:
    - to `0x5ca5df0` (reads and writes `[rdi + 8]`) and to `0x5d48460` (`mov [rdi + 8], rsi`): `inside C`;
    - to `0x14e5aa0` (`lock inc [rdi - 0x10]`): `negative offset`;
    - to `0x5d48460` rewritten as `mov [rdi + rsi*8], rsi`: unresolved form;
    - to `0x5d48460` rewritten as `lea rax, [rdi + 8]; mov [rax], rsi`: `inside C` through a derived register;
    - to `0x5d48460` rewritten as `lea rax, [rdi + 0x28]; mov [rdi + 8], rsi`: `inside C`. The address computed past `C`'s end must not hide the write (review of `a193b878db`; the earlier method classed it `beyond C`).
  - The park slot `0x64ec158` is redirected to `0x5d48460`, so the word-only slow paths pass the address to a writer of `[rdi + 8]`.
  - Writer `0x4fcbe60`'s store through `lea [rbx + 0x6b0]` (`0x4fcc092`) is made indexed (`[rax + rbp]`).
  - Two controls reach checks that no other control trips (review of `c27d39314b`):
    - shared reader `0x2a35640`'s slow-path call at `0x2a356c4` is moved from slot `0x64e0fd8` to the exclusive slot `0x64e0ff0`: an exclusive slow path outside the writers;
    - `0x2ad7140`'s `mov qword ptr [rbx + 0x6c8], rsi` (`0x2ad9408`) becomes a byte store from `sil`: a second `C`-like initialiser.
  - Residue typing: `0x5a806f0`'s `mov rdi, qword ptr [rbx + 0x678]` (`0x5a80c64`) becomes `xor edi, edi` and a 5-byte `nop`, so `0x5a80c8d` stores 0 at `+0x6a8`. The residue check rejects it.

## Results and limitations

- Measured:
  - 2 complete FDEs emulated (constructor and update payload), with stubbed callees;
  - 10 vectors;
  - 121 FDEs with a resolved `[R + 0x6a8]` lock operation; the unresolved operations are in 14 of them and in 2 others;
  - 40 slow-path sites classified;
  - 290 argument passes of a `+0x6a8` address to 15 callee and register pairs, from 151 + 5 scanned FDEs, all classified;
  - 120 pointer spills, all to the stack;
  - 16 FDEs with plain writes of the word, and 9 with writes through derived pointers, all classified. The three residue qword stores are typed by value, neighbouring stores and reach.
- Within this method, the vector at `C + 0x6b0` is written at three places:
  - at startup by `0x2504af0`, with a complete build;
  - at run time only by `0x2a5c2e0`, reached only from the request handler's update stage;
  - when `C` is dropped, by `0x2a9d3c0` and `0x2c8a8e0`.
- Consequence: the vault count check at `0x29694b4` is the only rebuild trigger, and a block-end refresh does not exist in the covered code.
- Open:
  - The pointer census covers addresses formed as `lea [R + 0x6a8]` or `add r, 0x6a8`, followed through register copies inside one function.
    - Not covered: addresses rebuilt from a stack spill and then passed on, which the census only counts as spills.
    - A derived address passed to an unresolved (vtable) callee counts as an access at its offset.
    - Not covered: pointers to the vector (`lea [R + 0x6b0]`) passed to callees. `0x2a5c2e0` passes one to the element drop `0x23297e0`.
  - Callee use is followed two levels deep. The `btree node` class rests on panic Locations (inference). That the residue objects are not a `C` is a type inference from their values, `0x2ad7140`'s layout and their reach.
  - Inside a callee, an address stored to memory (a spill or a field) and loaded back is not followed; only register copies are.
  - `beyond C` and `pointer field` are type inferences: a load or store past `C`'s end, or the word used as a pointer, shows that the pointee is not a `C`. Such a callee's other accesses near the word are not classified.
  - Plain writes are found by displacement from the object base. A move of a whole `O` or `C` through `memcpy` is not seen; it preserves the contents.
  - `C` inside its `ArcInner` is covered by the lock and slow-path censuses (`[R + 0xdb0]`, `[R + 0xda0]`), not by the pointer census. Frame and stack copies (`rbx + 0x1a88` inside the startup futures, the staging area and the image) are not covered.
  - That the handler's `O` is the `ArcInner` pointer `A` rests on the matching offset `0x708` (inference); the handoff of `A` from the init futures to the handler future is not traced.
  - Whether anything writes `0x64fdc1c` other than through the RELATIVE slot.
  - The tracked-lock path of `0x2a5c2e0` uses a byte `lock cmpxchg` that the interpreter does not decode. Its vector store is the same code after the join at `0x2a5c3f9`, but it is not emulated.
- No acceptance gate is requested.
- Next question: does any `lea [R + 0x6b0]` vector pointer passed to a callee in the 121 lock-user FDEs reach code that writes it, other than the element drop in `0x2a5c2e0`?
