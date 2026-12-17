# RE-012: Who builds the consensus connection future, and whose port is +0x390?

- Component ID: transport (issue #3911), with the consensus server as the
  observed caller. Task RE-012.
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `4a23c8594` (origin/main) plus this change.
- Claim status: observation for the instruction facts and censuses below,
  inference where marked, unresolved items listed at the end.
- Scope included: the spawn chain that ends in the connection poll
  `0x2af8be0`, the builder's writes to the future fields the
  [teardown packet](../RE-012-consensus-connection-teardown-115/README.md)
  left open (+0x390, +0x392, +0x393..+0x3a4, +0x138), the matching count
  increment and its key, and the provenance of the +0x390 word through the
  server's `select!` arm and accept poll. Scope excluded: the registry lookup
  internals (`0x2db50f0`, `0x2423f70`, `0x1d662d0`, `0x24c9eb0`), the
  `server_is_node_ip` lookup `0x4f0e050`, Tokio scheduling, the external tx
  and rpc futures, and where the three listeners are bound.

## Answer

1. **Builder.** The connection future is built only by `0x29f7280`, the
   count-admission wrapper of
   [RE-001 address-count admission](../RE-001-node115-consensus-address-count-admission/README.md).
   It is called only at `0x2afaa79`, in the consensus server loop `0x2afa140`
   (`node/src/consensus/server.rs`), on `select!` arm 1. That arm accepts on
   the listener at server+0x28, labelled `consensus network`.
2. **+0x390 is the listener's port, not the peer's port.** It is the u16 at
   stream+0x90 of the accepted stream. The stream constructor `0x4784d00` writes
   that word from its fourth argument. The accept poll `0x2cc02d0` passes
   DWORD `[listener+0x20]` there, with listener = server+0x28. The peer port
   travels separately in the accepted `SocketAddr`, which the builder copies
   to future+0xd8..+0xf8 (port at +0xde). The
   [listen-bind packet](../RE-012-node115-listen-bind/README.md) identifies
   listener+0x20 as the port retained from the requested bind address (cited,
   not re-derived here).
3. **+0x392 = 1.** The flag is the constant stored at `0x2afaa6e`. The
   external tx arm stores 0 at the corresponding input byte (`0x2afa5a2`) for
   its own builder `0x29f7780`.
4. **+0x393..+0x3a4 is the peer address.** It holds the variant byte (0 for
   IPv4) and 16 address bytes. On arm 1 an IPv6 peer is closed before the
   builder (`0x2afa64d..0x2afa664`), and the builder input's tag word is stored
   as 0 (`0x2afaa31`). An IPv4 peer other than exactly 127.0.0.1 also needs a
   nonzero AL from `0x4f0e050` with the label `server_is_node_ip`.
5. **+0x138 is the shared count registry.** The server allocates it once
   (`0x2afa1c0..0x2afa1ff`, 0x38 bytes, stored at server+0x108). The builder
   locks its byte +0x10 and increments an entry of the map at +0x18. The
   teardown locks the same byte and decrements. The external tx builder
   receives the same pointer (`0x2afa4ac` → input+0x118 → `0x29f7812`) and
   keys on the same stream+0x90 word. One registry therefore counts both
   listeners, and the port word in the key keeps them apart.
6. **Same key on both sides.** The increment key is at builder rsp+0x4c:
   variant at +0, address at +1..+0x11, port at +0x12. The teardown key at
   rsp+0x450 has the same layout: 16 bytes from +0x393, the byte at +0x3a3,
   then the word at +0x390 placed at +0x12. The builder stores the same
   registers into both the key and the future.
7. **Binding to the frame-time address check.** The
   [peer-admission packet](../RE-001-node115-consensus-listener-peer-admission/README.md)
   compares "the stored four bytes" with 127.0.0.1 and with
   `server_listen_get_node_ip`. Those bytes are future+0xd0 (`0x2af8e0a`).
   The builder copies them from input+0xd0 (`0x29f72f1`, `0x29f75a3`). The
   server writes input+0xd0 from the accepted IPv4 word (`0x2afa8b0`,
   `0x2afa948`, `0x2afaa2a`). So they are the accepted peer's IPv4 address,
   equal to +0x394.

Inference: within one listener the port word is constant, so the count-two
rule of the admission packet works per peer IPv4 address. The
`consensus connection bytes {}:{}` description therefore pairs the peer IP with
the local listener port. Combined with the teardown packet (cancellation skips
the decrement), a connection future that is dropped while suspended keeps its
increment.

## Reproduce

Ubuntu 24.04 x86-64, Python 3.12.3, Capstone 5.0.7 and NumPy 2.3.5. Run from
the repository root with the pinned artifact hydrated. The verifier reads the
ELF as data. No captured code is executed or emulated.

```sh
python3 research/work-items/RE-012-consensus-connection-builder-115/verify.py --controls
python3 research/work-items/RE-012-consensus-connection-builder-115/mutants.py   # ~3 min
(cd research/work-items/RE-012-consensus-connection-builder-115 && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

`verify.py` checks the digest, then the 14 FDE extents listed in
[records.json](records.json). It checks 289 instruction facts at exact
instruction starts, all on linear sweeps from each FDE start, and 25 RIP-relative
bindings: `memcpy` GLOB_DAT slots, RELATIVE slots, string literals, the
dispatch table and the vtables. It also runs these censuses:

- a whole-section reference census over every executable section;
- store censuses for the key, the future block and the builder input;
- "untouched" checks for each stack copy of the port word;
- register-liveness checks on the control-flow graph (below);
- branch-source and straight-line checks for the copy paths.

The checks form 23 named families. Each family must be the only rejector of at
least one of the 44 corruption controls, so disabling any one family makes a
control pass. One further control must be accepted, because its change lies on no
checked path. Controls overlay bytes, relocations or FDE extents after the digest
check. The output must equal the retained [records.json](records.json), which
lists the rejecting families of every control, and
[disassembly.txt](disassembly.txt), an export of nine of the FDEs (1,479
instructions). [mutants.py](mutants.py) disables 17 check families or parts of
them in temporary source copies. Each mutant must fail on a control that it now
accepts ([validation.log](validation.log)).

**Register checks.** For the builder, the external builder, the server and
the stream constructor, a register claim is (start, uses). The check builds
successors from fall-through, direct branches and the server's one jump table
`0x2afa3c8`. Any other indirect jump on a path is an error. Calls fall through
and clobber the caller-saved registers. The check requires that `start`
dominates every use. It also requires that no instruction on any path from
`start` to a use writes the register. Paths that loop back through `start` are
excluded. The acceptor is an async state machine with seven unresolved jump
tables, so its five register claims stay linear. Its straight-line and
branch-source facts close the direct entries into those ranges.

## Evidence

All addresses are linked ELF virtual addresses. Ends are exclusive.

**Spawn chain.** The reference census scans every executable section for a
rel32 or disp32 that resolves to a target. It qualifies each hit by decoding
the containing FDE from its start.

| Target | Only references | Role |
| --- | --- | --- |
| `0x2af8be0` connection poll | calls `0x2b24469`, `0x2b2c699` | task harness polls `0x2b242d0`, `0x2b2c500` |
| vtable `0x64497e0` (slot 0 RELATIVE → `0x2b242d0`) | `lea` `0x2cd23b4` in `0x2cd2340` | task cell constructor A |
| vtable `0x644a320` (slot 0 RELATIVE → `0x2b2c500`) | `lea` `0x2cd1d74` in `0x2cd1d00` | task cell constructor B |
| `0x2cd2340` / `0x2cd1d00` | calls `0x2b3f058` / `0x2b3fb4f` | executor binds `0x2b3f030` / `0x2b3fb20` |
| `0x2b3f030` / `0x2b3fb20` | calls `0x2b13ba2` / `0x2b13bb4` | spawn `0x2b13a30`, selected on `r15d == 1` |
| `0x2b13a30` | call `0x29f7671` | builder `0x29f7280` |
| `0x29f7280` | call `0x2afaa79` | server loop `0x2afa140` |

No RELATIVE relocation names any of these targets, except the two slot-0 entries.
Both vtables end with the constants 0x3e0, 0x20 and 0x28. Inference: these are
Tokio raw-task vtables, with a trailer offset of 0x3e0 and scheduler and id
offsets of 0x20 and 0x28. The spawn copies 0x3a8 bytes from its first argument
(`0x2b13a7d`, `0x2b13b7f`). It drops that copy through `0x2aa96b0`, the
connection future's drop glue, on all four failure paths. Its `#[track_caller]`
Location (`0x6443ff0`) is `node/src/consensus/server.rs` line 605, column 5. The
teardown packet places the async block at column 18 of the same line.

**Future fields written by the builder.** The block
`0x29f7513..0x29f7676` has no branch, one `memcpy` of 0x98 bytes to rsp+0x170,
and the spawn call. Its store census into rsp+0x170..+0x518 is complete. The
future base is rsp+0x170.

| Future field | Store | Source |
| --- | --- | --- |
| +0x000..+0x098 | `memcpy` `0x29f752b` | input+0x000..+0x098 (stream), via rsp+0xd8 (`0x29f72a4`) |
| +0x098..+0x0d8 | `0x29f758b..0x29f75a3` | input+0x098..+0x0d8 |
| +0x0d8..+0x0f8 | `0x29f7602..0x29f764b` | input `SocketAddr`: tag word +0xd8, IPv4 +0xda, port +0xde |
| +0x0f8..+0x120 | `0x29f75bb..0x29f75d3` | input+0x0f8..+0x120 |
| +0x120, +0x128, +0x130 | `0x29f75e0`, `0x29f75ed`, `0x29f75fa` | input+0x120, +0x130 (`&"consensus"`), +0x138 (9) |
| +0x138 | `0x29f7657` | input+0x128 (registry), spilled at `0x29f7329` |
| +0x390 | `0x29f7565` (r12w) | word input+0x90 (stream+0x90), loaded at `0x29f73d0` |
| +0x392 | `0x29f7536` | byte input+0x140, loaded at `0x29f73c4` |
| +0x393 | `0x29f753d` (r15b) | 1 if `test bpl, 1` (tag bit 0) is set, else 0 |
| +0x394..+0x3a4 | `0x29f7545`, `0x29f7552`, `0x29f755e` | IPv4 word (`0x29f73c1`) or IPv6 bytes input+0xdc..+0xec |
| +0x3a4 | `0x29f765f` | 0, the unresumed state |

r12, r13, r15 and rbp are not written on any path from their loads to these
stores. That includes the lock and unlock slow paths `0x29f76a3` and `0x29f76c6`,
which rejoin at `0x29f73ec` and `0x29f7513`. The
registry spill, flag spill and stream copy are not overwritten before use. The
key block `0x29f73ec..0x29f7434` stores exactly
+0x4c (r15b), +0x4d (r13d), +0x51 and +0x59 (the IPv6 tail) and +0x5e (r12w),
then calls `0x2db50f0` and `0x2423f70`. After `cmp rcx, 2` (`0x29f7444`), the
increment stores `rcx + 1`, saturated by `cmovne` (`0x29f74f3..0x29f7501`).

**Port word path (arm 1).**

| Step | Evidence |
| --- | --- |
| Arm state | `0x2afab3a`/`0x2afab70`: state server+0x5f0 holds server+0x28, label `0x606201` "consensus network" (`0x2afab85`, 17). `0x2cde19a`/`0x2cde218`: the select polls `[rsi+8]+0x1c0` = server+0x5f0 at its three calls with `rsi = r13`. Each ready result goes to `0x2cde36c`, which copies 0xb8 bytes and returns index 1 (`0x2cde383`, `0x2cde400`). |
| Dispatch | `0x2afabe3..0x2afabef`, table `0x604384`: index 1 → `0x2afa632` (0 → `0x2afa3ca` external tx, 2 → `0x2afa5bc`, 3 → the `select!` panic). |
| Listener pointer | `0x2cc030b`, `0x2cc0612` → `0x2cc063f`: acceptor state+0xf8 = state+0 (or its copy at +0x18). The only other store to +0xf8 is `0x2cc058b` (1.0 s, the error delay). A third entry, the resume path `0x2cc0335`/`0x2cc0354` → `jmp 0x2cc063f` (`0x2cc0357`), reloads rdx from state+0xf0. Only `0x2cc0625` (the same rdx, just before `0x2cc063f`) and `0x2cc057a` (r13, the error-delay state) write +0xf0. Inference: the resume reaches `0x2cc0354` only in the accept state, whose +0xf0 was set at `0x2cc0625`. The jump tables are not resolved. |
| Constructor | `0x2cc0ca2..0x2cc0cbb`: ECX = DWORD `[listener+0x20]`, EDX = peer IPv4 (`r15 >> 16`). Slot `0x64e7540` → `0x4784d00`: `mov ebp, ecx` (`0x4784d0a`), `mov word ptr [r14 + 0x90], bp` (`0x4784da7`). |
| Acceptor output | `0x2cc0cf1`, `0x2cc0d09`, `0x2cc0bf9` move the stream tail. `0x2cc0bff..0x2cc0c0e` store the `SocketAddr` (tag 0, peer IPv4, peer port `r15 >> 48`). `0x2cc0c4f` copies 0xb8 bytes to the caller. |
| Server hops | `0x2afa365` → rsp+0x3e0, `0x2afa647` → +0x290, `0x2afa801` → +0x328, `0x2afa97a` → +0x478, `0x2afaa1c` (0xb0 bytes) → rsp+0xa8 = builder input. No store touches the tracked word between hops. |

## Implementation and comparison

No Rust code changes in this packet. In
[`net_utils::tcp::connection::serve`](../../../src/net-utils/src/tcp/connection.rs),
`port` is the value at +0x390. By this packet that is the listener's port,
which is what the test's `Stream::new(…, port)` models. On #115 an IPv6 peer
never reaches this future on the consensus network listener. The accept-side
admission (count registry, loopback exemption, `server_is_node_ip` gate) is not yet
implemented in Rust. No compiled-code comparison or byte-identity claim is
made.

## Results and limitations

| Metric | Value |
| --- | --- |
| FDE extents checked | 14 (3,781 instructions decoded) |
| Instruction facts / RIP bindings | 289 / 25 |
| Reference census targets | 9, each with its expected unique reference set |
| Store censuses (complete within window) | 3 (5 + 25 + 8 stores) |
| Register claims (CFG / linear) | 8 / 5 |
| Corruption controls rejected | 44 / 44, plus 1 / 1 must-accept control accepted |
| Check families with a sole control | 23 / 23 |
| Source mutants killed | 17 / 17 |

## Review correction (2026-12-17)

An evidence reviewer showed that five source mutants of the first `verify.py`
(no straight-line checks, no branch-source checks, no RIP target-content checks,
no vtable trailer checks, and a census without E9) still rejected all 25
controls. 17 controls were rejected only by an exact instruction fact. The
control labelled "rbp clobbered before the tag store" patched `0x29f74a3`
(`xor edx, edx` → `xor ebp, ebp`). That address is on the count ≥ 2
rejection path `0x29f7459..0x29f74ee`, which jumps to the return at
`0x29f7691` and never reaches the tag store `0x29f7602`. The linear register
range caught it. The linear range also missed the unlock slow path
`0x29f76c6..0x29f76d1`, which rejoins the admitted path at `0x29f7513`.

Changes. The register checks now follow control-flow paths. The `0x29f74a3`
patch is kept as the must-accept control. Two new rbp controls,
`0x29f7504` (admitted path) and `0x29f76c6` (slow path), must be rejected.
The first `verify.py` would have missed the second. New controls cover every
family the mutants disabled, plus the import, relative, literal, Location, FDE,
RIP-census, dominance and call-clobber checks. `mov r14, rdi` at `0x29f7791`
is now pinned with an r14 path check to `0x29f7812`. The shared-registry claim
rests on that instruction. The review also exposed the acceptor resume path
into `0x2cc063f`, recorded above with its +0xf0 member census. No conclusion
of the packet changed.

Unresolved:

- The numeric port that the `consensus network` listener binds. The next step
  is to find the writer of server+0x28..+0x50, the listener's +0x20.
- Register-indirect calls are outside the reference census.
- The acceptor's seven state jump tables are not resolved, so its register
  claims are linear and the resume-path inference above is not proven.
- The census assumes that callees write only through their pointer arguments.
- The registry's type and its two representations. The teardown tests
  `[map+0x18] == i64::MIN`, and the allocation starts with the words 0, 8, 0, 0.
- The external tx and rpc arms' futures, the `server_is_node_ip` semantics,
  Tokio scheduling and unwind paths.

No progress gate is requested, and the transport gates stay false.
