# RE-012: does the #115 external tx builder `0x29f7780` cap its key the same way, with port 3998?

- Component ID: transport (issue #3911), with the consensus server as the
  caller. Task RE-012.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032
  bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `0422c5a120d79998c61e5fb00d06eede295e5e01` (origin/main).
- Claim status: observation for the interpreted vectors and the static facts
  below; inferences are marked; unresolved items are listed at the end.
- Scope included: the count step of both connection builders (`0x29f7280`,
  `0x29f7780`), the poll-driven teardown of both connection futures
  (`0x2af96d8..`, `0x2af9e6e..`), select arm 0 of the server poll
  `0x2afa140`, the spawn chain from `0x29f7780` to the external tx poll
  `0x2af9c10`, the external future's drop glue, and the acceptor's IPv4 test.
  Scope excluded: the registry lookup internals (`0x2db50f0`, `0x2423f70`,
  `0x1d662d0`, `0x24c9eb0` are stubs here), the external tx connection body,
  what `0x4f0e050` checks, Tokio scheduling and unwind paths.

## Answer

Yes. The external tx builder runs the count step of the network builder
instruction for instruction, at other input offsets: cap 2 (`cmp rcx, 2` at
`0x29f7934`), exemption only for IPv4 127.0.0.1 (`cmp r13d, 0x100007f` at
`0x29f7924`, `or dl, bpl` at `0x29f792e`), and a saturating increment
(`inc rcx; cmovne` at `0x29f79a9..0x29f79b7`). The key port is the stream's
+0x90 word (`movzx r12d, word ptr [rsp + 0x168]` at `0x29f78c0`), which is the
listener's requested port, 3998 for `consensus external tx`. Interpreting
both builders over the same 20 inputs gives the same outcome, count and key
bytes for every row; only the port differs.

The external tx path differs before the builder. Arm 0 (`0x2afa3ca`) has no
family test and does not call `0x4f0e050` (`server_is_node_ip`): any IPv4 peer
reaches the count step. The external tx future releases its count in its own
teardown with the same saturating decrement (`cmp rcx, 1; adc rcx, -1` at
`0x2af9f2d`), keyed the same way. Its drop glue `0x2aac510` does not touch the
count, so a cancelled external tx connection keeps its slot, like a network
one.

No IPv6 peer reaches either arm. The shared acceptor `0x2cc02d0` (called nine
times by the select poll `0x2cde180`, three per arm) stores the result's
SocketAddr tag only at `0x2cc0bff` (`mov word ptr [rbx + 0xc8], 0`, IPv4). Its
IPv6 branch (`test r15b, 1` at `0x2cc0a9a`) builds the error `ip not v4`
(`0x60f89e`, 9 bytes) and takes the 1.0 s error delay (`0x2cc057a`). Both
builders would key an IPv6 address with variant 1 and its 16 bytes, and the
`or dl, bpl` keeps such a key from the exemption even when its first four
bytes are 127.0.0.1. These IPv6 vectors describe the machine predicate only.

## Reproduce

Ubuntu 24.04 x86-64, Python 3.12.3, Capstone 5.0.7, NumPy (for the reference
census), cargo/rustc 1.95.0. Run from the repository root with the pinned
artifact hydrated. The binary is only read.

```sh
p=research/work-items/RE-012-node115-external-tx-admission
python3 $p/verify.py           # re-derives vectors.tsv, teardown.tsv, facts.tsv, controls.tsv
python3 $p/rust_controls.py --check   # 8 Rust model mutants must fail (restores admission.rs)
(cd src/net-utils && cargo test --offline --features async-tcp --lib tcp::admission)
(cd src/net-utils && cargo test --offline --features async-tcp --test tcp_admission)
python3 -m unittest tests/test_node115_external_tx_admission.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the four tables. When this packet was written
`tools/x86_115.py` (digest pinned by RE-003) did not decode `lock cmpxchg r/m8, r8`
(`f0 [41] 0f b0`), the registry lock and unlock fast paths, and `verify.py`
re-decoded exactly that form as the `0f b1` form the shared decoder models,
narrowed to byte width. Since `e8c0cda104` (RE-011 #3922) the shared decoder
decodes `0f b0` itself; `verify.py` now requires every such instruction to be
the audited lock form with source `cl` and to equal the former local decoding.
`facts.tsv` lists the ten sites (`local_decode` rows). Any other `0f b0` form,
and any form the shared decoder refuses, is refused.

## Evidence

All addresses are linked ELF virtual addresses; ends are exclusive.

**Count step, interpreted.** `Run` executes each builder from its entry to its
return. The input holds a stream (whose +0x90 word is the listener port), a
SocketAddr with peer port `0xc0de`, the registry Arc and one more Arc (two for
the network builder). Stubs: `0x2db50f0` records the key and checks that the
registry byte +0x10 is held; `0x2423f70` must receive the same entry and
returns the count cell; the spawn helper (`0x2b13a30` / `0x2b13c40`) records the
future and must see the lock released; the three destructors record their
calls. A lock or Arc slow path aborts the run. [vectors.tsv](vectors.tsv) has
20 rows per builder:

| Input count | IPv4 192.0.2.10 | IPv4 127.0.0.1 | 127.0.0.2, 1.0.0.127 | IPv6 `::1`, `7f00:1::`, `::ffff:127.0.0.1`, `2001:db8::1` |
| --- | --- | --- | --- | --- |
| 0, 1 | admitted, +1 | admitted, +1 | | admitted, +1 (`::1`) |
| 2, 3 | rejected, unchanged | admitted, +1 | rejected | rejected |
| 2^64-2, 2^64-1 | rejected | admitted, stays 2^64-1 | | rejected |

On rejection both builders unlock, release the registry Arc and the other Arc
(network: three Arcs) and run their destructors; no spawn. On admission no
Arc is released; the future holds the input stream, the peer SocketAddr at
the input offset, the registry (network +0x138, external +0x128), the key
port, variant and address (network +0x390.., external +0x380..) and state byte
0, and the word behind the returned task pointer goes from 0xcc to 0x84 on
the fast path (inference: the JoinHandle drop). The key
never carries the peer port. For IPv4 the key bytes +5..+0x11 come from stack
the builder never initialized. A stream word of 0x1234 gives key port 0x1234.

**Teardown, interpreted.** `Teardown` runs each teardown block from its
registry load to the instruction after the unlock (`0x2af96d8..0x2af97d6`,
`0x2af9e6e..0x2af9f48`), with rbx the future. The map is set up in each of
its two forms: a tree when its first word is i64::MIN (lookup `0x1d662d0`,
count at node+8+8*index) and a ring of 32-byte entries otherwise (lookup
`0x24c9eb0`, count at buffer+32*((index+head) mod cap)+0x18).
[teardown.tsv](teardown.tsv) has 16 rows per future: counts 0, 1, 2, 3,
2^64-1 become 0, 0, 1, 2, 2^64-2 in both forms; a missing key, an empty tree
and an index at the ring length leave every count untouched; a ring index
that wraps (head 14, index 3, cap 16) reaches the right slot. Both futures
build the same key layout as the builders (variant +0, address +1, port
+0x12).

**Static facts** ([facts.tsv](facts.tsv), 103 rows, each an exact Capstone
text at an instruction start of a linear sweep from its FDE start):

- Builder `0x29f7780` (FDE `..0x29f7c0e`): input +0x98 tag, +0x9a IPv4,
  +0x118 registry, +0x130 flag; the key stores at rsp+0x4c/+0x4d/+0x5e; the
  count step above; spawn `0x2b13c40` with Location `0x6443ff0`.
- Server `0x2afa140`: dispatch table `0x604384` maps 0, 1, 2 to `0x2afa3ca`,
  `0x2afa632`, `0x2afa5bc`. Arm 0 stores the registry (`[rbx + 0x108]`) at
  input+0x118, the tag at input+0x98, the IPv4 at input+0x9a and flag 0 at
  input+0x130 (`0x2afa5a2`), then calls `0x29f7780` (`0x2afa5b2`). Its complete
  transfer list from `0x2afa3ca` to that call is two memcpy calls, seven
  `jle 0x2afa303` (ud2) refcount traps and the detour `0x2afac5c`, entered
  only from `0x2afa3ed`, which calls slot `0x64df9f0` with `0x64f01d8` and
  jumps back to `0x2afa3f3` (inference: a tracing callsite registration). The server
  FDE references `0x29f7780`, `0x29f7280` and `0x4f0e050` once each
  (`0x2afa5b2`, `0x2afaa79`, `0x2afa7d1`).
- Spawn chain: `0x29f7b17` → `0x2b13c40` → binds `0x2b3f4e0` / `0x2b3fd40` →
  cells `0x2cd0cf0` / `0x2cd2020` → vtables `0x644a3c0` / `0x6449c90` (slot 0
  RELATIVE to harnesses `0x2b273f0` / `0x2b27e80`; trailers 0x3d0, 0x20,
  0x28) → `0x2af9c10` (`0x2b27589`, `0x2b28019`). Every link has exactly the
  listed rel32 call or RIP-relative `lea` in `.text`, and each harness is named
  by one RELATIVE slot.
- External tx poll `0x2af9c10` (FDE `..0x2afa13f`) dispatches on state byte
  +0x394; its teardown loads the registry from +0x128 and the key from +0x380,
  +0x383..+0x393 and +0x393. The drop glue `0x2aac510` (153 instructions) has
  no `adc`, no `lock cmpxchg` and no call to either lookup.
- Acceptor `0x2cc02d0`: the census of rbx-based stores covering +0xc8 finds
  only `0x2cc0bff`; the select poll `0x2cde180` calls it at nine sites.

**Controls.** [controls.tsv](controls.tsv): ten one-byte patches of the
builders (cap 3, exemption 127.0.0.2, `or dl, dl` instead of `or dl, bpl`,
`cmove`, port from stream+0x92, `dec` for `inc`), each of which changes 1 to
20 of its builder's 20 vectors. [rust-controls.log](rust-controls.log): eight
mutants of `admission.rs` (cap 3, any loopback exempt, exemption by the first
four bytes regardless of family, wrapping increment, wrapping release, release
inserting a missing key, external tx closing IPv6, external tx keyed on the peer
port) each fail at least one target-vector test.

## Implementation and comparison

`net_utils::tcp::admission::admit_external_tx_peer` (new) admits through
`PeerCounts::try_acquire` alone, keyed on the peer address and the listener
port. `tcp::admission::target_vectors` (new) reads both tables of this packet:
every count-step row seeds the model with the emulated input count and
compares the outcome, the output count and the key's variant, address and
port (network rows through `admit_network_peer` with a passing gate for
IPv4, `ClosedIpv6` for IPv6, and the builder step itself); every teardown row
with a found or missing key is compared with `PeerCounts::release`. This also
validates the network model of commit 80fa6b099 against the target bytes.
No compiled-code comparison or byte-identity claim is made.

## Results and limitations

| Metric | Value |
| --- | --- |
| Count-step vectors (network / external tx) | 20 / 20, identical except the port |
| Teardown vectors (network / external tx) | 16 / 16 |
| Static facts / tables / censuses | 103 rows |
| Byte-patch controls changing vectors | 10 / 10 |
| Rust model mutants killed | 8 / 8 |

Unresolved:

- The lookup helpers are stubs: vacant-entry insertion with 0 rests on the
  static reading in RE-001-node115-consensus-address-count-admission, and the
  key equality and ordering inside `l1_map` are not compared.
- Which std field the IPv6 key's 16 bytes (SocketAddr +4..+0x14) are is
  inferred; no IPv6 producer reaches the builders on #115.
- The external tx connection body (what it reads and when it ends) and the
  meaning of the flag byte (+0x382 = 0 here, +0x392 = 1 for network).
- The reference census covers rel32 E8/E9 and `48/4c 8d` RIP-relative forms in
  `.text`; register-indirect calls are outside it.
- What `0x4f0e050` checks for `server_is_node_ip`, and which node modes run
  each server constructor.

No progress gate is requested; the transport gates stay false.

## Mapped IPv6 replay on Python 3.14

RE-012 / #3911. On `4517c1339b` the offline verification failed at
`DIFF vectors.tsv`. In both listener rows the local formatter rendered
`::ffff:127.0.0.1` in place of the captured label `::ffff:7f00:1`.
All other columns agreed. The verifier now renders the two low words
of a mapped IPv6 address in hexadecimal using their network byte order.
This preserves the frozen file and requires no address conversion inside
the builder or interpreter.

The mapped input keeps IPv6 variant 1, all sixteen bytes, and rejection
at count 2. Only the actual IPv4 loopback key is exempt. The original
acceptor limitation above still applies. [Offline log](mapped-replay.log)
includes both row differences and the verified replay.
