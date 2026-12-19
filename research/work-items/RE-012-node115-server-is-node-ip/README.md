# RE-012: what does #115 `server_is_node_ip` check, and which node modes run constructor A or B?

- Component ID: transport (issue #3911), with the consensus server and the
  startup route as context. Task RE-012.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032
  bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `754c1bebde3913b54a9d704b5bed650c27a93d4f` (origin/main).
- Claim status: observation for the interpreted vectors, the static facts and
  the reference censuses; route conclusions rest on over-approximate CFG
  reachability, stated as such. Inferences are marked; unresolved items are
  listed at the end.
- Scope included: server arm 1's call (`0x2afa754..0x2afa7d6`), the wrapper
  `0x4f0e050`, the whole closure `0x4fc4e60`, the ELF entry, `main`
  `0x2cef8f0`, `0x2cd8370`, the runtime selector `0x2ae1690`, the builder
  `0x5cf93f0` and build `0x5cf9600`, shaper `0x2ae41e0`'s executor table
  entries, poller `0x2aeaef0` state 0 and both mode arms of constructor
  `0x2af0660`. Scope excluded: the tree iterator `0x5135060` and the lock slow
  paths (stubs), who fills the node-IP table, shaper B's and constructor B's
  own arms, the inner states of `0x2af0660`, Tokio internals beyond the
  scheduler tag.

## Answer

**`server_is_node_ip` is a read-locked membership test on IPv4 values.** Arm 1
passes `rdi = [server+0xc0]+0x140` (lock-tracking record), `rsi` = environment
{`[server+0xc0]+0x10` (object), `&peer IPv4` (`rsp+0x60` = r15d), `&label`
(`server_is_node_ip`, 17 bytes at `0x93b5c1`)} and Location
`node/src/consensus/server.rs:515:14`. The wrapper `0x4f0e050` tail-calls the
closure `0x4fc4e60` when `[rdi+0x20] == 0`, otherwise calls it and returns its
EAX after its own bookkeeping. The closure:

1. takes a shared lock on the word at object+0x6a8: fast path `lock cmpxchg`
   adding 0x10 when bit 3 is clear and the word is below
   `0xfffffffffffffff0` (unsigned), otherwise
   slot `0x64e0fd8` (RELATIVE `0x5bb1a60`) with `esi = 0` and
   `ecx = 0x3b9aca00` (inference: parking_lot `lock_shared_slow(false, None)`);
2. scans the table at object+0x6b0. First word below 2^63: a ring
   {capacity, buffer, head, length} of 24-byte entries walked as two slices
   (`cmovae` wrap at `0x4fc50bc`), comparing `dword [entry+0x14]` with the
   peer dword (`0x4fc5200`). First word `i64::MIN`: a tree {root, height,
   length} walked by `0x5135060`, comparing `dword [rdx]`, the value pointer
   the iterator returns (`0x4fc51f1`). AL = 1 on the first equal value, else 0;
3. releases with `lock xadd -0x10` (`0x4fc5265`), calling slot `0x64e0fe8`
   (RELATIVE `0x5bb2110`) only when the old word masked with `...f2` equals
   `0x12` (one reader, bit 1 set);
4. returns AL. The 20-byte key is never read (the scans' only entry reads
   are the two value compares, census `scan_entry_reads`), the octets are
   compared as stored (reversed octets miss), and stale ring slots outside the
   live window are never read.

The second copy of the scan (`0x4fc5430..`) runs when the `Option`-like field
at object+0x120/+0x128 is set; it gives the same answers and, when
object+0x118 is nonzero, records the hold time through slot `0x64e7058`
(RELATIVE `0x4771f70`) with object+0x28 and the label. A third call, slot
`0x64e1028` (RELATIVE `0x1562120`) with `edi = 50`, runs when object+0x6a0 is
1 and object+0x718 is nonzero; its return value is not read. A waited plus
held time above 3.0 s (`0x459608`) reaches a report path that this packet does
not interpret. None of these feed the result: the only writes to r12 are the
scans' (`facts.tsv`, `r12_writes`).

**Constructor B never runs on the entry route, and only `run-validator`
reaches the arm of constructor A that starts the consensus server.**

| Step | Binary evidence |
| --- | --- |
| Entry | `_start` `0x1419300` passes `main` `0x2cef8f0` (`0x1419318`); `main` passes `0x2cd8370` (`lea` at `0x2cef8f7`, its only reference), which calls `0x2ae1690` (`0x2cd83a2`, the only call) |
| Builder | `0x2ae16cc mov esi, 1` then `call 0x5cf93f0`, which stores the argument at builder+0xe4 (`0x5cf948e`), 61 at +0xe0 and 512 at +0x68; `0x2ae16d6` sets +0xe5/+0xe6 to 1 |
| Build | slot `0x64e1760` → `0x5cf9600`: `cmp byte ptr [rsi + 0xe4], 1`. The equal arm (285 instructions) stores result tag 1 (`0x5cfa472`) or error 2 (`0x5cf970e`); the other arm (392) stores tag 0 (`0x5cfa1c3`/`0x5cfa1c9`) or error 2 (`0x5cf9688`). Neither reaches the other's tag store |
| Selector | `0x2ae1716`/`0x2ae174e` copy the result head to `rsp+0xe0`; `cmp qword ptr [rsp + 0xe0], 1; jne 0x2ae1b0a`. Tag 1 arm (164 instructions): `call 0x2ae41e0` (`0x2ae1a47`) only. Other arm (394): `call 0x2cde430` (`0x2ae1eeb`) and `call 0x24535c0` (`0x2ae2306`, which reaches `0x2ae41e0` through `0x2b404b0`) |
| Commands | Executor table `0x60411c` in `0x2ae41e0`: entry 0 (`run-non-validator`) `0x2ae45b7` stores mode byte 2 (`0x2ae4604`) and calls poller `0x2aeaef0` (`0x2ae4627`); entry 1 (`run-validator`) `0x2ae5421` stores 1 (`0x2ae5469`) and calls it at `0x2ae548c`. The other 12 entries reach no poller call |
| Poller | State 0 (`0x2aeaf5e`, 2,698 instructions, no indirect jump) calls `0x2af0660` (`0x2aec151`), its only constructor call |
| Constructor A | `movzx edx, byte ptr [rbx]; cmp dl, 2; jne 0x2af07eb`. Mode 2 (with state-4 resume `0x2af071d`): 80 instructions, only `call 0x2af45f0`. Mode 1: 1,922 instructions including `call 0x2b41b70`, the three listener binds (`0x2af22fa`, `0x2af237e`, `0x2af2402`), the server object copy `[rbx+0x1080]` → `rsp+0x6b0` (= future+0xc0, `0x2af25ef`), the 0x9a0 allocation, vtable `0x6447210` and the spawn `0x2af26a2` |

Inference: `0x5cf93f0`/`0x5cf9600` are Tokio's `Builder::new(kind)` and
`build()` (kind 1 multi-thread, result tags 0/1 = current-thread /
multi-thread scheduler, 2 = error), and the two arms of `0x2ae1690` are the
inlined `Runtime::block_on` dispatch. Only the stored tag values and arms are
observed. With the immediate 1 the current-thread arm, and with it shaper B
`0x2cde430`, poller `0x2cb6500` and constructor B `0x2cbbbe0` (each with a
single rel32 caller), is not reached from the ELF entry. Since the server
vtable `0x6447210` is only spawned by constructor A's mode-1 arm and by
constructor B (RE-012-consensus-listener-port-115), the `server_is_node_ip`
gate, the per-peer cap and the 3998/4003/4004 listeners run under
`run-validator` only.

## Reproduce

Ubuntu 24.04 x86-64, Python 3.12.3, Capstone 5.0.7, NumPy 2.3.5,
cargo/rustc 1.95.0. Run from the repository root with the pinned artifact
hydrated. The binary is only read.

```sh
p=research/work-items/RE-012-node115-server-is-node-ip
python3 $p/verify.py                  # re-derives vectors.tsv, facts.tsv, controls.tsv (~3 s)
python3 $p/rust_controls.py --check   # 78 Rust model mutants must fail (restores admission.rs)
(cd src/net-utils && cargo test --offline --features async-tcp --lib tcp::admission)
python3 -m unittest tests/test_node115_server_is_node_ip.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the tables. `tools/x86_115.py` has no `xadd`;
the verifier executes the two read-unlock sites itself (`f0 48 0f c1 07` only,
refused otherwise) and stubs the clock `0x5c842e0`, the duration helper
`0x5c84210` (non-Ok tag, so every measured time is 0.0) and the iterator
`0x5135060` (checks its 9-word start state and that the lock is held).

## Evidence

- `vectors.tsv`, 206 rows. The first 40 are the original rows, unchanged:
  17 cases on each timing path (ring and tree,
  empty, hits, misses, a ring wrapping at head 6 of 8 with stale slots, head
  equal to capacity, the peer address only inside a key, reversed octets) and
  6 lock/flag rows: another reader (0x20 → 0x20), writer parked (0x2: one
  `unlock_shared_slow`), writer held (0x8: one `lock_shared_slow`, word 0 after),
  the 0x6a0/0x718 flags (one slot `0x64e1028` call), and the stats record on hit
  and miss. Rows 41..58 (round-2 review correction, below) add 9 cases on
  each timing path, rows 59..94 (round-3 review correction, below) 18
  more, rows 95..184 (round-4 review correction, below) 45 more, and rows
  185..206 (round-5 review correction, below) 11 more. Every row answers
  `al` = 1 exactly when a live value equals the query; paths A and B agree on
  every shared case.
- `facts.tsv`, 167 rows: the ELF entry, 13 FDE extents, 116 exact Capstone
  instructions, two literals, the Location, five slot relocations, the
  closure's r12 writes, its
  object fields (0x48/0x50 belong to the tracing global loaded into rbx at
  `0x4fc53b5`) and the scans' entry reads, the rel32/`ff 15`/`lea` reference
  censuses over `.text`, and the derived route rows.
- `controls.tsv`: 7 closure byte patches (flat compare at +0x10, tree compare
  on the key pointer, `cmovb` wrap, hit stores 0, path B flat compare, writer
  bit ignored, parked-unlock test) change 1..27 of 206 vector rows; 3 route
  patches (builder kind 0, `jne` → `je` at `0x2ae18d9`, `cmp dl, 1`) change
  6, 6 and 2 of 10 route rows.

## Implementation and comparison

`net_utils::tcp::admission::server_is_node_ip` (new) answers
`table.any(|(_, ip)| ip == peer)` over `NodeIpEntry = ([u8; 20], Ipv4Addr)`
entries in table order; callers pass it to `admit_network_peer`. The test
`tcp::admission::node_ip_vectors` reads every row of `vectors.tsv`
(123 misses, 83 hits). `rust_controls.py` kills seventy-eight mutants:
comparing the key's last four bytes, byte-swapped comparison, `all` for
`any`, first entry only, and the five, eight, twenty-two and thirty-nine
listed in the four corrections below. The module documentation records the route result. No compiled-code
comparison or byte-identity claim is made.

## Correction: round-2 review (loopback and 0.0.0.0 rows)

An evidence review found that two mutants of the model body
`table.into_iter().any(|(_, ip)| *ip == peer)` passed every row of the
original 40: `*ip == peer || ip.is_unspecified()` and
`peer.is_loopback() || ...`. Reproduced with `rust_controls.py --check` over
the original rows (raw output, with the new control list, retained in
`rust-controls-original-rows.log`): both SURVIVED, and so did three related
mutants (a
127.0.0.1 exemption folded into the predicate, an unspecified-peer match and
exactly-one-match). The original rows had no loopback query, no live 0.0.0.0
value and no duplicate value. Arm 1 exempts only exactly 127.0.0.1 before the
call (`cmp r15d, 0x100007f` at `0x2afa760`), so every other 127/8 peer
reaches the closure.

`verify.py` now appends 9 cases on each timing path, interpreted from the
same closure bytes with the same `Run`: queries 127.0.0.2 and 127.0.0.1
against a table holding only 192.0.2.10 (ring and tree), a live 0.0.0.0 value
queried with 192.0.2.10 (ring and tree), a 0.0.0.0 query against a ring whose
unused slots hold 0.0.0.0, and two equal values queried with that value (ring
and tree). The closure answers AL 0 on all seven miss shapes and 1 on the
duplicates, on both paths: it has no address-class test, and the stale
zero-filled slots are not read. The first 40 rows are unchanged
(`head -41 vectors.tsv` equals `vectors.tsv` at commit `6680380b01`). The five mutants are now
in `rust_controls.py` and all nine are killed.

## Correction: round-3 review (address-class hits)

A second evidence review found the reverse gap: every one of the 25 `al` = 1
rows above queried a documentation address (192.0.2.10, 192.0.2.20,
198.51.100.7, 203.0.113.9), and every loopback, 0.0.0.0 and 10.x query was a
miss. Edits that never match an address class therefore passed:
`!peer.is_loopback() && ...`, `peer != Ipv4Addr::LOCALHOST && ...`,
`*ip == peer && !ip.is_unspecified()`, `!peer.is_private() && ...` and
`peer.is_documentation() && ...`. Reproduced with `rust_controls.py --check`
over the 58 rows (raw output retained in `rust-controls-58-rows.log`): those
five SURVIVED, and so did the link-local, broadcast and multicast variants
added with them. The run first needed
`src/net-utils/src/ip_semaphore/tests.rs` to compile without the
`tokio-permits` feature: the test reading the feature-gated
`PerIp::profile` field now carries the same `cfg` as the field.

`verify.py` now appends 9 cases on each timing path and form: the table holds
192.0.2.10 and then the queried value, for 127.0.0.2, 127.0.0.1, 0.0.0.0,
10.0.0.2, 192.168.1.1, 169.254.1.1, 255.255.255.255, 224.0.0.1 and 8.8.8.8
(ring slot 1 behind a non-matching slot 0, or the tree's second value). The
closure answers AL 1 on all 36 rows, on both paths; the scan continues past
the miss and compares the value as stored, whatever its class. The first 58
rows are unchanged (`head -59 vectors.tsv` equals `vectors.tsv` at commit
`98067e4252`). The eight edits are in `rust_controls.py` and all seventeen
mutants are killed.

## Correction: round-4 review (address-class misses, full-width compare)

A bytes review of `f81e44d33f` found that rows 1..94 pinned only the hit
direction for link-local, broadcast, multicast, 192.168/16 and public
addresses: the 33 miss rows queried only documentation addresses,
127.0.0.1/.2, 0.0.0.0 and 10.0.0.2/.5, and held no live link-local,
broadcast or multicast value. Edits that always match such an address
therefore passed. Reproduced with `rust_controls.py --check` over the 94
rows (raw output retained in `rust-controls-94-rows.log`): the reviewer's
seven (`peer.is_link_local() || ...` and the same with `is_broadcast()` and
`is_multicast()`, `*ip == peer || ip.is_link_local()` and the same two value
variants, and a 192.168/16 peer exemption) SURVIVED. So did seven more of the
same kind: a public-peer exemption, loopback, 192.168/16 and public live
values matching any query, and a 172.16/12 peer exemption, value match and
refusal (172.16/12, the third private range, was in no row).

`verify.py` now appends, on each timing path and in ring and tree form,
every class address of rows 59..94 plus 172.16.0.1 queried against a table
holding only 192.0.2.10, the same address held as the only live value and
queried with 192.0.2.10, and the round-3 hit shape for 172.16.0.1. The seven
cases per path that rows 41..58 already hold (the two loopback queries, the
0.0.0.0 query on the ring, the live 0.0.0.0 value) are not repeated. The
closure answers AL 0 on all 66 new miss rows and 1 on the 4 new hit rows, on
both paths: the scan compares the stored value with the query whatever the
class of either. The first 94 rows are unchanged (`head -95 vectors.tsv`
equals `vectors.tsv` at commit `f81e44d33f`). The fourteen edits are in
`rust_controls.py` and all thirty-one mutants are killed.

An evidence review of the same commit found that the vectors did not pin the
32-bit compare: the only miss rows whose value is close to the query hold
192.0.2.20 against 192.0.2.10, which differ in the last octet only, so
compares of part of the dword passed. Reproduced over rows 1..164 (raw output
retained in `rust-controls-164-rows.log`; rows 95..164 hold no such value
either): the reviewer's three (`ip.octets()[3] == peer.octets()[3]`,
`u32::from(*ip) as u8 == u32::from(peer) as u8` and
`ip.octets()[1..] == peer.octets()[1..]`) SURVIVED, and so did a 16-bit
truncation and the compares that ignore octet 1, octet 2 or bit 0. The
compare that ignores octet 3 was already killed (kept as a control).

`verify.py` then appends, on each timing path and in each form, a live value
equal to the query 192.0.2.10 except in octet 0 (10.0.2.10), octet 1
(192.1.2.10), octet 2 (192.0.3.10), bit 0 of octet 3 (192.0.2.11), or octets
0 and 2 (10.0.0.10). The closure answers AL 0 on all 20 rows. These rows
pin differences in whole octets and, alone, in bits 0, 8 and 16 only (see
the round-5 correction); that both scans compare the whole dword is read
from the instructions (`cmp dword ptr [rcx + 0x14], ebp` at `0x4fc5200`,
`cmp dword ptr [rdx], ebp` at `0x4fc51f1`, and the path-B copies at
`0x4fc5500` and `0x4fc54f1`) and the peer dword loaded at `0x4fc4ea0`.
Rows 1..164 are unchanged. The eight edits are in `rust_controls.py` and all
thirty-nine mutants are killed.

## Correction: round-5 review (key independence, single-bit neighbours)

A bytes review and an evidence review of `e657dbd867` found that no row
pinned the key's irrelevance for hits: every one of the 65 `al` = 1 rows
matched an entry whose key is twenty equal non-zero bytes (0x01..0x04), and
the only key starting with a zero byte (the `ip_in_key_only` rows: 16 zero
bytes, then 192.0.2.10) sits in a miss. Predicates gated on the key therefore
passed. Reproduced with `rust_controls.py` over rows 1..184 (raw output
retained in `rust-controls-184-rows.log`): `key[0] != 0 && *ip == peer`,
`*key != [0u8; 20] && ...`, `key.iter().all(|b| *b == key[0]) && ...` and
`key[19] != 0 && ...` SURVIVED. This lane's status message after
`e657dbd867` reported the first survivor, but this packet did not record it.

The scans never read the key. In the loops `0x4fc5190..0x4fc5257` (path A)
and `0x4fc5490..0x4fc5557` (path B), the only memory operands that are not
stack slots (rsp, and r13/r14/r15 = rsp+0x10/+0x18 from `0x4fc514d`,
`0x4fc5188`, `0x4fc543b` and `0x4fc5483`, unchanged inside the loops), object
fields or RIP-relative are the value compares `cmp dword ptr [rcx + 0x14],
ebp` (`0x4fc5200`, `0x4fc5500`) and `cmp dword ptr [rdx], ebp` (`0x4fc51f1`,
`0x4fc54f1`); rdx is entry+0x14 (`lea rdx, [rax + 0x14]` at `0x4fc51d0`,
`0x4fc54d1`) or the value pointer the tree iterator returns, and the key
pointer it returns in rax is only tested for null (`test rax, rax` at
`0x4fc51e8`, `0x4fc54e8`). `verify.py` derives this census
(`scan_entry_reads`) and the eight instruction facts.

`verify.py` now appends, on each timing path, hits on an entry holding
192.0.2.10 under the key 00 .. 00 (alone in a ring and in a tree, in ring
slot 1 behind 192.0.2.20, in slot 0 of a ring wrapped at head 3 of 4, and
first of two in the tree), 00 01 .. 13 and ff .. ff 00 (each alone in a ring
and in a tree), queried with 192.0.2.10. The closure answers AL 1 on all 18
rows. Rows 1..184 are unchanged (`head -185 vectors.tsv` equals `vectors.tsv`
at commit `e657dbd867`), and the 7 closure byte controls now change 1..27 of
202 rows. The four edits are in `rust_controls.py` and all forty-three
mutants are killed.

The evidence review of the same commit found that the round-4 rows did not
pin the whole 32-bit compare either: their near-miss values differ from the
query in whole octets or, alone, in bits 0, 8 and 16 (`u32::from` order:
192.0.2.11, 192.0.3.10, 192.1.2.10), so compares that ignore any other
single bit passed, and the round-4 text overstated what those rows show.
Reproduced with `rust_controls.py` over rows 1..202 (raw output retained in
`rust-controls-202-rows.log`): the reviewer's
`u32::from(*ip) << 1 == u32::from(peer) << 1` (ignores bit 31),
`u32::from(*ip) | 2 == u32::from(peer) | 2` (bit 1) and
`u32::from(*ip) & 0x0fff_ffff == u32::from(peer) & 0x0fff_ffff` (bits
28..31) SURVIVED, and so did 29 of the 32 compares that ignore one bit, all
but bits 0, 8 and 16.

`verify.py` now appends, on each timing path, a ring of capacity 33 and a
tree holding the 32 values 192.0.2.10 ^ (1 << k), k = 0..31, keyed
0x01..0x20, queried with 192.0.2.10. The closure answers AL 0 on all four
rows: no value one bit away from the query matches on either scan. Rows
1..202 are unchanged. The thirty-five edits (the reviewer's three masks and
one per bit) are in `rust_controls.py` and all seventy-eight mutants are
killed.

## Results and limitations

| Metric | Value |
| --- | --- |
| Closure vectors (path A / B / lock and flag rows) | 100 / 100 / 6 |
| Static facts, censuses and route rows | 167 |
| Byte-patch controls changing rows | 10 / 10 |
| Rust model mutants killed | 78 / 78 |

Unresolved:

- Who fills the table at object+0x6b0 and what the 20-byte key is. The entry
  shape (20-byte key and u32, 24-byte stride, ring or `i64::MIN` tree) matches
  the `node_ips.rs` collector in RE-001-node115-node-ip-filter, and
  `0x2af7150` calls that filter (slot `0x64e7408`) with an Arc's data
  (+0x10) after tracking its +0x140 record under the label
  `firewall_ips_maybe_update` (25 bytes at `0x6060ba`); the instance identity
  is not proven. Constructor A copies the object from `[[future+0xff8]+0xc0]`
  (`0x2af2250`, `0x2af2261`).
- The tree iterator and both lock slow paths are stubs; the lock protocol is
  read from the fast paths only.
- The timing paths are exercised with zero durations; the 3.0 s report path
  and the meaning of object+0x118, +0x6a0 and +0x718 are not interpreted.
- The address classes exercised are unspecified, loopback, the three private
  ranges, link-local, limited broadcast, multicast, documentation and one
  public address. The ranges of the unstable `Ipv4Addr` predicates (100.64/10
  shared, 198.18/15 benchmarking, 240/4 reserved) are in no row.
- Reachability is over-approximate (both edges of every branch, calls return)
  and per activation; it shows which calls an arm can reach, not that they
  execute. The mode-byte carry from the shaper to the constructor input is
  cited from RE-012-node115-nonvalidator-mode2-startup-route.
- The censuses cover rel32 `e8`/`e9`, `ff 15`/`ff 25` slot calls and
  `48`/`4c 8d` RIP-relative `lea` in `.text`; register-indirect references are
  outside them. `0x5cf93f0` has two more callers in `0x15d6fd0` (another
  runtime) that are not on this route.

No progress gate is requested; the transport gates stay false.
