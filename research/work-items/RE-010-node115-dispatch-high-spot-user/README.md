# RE-010 · SpotUser membership handlers

Action-dispatch #3924. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5b43092ef2` plus the [SystemSpotSend verifier](../RE-010-node115-dispatch-high-system-spot-send/).
All addresses are linked VAs with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: Arm 28 in each timed router checks a 20-byte caller
against a map, a state flag and finally a set. Two distinct Rust links
reproduce the accesses and the complete two-search control flow.

| Copy | Complete FDE | Router call | Wrapper call | Map | Flag | Raw |
| --- | --- | --- | --- | --- | --- | --- |
| Timed | 0x59da050..0x59da2e1 | 0x55fa61a | 0x5540210 | +0xa18 | +0x42ac | 641/657 |
| Recording | 0x59d9db0..0x59da041 | 0x55fb6ea | 0x55028d0 | +0x1588 | +0x4e1c | 640/657 |

The first map uses the two layouts observed in the [override lookup](../RE-010-node115-override-lookups/).
The signed overflow test selects the tree at the minimum signed word.
Keys start at node +0x7f0, after the parent and eleven 184-byte values.
The alternative calls 0x57f8ff0 and tests the low result word for zero.
A hit on either path returns 0x1c. A nonzero state flag then returns
0x108. Neither case reaches the membership test.

Both copies search the set at +0x648 with 20-byte keys starting at node
+8. The result and request byte determine the response.

| Present | Mode | Consequence |
| --- | --- | --- |
| Yes | Nonzero | Error 0x147 |
| Yes | Zero | Pass the search key by reference to 0x51d7600 |
| No | Nonzero | Copy the user into a new argument to 0x51d3200 |
| No | Zero | Error 0x148 |

The calls return tag 14. Errors return tag 15. [send.rs](send.rs)
models the first map as a sorted deque or a BTreeMap and the second
as a BTreeSet. The second search checks a copied key. Insertion takes
a separate owned copy. The type names, validity of bool inputs and
meaning of the mode are inferred. Ring search, insertion and removal
are opaque ABI witnesses. The packet does not credit those callees.

Test results: Each link matches 637/637 bytes outside five fields.
The two fresh builds of each layout have equal ELF hashes. Inverting
the mode in the timed build produces 676 bytes. All 657 single-byte
low-bit changes in each copy fail comparison, as does substituting
the removal destination for insertion.

Runtime logs: [Offline replay](offline.log), [records](records.json),
[timed symbol](timed.hex) and [recording symbol](recording.hex).
No captured binary, linked probe or chain operation ran.

## Relocation checks

The direct calls at fields +0x10a, +0x237 and +0x267 have PLT32
records in the linked ELF. Each decoded address must equal the
symbol plus addend plus four and identify the expected Rust callee.
The node calls must identify the three distinct FDEs above. Both
GOTPCREL loads at +0x6f and +0x1a2 resolve to memcmp via GLOB_DAT
in both images. The target slot is 0x64dfb50. The node lacks .rela.text
so static types there are inferred from the instruction encodings and
surviving dynamic relocations. No operand is placed. Data, unwind and
whole-component closure remain open.

## Reproduce from repository root

Use Linux x86-64 rustc 1.95.0 (59807616e), Python 3.12, pyelftools 0.33
and GNU readelf 2.42. The verifier imports the SystemSpotSend ELF
reader. The Rust probe uses only the sysroot, 16 CGUs, ThinLTO,
opt-level 3, overflow checks and --emit-relocs with --no-relax.

```sh
python3 research/work-items/RE-010-node115-dispatch-high-spot-user/verify.py
python3 -m unittest tests/test_action_dispatch_high_spot_user_115.py
```

Next compare the two set operations to establish the mutation effects.
