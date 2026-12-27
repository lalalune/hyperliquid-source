# RE-001 #3911 · Who owns NodeIp?

**Foundation, probable under T1.** The command parser and a formatter for the
same four-byte value both lie in the base interval. The decisive link is a
stored validator profile field whose writer supplies the exact enum name,
variant, index and payload. The two methods give one type criterion. They
do not establish the original Rust module or two independent criteria.

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static research
for transport. All addresses are ELF VAs, ends exclusive.

## Evidence

[The rules](../RE-001-node115-ownership-rules/rules.md) give T1 priority
over T2, File, T3 and T4. The [earlier decision](../RE-001-node115-ownership-rules/types.tsv)
used T4. The [reviewed row](../RE-001-node115-function-owners/type-owners.tsv)
has an empty source column and three transport registrations. Earlier work
identified the [parser](../RE-012-node115-cli-structopt-derive/README.md),
[command transfer](../RE-012-node115-cli-command-dispatch-origin/README.md),
[profile comparison](../RE-012-i3929-change-validator-profile/README.md)
and [pretty writer](../RE-008-staking-node-ip/README.md) separately.
The new check joins the parser and both formatter arguments to a typed
field through independent read and write paths.

1. **Name the field from the writer.** In `0x27703f0`, `0x2770421` supplies
   `CValidatorProfile` (17). `0x2770444` takes the address of receiver
   `+0x38`. At `0x277046f` that pointer goes on the stack to `0x250dd10`
   with `NodeIp` (6), index 0, `Ip` (2). The callee reads four successive
   octets and uses a dot-filled buffer. The key at `0x27704bf` is `node_ip`
   (7). The next offset `+0x3c` goes with `signer` (6). Two other units
   repeat this layout. In each unit the pretty writer passes the address
   at the same offset to a writer of `Ip` and four octets after emitting
   the same key. The outer writers
   remain evidence about the profile, outside the 31.
2. **Locate that profile in state.** `0x2c6cae1` takes state `+0xd88`.
   `0x2ce52e0` writes `c_staking` and forwards it to `0x2c79fa0`.
   `0x2c7a0de` takes another `+0xd0`. `0x2ce5b70` writes
   `validator_to_profile` and jumps to `0x259a950`. On the ring path
   `0x252d765` advances by 112, `0x252d76e` takes row +24, and
   `0x252da1d` passes that value to the pretty profile writer
   `0x2770f80`. Its call at `0x2771024` writes `node_ip` from +56.
   The lookup at `0x2ae497d` uses state `+0xe58 = +0xd88 + 0xd0`.
   Its ring hit at `0x2db047d` independently computes the same stride
   and value offset.
3. **Trace the input.** After lookup of the seven-byte argument `node-ip`,
   `0x56555f2` calls through `0x64e14f8` to `[0x15b1290,0x15b12f8)`.
   Length above 15 fails. Otherwise the parser requires a successful
   `0x167ccb0` read and no remaining input. The error branch at
   `0x5655b80` supplies a zero-sized error vtable whose +24 method
   `0x564d6e0` prints exactly `NodeIpParseError`. On success the caller
   shifts off the result tag and stores presence and four bytes at
   command +0x58 and +0x59. The config copy preserves these offsets.
   The executor moves the containing 16 bytes from stack +0x120 via
   +0x5e0 to parent +0x60 then +0x110. For tags 0 and 1 table
   `0x60411c[12]` selects `0x2ae481b`. The five bytes at +0x118 go to
   +0x1e9. Only the present path loads the four-byte payload into +0x220.
4. **Join the two values.** `0x2ae4998` compares that word with the
   lookup result at +0x38. On the diagnostic path `0x2ae4aab..0x2ae4aea`
   pairs **both** addresses with the same formatter through `0x64e14e8`.
   `[0x15b0bf0,0x15b0c2a)` takes the receiver by reference, builds a
   single formatting argument, and selects `0x15b8aa0`, which dereferences
   and jumps via `0x64e1068` to IPv4 Display `0x16885f0`. The two core
   endpoints are checked against the Rust compiler records and complete
   stored bodies. The parser and outer formatter both fall inside
   `[0x14c2a40,0x15ed954)`, the base range specified by the rules.

## Decision and limits

The inference treats the named error plus successful field transfer as a
NodeIp parser and the paired receiver use as its formatter. A bare IPv4
implementation alone would not identify the wrapper. The stripped ELF
cannot exclude an erased adapter or merged implementation. The check
assumes ordinary returns, preserved registers and no intervening alias
writes on the shown paths. It checks selected instruction sequences,
not all CFG paths, map variants or indirect calls.

Neither base body has a direct source Location. The parser's unwrap
Location is the **consumer** `node/src/hl_node.rs:131:9`. Four plausible
file spellings are absent from `.rodata`, which cannot rule out a different
file name. No new T2 writer bracket is claimed. The [earlier bounded
screen](../RE-001-i11362-alert-holder/README.md) used a restricted anchor set.
T3 supplies no independent unanimous owner here. In addition to the
profile and staking's `disabled_node_ips` at +0x328, the
`GossipConfigInner.root_node_ips` path at `0x5646241` reaches the very
same upper-unit pretty writer `0x5a2fb10`. Adjacent `reserved_peer_ips`
bypasses it and calls the IPv4 payload writer `0x50a2560` directly.
Shared writer shape does not settle every holder's nominal type.
The next check would seek an independent two-unit writer bracket or
a source Location on a receiver method.

[The scope audit](../RE-001-node115-identity-gate-scopes/missing.tsv)
supplies the 31 published NodeIp addresses. [offline.log](offline.log)
lists every start and the three sets of exact string and array addresses.

| Body evidence | Count | Rule |
| --- | ---: | --- |
| Name, index zero, variant and four-octet sink | 16 | R1 |
| Name with exactly one relocated variant | 4 | R1 |
| Two byte comparisons and that same singleton array | 5 | R1 |
| Pretty writers linked to the typed profile field | 3 | R1 |
| Sequence writers with inline variant and buffered one-entry map paths | 3 | R2b |

All 31 inherit a **probable** foundation attribution. They would leave
the transport omissions. Neither a dependency tag nor the
calling component determines this result. The 15 provisional rows and
any full inventory revision are outside this decision. Registry allocations
remain 19 foundation, 8 action-wire and 4 staking. The first 27 carry
`vendored-crates`. The [prior placement](../RE-006-i3911-transport-scope-placement/README.md)
already accounts for the audit's 630 differing bytes. Full raw comparison
now gives 31/31, 13,467/13,467 bytes. **Zero new matches, placements,
owner edits or gate changes.** No rebuild or equivalence claim.

## Reproduce

From the tree containing this packet, set `ROOT` to the absolute reference
checkout path. When installed there, omit `--root` to use `parents[3]`.

```sh
P=research/work-items/RE-001-node115-transport-nodeip-dec27
python3 -B "$P/verify.py" --root "$ROOT"
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

Recorded offline with Python 3.12.14, Capstone 5.0.7 (x86-64 Intel syntax)
and pyelftools 0.33. The verifier checks provenance, PT_LOAD mappings,
FDE starts and extents, complete instruction decoding and exact RIP and
RELA destinations. It reads the listed registry shards and source slices
without masking. The original StructOpt stand-in differs at 3 of 104 bytes.
Its crate name carries no weight. The [const-oid candidate](../RE-002-i3929-revm-serde-h2-vendor-wave4/README.md)
differs at 10/58 bytes and its generic shape cannot identify the receiver.
Twelve controls substitute one decoded fact each after the digest check,
including the adjacent signer, a different array pointing to equal text
and the unwrapped IPv4 path. Each must fail at the changed site.
No captured code runs.
