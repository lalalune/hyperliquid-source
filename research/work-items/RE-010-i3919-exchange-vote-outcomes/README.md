# RE-010 #3919 | Which clone handles the 176-byte global vote payload at 0x2bf08a4?

Exchange global vote dispatch, Linux x86-64 artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f51bdd2b33, MIT probe adapted from c89ae097a0. Static only.
All addresses below are original ELF VAs with exclusive ends.

## Evidence

In the [global vote handler](../RE-010-node115-exchange-global-vote/README.md)
0x2bf00f0..0x2bf1e87, the switch at 0x2bf04da uses the word at RSP+248.
For tag 104 (LL), entry 84 at 0x60a6a8 relative to 0x60a558 selects
0x2bf0894. The call at 0x2bf08a4 passes RSP+256 as source and RSP+496
as destination. The next call copies 176 bytes from that temporary to
RSP+8. The caller restores 104 at RSP and jumps to 0x2bf0515.
The census includes these bytes, the parent FDEs for 21 E8/E9 candidates
across the six selected destinations and all comparison fields.
The scan cannot rule out indirect edges or embedded displacements.

The clone switches on a high-bit niche. Nonnegative first words select
arm 8. For negative words XOR with the high bit gives the index. All 13
signed PC-relative entries at 0x60c02c reproduce from object relocations.
Arm 12 at 0x2ce2f3f loads the count at +24, takes an empty path to
0x2ce37a6 or forms 22 times count and calls the allocator. At 0x2ce2f80
the copy loop tests the byte cursor against the total and separately
decrements a row count. It copies two bytes at 0, four at 18 and sixteen
at 2. The 22-byte layout is supported. The nominal Option<bool> field
remains a stand-in as in the [longer clone](../RE-001-i3912-outcome-deploy-clone/README.md).

The three calls at 0x2ce33d5, 0x2ce36ef and 0x2ce367a reach vector
clones with strides 48, 152 and 56 respectively. The 48-byte row clones
two strings. The 152-byte case calls 0x2331270 before copying each row.
The 56-byte case clones an ID and branches between tree and deque.
Empty input skips allocation. Error paths use alignment 8 for the row
buffer and 1 for text. The LSDA records include partial-vector cleanup
through 0x2300110, 0x2313d40 and 0x22fbfa0.

## Implementation and comparison

The earlier probe emits a 4,016-byte clone with an allocation overflow
branch. Here rows.rs exposes the byte bound of an existing Rust slice
before to_vec. This bound follows from the valid slice invariant, including
the zero-sized type exception. It is a compiler assumption for the probe.
There is no evidence for how that fact became available to the original
optimizer. The build script adapts the prior MIT types in scratch space.
The nine-unit build changes only the sub-deployer vector field and adds
callers. The one-unit build also wraps the three other vectors to retain
separate slice copies. Both use the prior locked allocator and address types.

| Target | Units | Raw equal | Outside fields | Placed | LSDA |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x2ce2ce0..0x2ce3c70 | 9 | 3557 | 3552/3552 | 3984 | 212 |
| 0x23220c0..0x23222b4 | 1 | 456 | 456/456 | 500 | 28 |
| 0x2322820..0x232292a | 1 | 240 | 238/238 | 266 | 32 |
| 0x2323090..0x232333c | 1 | 634 | 632/632 | 684 | 52 |

Four relocation-qualified functions, zero raw-equal, 5,434 bytes.
Only complete STT_FUNCs against complete FDEs. The clone follows the
action-wire ownership of the longer copies. The other three are rust-alloc
dependencies allocated to exchange. No first-party exchange addition.
The only other matching 3,984-byte body, 0x2938c20, is a control with
its own switch at 0x5fe058 and distinct callees. Already registered
0x2ce1160 (Template clone) also reproduces from the nine-unit build.
Neither control is registered here.

The [scan checker](../RE-010-i3919-exchange-scan-map/census.py) supplies
the STT_FUNC reader and placement checks. For each complete four-byte
PC32, PLT32 or GOTPCREL operand with addend -4, census.py checks the role,
binds the destination and compares every placed byte. The two builds agree
on the unplaced bytes, symbols, fields, tables and frame data. Changing
each target byte individually, changing each symbol or addend, truncating
and extending each target all fail. Each 32-byte CIE and 84-byte FDE
matches after placing its pointers, including personality through 0x64efa28.
The exception tables match in full. The two source Location objects both
resolve to alloc/src/collections/btree/map.rs line 306 column 46, matching
0x64304c0 and path 0x4449e9. The checker verifies GOT bindings, memcpy,
and the resume thunk at 0x63f0a50 through 0x64ee178.

## Reproduce

From the repository root with Python 3.12.3, pyelftools 0.33 and
rustc 1.95.0 (59807616e), Linux x86-64, run the following. build.sh
pins the offline Cargo inputs, opt-level 3, checked overflow and ThinLTO.
No captured or compiled program runs.

```sh
D=research/work-items/RE-010-i3919-exchange-vote-outcomes
(cd "$D" && sha256sum -c MANIFEST.sha256)
t=$(mktemp -d work/outcome.XXXXXXXX)
bash "$D/build.sh" "$t/first"
bash "$D/build.sh" "$t/second"
python3 -B "$D/census.py" "$t/first" "$t/second" >"$t/replay"
cmp "$t/replay" "$D/offline.log"
objdump -d -Mintel --start-address=0x2bf0894 --stop-address=0x2bf08ce artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2ce2ce0 --stop-address=0x2ce3c70 artifacts/node/115/hl-node
```

## Limits

offline.log reports the same-build callees separately. The nine-unit
vector callees span 549, 1,658 and 715 bytes. The one-unit template
callee spans 2,790 versus 1,098 bytes. Matching lengths alone do not
verify helpers. For example the 456-byte priced instance in the nine-unit
build differs at 12 non-field bytes from 0x2cead30 (already compared in
another packet). Transitive calls, global data and vtable placement,
an integrated link and the exchange denominator remain open. No gate
change. Next isolate the template clone reached at 0x2322891.
