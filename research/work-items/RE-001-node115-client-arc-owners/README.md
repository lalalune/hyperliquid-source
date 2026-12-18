# RE-001 #3929 | Arc releases from the node-runtime clients

Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
VAs with exclusive ends. Two previously unregistered callees in the
[eight-component review](../RE-001-node115-consensus-read-drop/review.tsv)
are consistent with Rust Arc slow releases. Both reproduce in the same
four-unit build, including the cleanup paths through five already
compared collection helpers. [Records](records.json) preserve the
positive and negative text, object fields, slots, incoming branches,
twin vectors and unwind comparisons.

## Caller evidence

| Slot | Release | Branches | Distinct calling intervals | In review |
|---|---|---:|---:|---:|
| 0x64e7238 | 0x5a8c320..0x5a8c3d2 | 20 | 8 | 8 |
| 0x64e7240 | 0x5a8b840..0x5a8b8d6 | 29 | 18 | 8 |

All reviewed callers are node-runtime. Each release has exactly
one RELATIVE slot. In both 193-byte clients 0x2a96c30 and 0x2c84be0
the first slot follows the last decrement of the +0 capture. The
second follows the decrement of +0x10 and recurs on unwind.
[Client 0x5a4c110](../RE-001-node115-gossip-work-drop/) has the
same decrement pattern but uses 0x64e7220 and 0x64e7208 instead.
[Tasks 0x2aa1640 and 0x2aa3920](../RE-001-node115-connection-captures/)
also reach the first slot. The unreviewed callers of the second
include 0x2ac67f0, 0x2aeaef0 and 0x4dfe550.

* At 0x5a8c320, a niche test on allocation +0x18 chooses a tree
  destructor on +0x20 or a deque destructor on +0x18. The deque
  capacity is scaled by 176 on return and unwind. The tree path
  independently uses a stride of 168 and value offset 96. The final
  weak release frees 56 bytes. [owners.rs](owners.rs) uses a word
  and a Result of VecDeque and BTreeMap with an eight-byte key.
* At 0x5a8b840, the +0x18 handle releases through 0x64e5f80 to
  [0x5a8baa0](../RE-001-node115-foundation-lock-shared/). The next
  field at +0x20 uses 0x64e1088 to reach 0x15516f0. Both returns
  and exceptional cleanup from that operation reach 0x5a39fb0 on
  +0x48, consistent with the [observer cleanup](../RE-001-node115-foundation-lock-finalizers/).
  The last weak release frees 752 bytes. The first release uses
  a non-unwinding boundary. The second can unwind. These call
  contracts are layout probes. No foreign ABI is established.

## Measured comparisons

| Start | Body | Bytes | Raw | Fixed | Fields | LSDA |
|---|---|---:|---:|---:|---:|---:|
| 0x5a8c320 | Arc with collection choice | 178 | 155 | 150 | 7 | 20 |
| 0x5a8b840 | Arc with observer tail | 150 | 124 | 118 | 8 | 28 |
| 0x524c6b0 | BTreeMap drop | 206 | 182 | 182 | 6 | 40 |
| 0x51bb160 | Iterator guard | 98 | 90 | 86 | 3 | 0 |
| 0x51e4520 | Iterator dying_next | 938 | 906 | 906 | 8 | 20 |
| 0x585fa30 | VecDeque drop | 281 | 249 | 245 | 9 | 48 |
| 0x57dba60 | Wrapped range guard | 103 | 93 | 87 | 4 | 24 |

The first two total 328 bytes with 279 raw and 268 fixed. All seven
total 1,954 bytes with 1,799 raw and 1,774 fixed. Replay requires
complete STT_FUNC sections and equal FDE extents. Only four-byte zero
PC32, PLT32 and GOTPCREL fields with addend -4 are excluded. Every
field must match its ordered destination, symbol role and instruction
form. Calls between the seven use the actual defined symbols. Two
loads at iterator offsets 229 and 499 obtain the deallocator through
the GOT. Both PC32 references match the full Location record, path
relocation and file bytes for btree/navigate.rs at 600:48 and 198:39.
The unwind comparison checks LSDA and fixed FDE bytes outside CIE,
PC and LSDA pointers. The tree drop FDE has four extra trailing zero
bytes in the object. Its length field also differs.

Each slow release is unique under this mask. Each collection helper
has a second fixed hit. The other tree chain 0x247b3b0, 0x2431ed0 and
0x244cd00 uses value drop 0x2437be0. The other deque chain 0x2501670
and 0x24ae430 uses 0x24b4d50. The iterator twin differs only in
Location addresses. Their records and filename addends agree. The
calls from the Arc select the listed bodies, so the twins receive
no additional credit.

Changing the deque stride to 168, tree value size to 176 and observer
tail size to 672 keeps both release extents. The deque multiplier
fails at decimal offsets 54 and 124. The allocation size fails at
60 and 121. Both tree wrappers change length and all five helper
comparisons fail. Every low-bit mutation and both length controls
are rejected for every positive body.

These are shared Rust library specializations. Keep them outside
the 10,318 first-party review intervals. Two of the 1,497 unregistered
direct or data destinations now have comparisons. The frozen registry,
member list and gates are unchanged. The choice of Result, concrete
payloads, ten unreviewed caller owners, external helper semantics,
CIE identity and whole-program linkage remain open.

## Replay

Reference tree `4e024ea5ff039784fb443dcaf78f5f0bfa735467`. Requires Linux x86-64,
Rust 1.95.0, locked dependencies, Python 3.12, Capstone 5.0.7 and
pyelftools 0.33. No captured code or compiled probe is run.

```sh
set -eu
mkdir -p work
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
p=research/work-items/RE-001-node115-client-arc-owners
for x in a b; do
    d=work/counter-$x
    bash "$p/build.sh" "$d/owners" "$d/deps"
    python3 -B "$p/compare_owners.py" "$d/owners" >"$d/owners/run.log"
    diff -u "$p/offline.log" "$d/owners/run.log"
done
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 python3 -B -m pytest -q tests/test_{gossip_rpc_connections_local_state,gossip_rpc_request,node_runtime_high_rpc_reply}_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to the Python command to regenerate [records](records.json).
