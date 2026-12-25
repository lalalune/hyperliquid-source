# RE-001 #3924: btree_map::ExtractIf::next of the consensus mempool retain (0x239ad30)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and
an independent Rust build only; no captured code runs.

## Result

| Complete FDE | Bytes | Raw equal | Relocation fields | Unwind / LSDA |
|---|---:|---:|---:|---|
| 0x239ad30..0x239afc2 | 658 | 646 | 3, all bound | CFI equal, no LSDA |

The rebuilt body matches the node outside its three relocation fields (`verify.py --rebuild --controls`, offline.log).
The fields are the GOT slot 0x64e5108 (R_X86_64_RELATIVE 0x5962b60, `RawVec<[u8; 32]>::grow_one`, registered
`node115-coll-w12-5962b60`), the direct call to `remove_kv_tracking` 0x1d61d30 (registered
`node115-btree-tracking-1d61d30`) and the memcpy GOT slot.

## Observations (from the node)

* The only direct caller is 0x2e18fce, inside 0x2e157c0..0x2e197f5. The owner table
  (RE-001-node115-function-owners) proves that function from its own location `node/src/consensus/mempool.rs:516`.
  The caller loops `next()` until the 0x8000000000000000 None niche at +0x20, copies each 0x198-byte `(K, V)` and
  frees a `Vec` of 32-byte items at value+0 before it drops the rest of the value (0x2dfc290). This is
  `BTreeMap::retain`, which drops what `extract_if(.., |k, v| !f(k, v))` yields.
* Node layout: keys are 32 bytes at node+0, the parent link is at +0x160, the values are 0x178 bytes from +0x168, the
  parent index is at +0x1190, the length at +0x1192 and the edges at +0x1198.
* Predicate: when the word at value+0x18 is 0x8000000000000001 it reads the u64 at value+0x50, otherwise the one at
  value+0xa0. It takes saturating +1 (`inc; cmove -1`) and compares that with `*limit`. If the result is below the
  limit, it pushes the 32-byte key onto a captured `&mut Vec<[u8; 32]>` and removes the entry.

## Inferences (stand-ins in harness/src/main.rs)

The type and field names are invented. Only the sizes, the niche and the two read offsets come from the node. The
value is `Entry { keys: Vec<[u8; 32]>, body: Body }`, where `Body` has a dataful variant whose leading
`Option<String>` takes niche 0x8000000000000000, and a second variant tagged 0x8000000000000001. That this
field is a block height is a guess.

`harness/up` is a second crate that also pushes onto a `Vec<[u8; 32]>`. With it, rustc calls the upstream
`grow_one` instance through the GOT, as #115 does. Without it, the call is a direct PLT32 call to a local copy and the
body is 657 bytes. offline.log records that negative control, made with `control.py`. Which crate holds the
instance in the node is not established; the node calls the sysroot-labelled 0x5962b60.

Build: rustc 1.95.0, release, opt-level 3, overflow checks, thin LTO, 16 codegen units, tikv-jemallocator 0.6.0.
Window `node115-consensus-mempool-extract-if-next-239ad30` is registered under component `consensus` with dependency
`rust-alloc`, because the function body is generic alloc code instantiated for a first-party closure.

Run: `python3 -B research/work-items/RE-001-i3924-consensus-mempool-extract-if-next/verify.py --rebuild --controls`
(this needs the cargo registry offline).
