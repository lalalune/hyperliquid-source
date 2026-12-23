RE-010 #3914: apply Option diffs to an L1Map (0x38bbd70), assets
=================================================================

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. The captured node was only read, never executed. Lane l1-shared-p01
(the function is on its part list by address proximity).

Result
------

**1 new window, 652 bytes.** The rebuilt function has the same length as #115 0x38bbd70..0x38bbffc and
all 612 bytes outside its 10 relocation fields (40 bytes) are equal; 619 bytes are raw-equal. Every
relocation field resolves in #115 (see [offline.log](offline.log) and [records.json](records.json)):

| Field | #115 target | How it is checked |
| --- | --- | --- |
| `L1Map::insert` (2 calls) | 0x3cd95b0 | registered window labelled `L1Map<u64, u64>::insert` |
| `L1Map::remove` (2 calls) | 0x3ce7c10 | registered window labelled `remove` |
| B-tree `IntoIter::dying_next` (2 calls) | 0x390cf80 | registered window labelled `dying_next` |
| drop glue of the owning iterator | 0x38eea00 | compiled body equals #115 (instructions, branch targets masked) |
| `_rjem_sdallocx`, `panic_in_cleanup` | GOT 0x64df4a0, 0x64df4c0 | RELATIVE slots to the registered functions |
| `_Unwind_Resume` | PLT 0x63f0a50 | PLT entry |

The bodies of `insert`, `remove` and `dying_next` are matched by their registered labels, not rebuilt here.

Source (probe/app/src/main.rs)
------------------------------

```rust
impl State {
    pub fn apply(&mut self, update: Update) {
        for (key, value) in update.diffs {          // L1Map<u64, Option<u64>>, by value
            match value {
                Some(value) => { self.map.insert(key, value); }   // L1Map<u64, u64> at +0x110
                None => { self.map.remove(&key); }
            }
        }
    }
}
```

`L1Map` is a copy of `src/node115-base/src/l1_map.rs` plus the owning `IntoIter` enum of
RE-010-i3912-l1map-iterator-drops (`Small(vec_deque::IntoIter)`, `Large(btree_map::IntoIter)`).

Observations: the three callers (0x2bfa74f, 0x54de32f, 0x54dee2f) are the 2,801-byte functions
0x2bf9e20, 0x54dda00 and 0x54de500, which use `l1/src/spot_meta.rs` Locations; the owner table
(RE-001-node115-function-owners) gives `component:assets`, rule callers-first-party. #115 loads the four map
words before testing the niche and forms the B-tree iterator with `cmove`.

Inferences: the struct and field names (`State`, `Update`, `diffs`, `map`) are stand-ins. That the diffs
arrive inside a by-value struct is an inference from codegen: passing the bare map gives the same length
but a different `into_iter` prologue (offline.log, exploration notes). The tag test `test al,1` fits
`Option<u64>`; another two-variant type with the same layout would compile the same.

Build facts: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, **codegen-units 3**, tikv-jemallocator
0.6.0 as global allocator **in its own crate** (`probe/jem`; declaring it in the application crate changes
the unit split and inlines `insert`).

Reproduce
---------

```
python3 -B research/work-items/RE-010-node115-spot-meta-diff-apply/verify.py
python3 -B -m unittest tests/test_assets_spot_meta_diff_apply_115.py
```

`verify.py --write` rewrites records.json and body.bin from a fresh build. New code is MIT.
