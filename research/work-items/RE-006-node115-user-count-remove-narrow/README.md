# RE-006 · Orderbook #3915 · Per-user count decrement on order removal (partial, narrows)

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses are ELF virtual addresses, ends exclusive. Static analysis only. No window is registered.

## Target

| Function | Extent | Size | Set key built |
| --- | --- | --- | --- |
| A | 0x23f6680..0x23f6a2b | 939 | variant 0 (tag word 0) |
| B | 0x23f6a30..0x23f6dfe | 974 | variant 1 (tag word 1) |

Callers: 0x23cf7d9, 0x23d025e, 0x23e2ee2 (A) and 0x23d1970, 0x23d23fe (B), all inside the large
book functions 0x23ce3e0, 0x23d0600 and 0x23e0ef0. Both bodies make 13 calls to the same targets; they
differ only in the set-key comparison inside the inlined B-tree search.

## Observations

- Arguments: rdi = book, rsi = pointer to a 20-byte user passed by value, rdx = order id, rcx = a kind word.
- book+0x968 is an indexmap IndexMap of user to a 64-byte value with std RandomState keys at +0x9a0/+0x9a8:
  IndexMap::hash 0x2b6e540 gets the two key words and the user pointer itself (no copy), RawTable::find
  0x26fe6d0 gets the equivalent closure (key copy, entries pointer, length), IndexMapCore::entry is inlined
  and Entry::or_default 0x26f6bd0 stays out of line. The u64 at value+0x20 is decremented when nonzero.
- If the kind word is 10: the u64 at book+0xa68 is decremented when nonzero; L1Map::entry 0x2db5950
  (registered; L1Map of user to u64 at book+0xa38) is called with a fresh copy of the user; on an occupied
  entry the value is tested for 0, decremented, tested again, and either stored or the entry is removed
  (tree: remove_kv_tracking 0x1d64c10, length decrement, pop_internal_level with the 0x1a0-byte node free;
  deque: bounds check with the Out of bounds access message, VecDeque::remove inlined around wrap_copy
  0x24de0d0).
- Always: L1Map::entry 0x2db7db0 on book+0x9f8 (user to a B-tree set, 48-byte deque rows) with the
  original user pointer, Entry::or_default 0x2423be0, then an inlined BTreeSet insert of a 16-byte enum key
  (order id in variant 0 for A, variant 1 for B; the comparison loads the tag as a word and B compares it
  signed, so the enum has at least three variants) ending in VacantEntry::insert_entry 0x26d4e50.

## Model

harness/src/lib.rs (MIT) with a copy of the repository L1Map (harness/src/l1_map.rs) and the vendored
indexmap 2.7.1 / hashbrown 0.15.2:

    let c = self.counts.entry(user).or_default();
    if c.n > 0 { c.n -= 1; }
    if kind == 10 {
        if self.trig > 0 { self.trig -= 1; }
        if let Entry::Occupied(mut e) = self.trig_users.entry(user) {
            let v = e.get_mut();
            let n = v.saturating_sub(1);
            if n == 0 { e.remove_entry(); } else { *v = n; }
        }
    }
    self.removed.entry(user).or_default().insert(S::key(oid));

Inferences, each backed by a build in offline.log or the run notes: the user is passed by value (the hash
call and the last entry call use the argument pointer); the counters use a branch, not saturating_sub; the
value type needs a non-trivial Default to keep or_default out of line; an exerciser that also calls
get_index_of and swap_remove_full keeps RawTable::find out of line (the device of
RE-009-i3923-assets-indexmap-entry-or-default-115); the copy before the first L1Map entry call appears only
when that entry function is in another codegen unit while remove_entry is inlined, which the harness gets
with codegen-units = 4 and an inline attribute on remove_entry in its l1_map copy. These are build devices,
not claims about the node source. The field names (counts, trig, trig_users, removed) are placeholders.

## Result and limits

The A model is 939 bytes against 939 (226 instructions against 230, 92 normalized differing lines); the B
model is 958 bytes against 974 (231 instructions against 235, 110 lines). Equal size is not a match. Open: the decrement keeps the
target's two zero tests (test/je, dec/je) only in source forms that also change other code; the target
tests the entry tag as a dword against 1 (the model: a byte against 0); stack slot assignment; in B the
block order of the key comparison (the harness key enum has four u64 variants, which gives the target's
signed tag comparison forms; three variants give a different tag arithmetic). Not matched, not registered.

## Evidence

From the repository root, with the toolchain in offline.log:

    python3 research/work-items/RE-006-node115-user-count-remove-narrow/narrow.py --rebuild
    (cd research/work-items/RE-006-node115-user-count-remove-narrow && sha256sum -c MANIFEST.sha256)
