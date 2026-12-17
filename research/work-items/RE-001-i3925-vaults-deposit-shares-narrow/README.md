# RE-001 (issue 3925): vault deposit share update 0x44ad9e0 (partial, narrows)

- Component vaults. Target Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.
- Status: partial, narrows. No window is registered and no byte credit is claimed. The function is not byte-identical.
- Toolchain: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 4 codegen units (see harness/Cargo.toml).
- Evidence: offline.log holds every number below. narrow.py prints the target facts (no build). With --rebuild it builds
  harness/ in a fresh temporary target directory and compares the linked body.

## Question

What does the readiness residual 0x44ad9e0 (FDE of 2367 bytes, 543 instructions, no registered window) do? How close
does independently written Rust get?

## Observations (offline.log, target side)

- 0x44ad9e0 has 11 direct call targets and no window overlaps it in the registry. Two are the vault amount helper
  0x44a9430 (RE-007 batch 3) and the unwind PLT. The other nine are generic map functions and map drop glue elsewhere in the image.
- The f64 constants are 1e6, 1e-7, 1e-15 and infinity.
- The target makes 13 direct calls (e8) and 6 GOT calls (ff 15).
- Arguments: rdi vault (&mut), rsi account key (passed through as the key of the first entry call), rdx deposit
  (i64), rcx equity before the deposit (i64), r8 pointer to a 12-byte, 4-aligned value, r9 amount context.

## Inferences (from the disassembly and confirmed by the rebuild's control flow, not by bytes)

Reconstructed in harness/bin/src/vault.rs as Vault::add_deposit:

1. total = deposit + equity, checked. An overflow reports an event and saturates. Then total = max(total, 0).
2. If deposit > 0, the vault equity is recomputed: own amount plus each child's amount, with a saturating add that
   reports. The result is not used afterwards.
3. amounts = the followers mapped to share * (equity / 1e6), collected into an L1Map of User and f64 (0x3bcc440:
   collect into a Vec, sort, dedup, build).
4. amounts.entry(account).or_default() += deposit / 1e6 (0x3cd3dd0, 0x3f170d0).
5. For each (user, amount), consumed in key order (btree dying_next 0x3905690 or the ring buffer inline):
   share = amount / (total / 1e6), or 0 when amount < 1e-7, amount is not finite, the total is infinite or below 1e-15,
   or the quotient is infinite. followers.entry(user).or_insert(new follower).share = share (0x3cd3550, 0x3f19c20).
   A new follower is a share of 0.0, two zero words and the 12-byte value at r8 copied twice. The type of that value
   is not known; it is modelled as [u32; 3].
6. A final loop walks the followers with an empty body. The tree branch calls 0x37c2a90 (B-tree Iter::next).

The roles in narrow.py ROLES are inferred from call arguments and FDE sizes. One of them is confirmed only by size:
the rebuilt B-tree IntoIter dying_next is 0x3aa bytes, the same as the target's 0x3905690.

## Rebuild result (offline.log)

- Rebuilt add_deposit: 2546 B and 591 instructions. Target: 2367 B and 543 instructions. 199 instructions are equal
  after normalization; most of the rest are register assignment.
- Call encodings in the rebuild: 12 direct and 7 GOT, against the target's 13 and 6. The rebuild inlines B-tree
  Iter::next in the final loop (it calls no out-of-line Iter::next), and that inlined copy brings a third
  Option::unwrap_failed GOT call. That is the main structural residual.
- The map methods are direct calls (e8) only because the map module is crate-private in a binary crate. As pub items
  of a library crate, from_iter, entry, or_default and or_insert were reached through the GOT during development. The
  target calls them directly. That experiment is not in offline.log and no claim rests on it.

## Unknowns and next step

- Why the target keeps B-tree Iter::next (0x22c bytes) out of line in step 6 while the children walk in step 2 is
  inlined. As in the run-9 vaults notes, this looks like a ThinLTO import decision that depends on how the crate is
  split into codegen units, not on the source.
- The purpose of the unused equity in step 2 and of the empty loop in step 6. Logging or assertions compiled out are
  possible; this is not proven.
- The type behind r8 and the names of the follower fields at +0x08 and +0x10.
