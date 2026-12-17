# RE-008 #3928 staking epoch and pair acquisition

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 39b5b8e000fbede27d23a6a4932e2e5c2a865c59. MIT. Which mutable state
does the admitted vote receive before its first quorum check?

## Reproduce

Repository root, offline, existing lock. Only the new Rust runs natively.
Sibling i3928-profile-entry/replay.py compiles library and probe with
rustc --edition=2021 -O. Versions and active file hashes in the log.

    p=research/work-items/RE-001-node115-staking-reduction
    d=$p/i3928-profile-acquire
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    for i in store count; do
      f=$p/i3928-profile-$i
      diff <(sed '7d' "$f/offline.log") <(python3 "$f/check.py" | sed '7d')
    done
    cargo test --locked --offline --manifest-path src/node115-staking-projection/Cargo.toml
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 Rust tests and make verify passed. Catalogue reported stale shared README.md. Store 2310 and count 595 traces retained excluding store.rs digest line 7.
Proof of change: profiles/vote/store/acquire.rs supplies the two mutable references previously injected at 0x368c0b9.
Runtime logs: [full helper VA disassemblies and synthetic traces](offline.log).

FDE 0x368b9d0..0x368c5ab. Interpret [0x368c02f,0x368c0b9)
including calls at 0x368c03e, 048, 0a7 and 0b1 into the four
FDEs starting 0x3ccef30, 0x3f14910, 0x3ccf380 and 0x3f17f20.
The outer search calls 0x45596d0. A tree below 32 converts before
search. A failed ring search at length >=64 promotes. A vacant
epoch initializes a 32-byte empty map and byte +32 to one.
The second lookup has no key argument, 64-byte stride, no space
between values for keys, and chooses a pair with two empty headers
[0,1,0,0] on vacancy. Infer a unit key and model unique keys only.

## Implementation and comparison

Input hex is tree flag, length, head, unsigned query and two mode bits
(pending and occupied pair). Keys are twice the rank. Output is pending,
eight pair words, resulting tree flag, length and selected rank. Rust
reacquires after mutation as an additional persistence check. The driver
supplies the empty voter headers through Default. Synthetic calls stand
in for conversions, drops and insertions at the explicit PC hooks in
check.py. Tree insertion uses a fresh leaf token and the selected gap.
No allocation, rebalancing, padding, unwind or corrupt storage equivalence.
Inner tree and duplicate keys excluded. Static data only.

## Results and limitations

588/588 match. Four threshold and initialization mutations detected.
Exploratory separate base L1Map<(),(Set,Set)> or_default with two
L1Map<[u8;32],()> sets, rustc -O 16 units thin LTO produced 364 bytes
versus 346 at 0x3f17f20. No byte placement, masks or gate requested.
Next connect admission through this state to update_vote.
