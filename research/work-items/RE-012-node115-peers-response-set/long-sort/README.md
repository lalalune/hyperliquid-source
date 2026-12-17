# RE-005 #3911 · Equal IPv4 keys in long Peers replies

Transport, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question from `2385409f4fd00566cb1151af063495640d92e934`. On the successful
10,000-unit reply path **equal keys retain wire order, so the last wire row
supplies both scalar and flag**, including when more than 64 keys survive.
This is a static argument for the [bounded path](../net-utils-budget/README.md)
(12 + 24n permits at most 416 rows). No library identification is needed.

## Instruction evidence and deductions

[Raw additions](static.log) give ELF VAs and bytes. Fact IDs refer to
[rechecked comparisons and calls](../spec/facts.tsv). The invariant is
that each sorted interval orders by unsigned byte-swapped key, then by
original position for ties. Position is a proof device. The target only
compares keys. All pointer steps below are in 24-byte rows.

* W03–W09 and W31 show failure bypass, trivial lengths, insertion for
  2–20 (I05–I08 shift strictly larger predecessors) and slot 0x64e8678
  for 21+. S01–S03 set eager for n < 65. At 0x4f3a623–0x4f3a698
  scratch has 170 stack rows through n=170 and n heap rows thereafter
  within this bound. Thus the smaller merge side always fits (0x4f9a376),
  as do any partition and the small helper's n+16 requirement.
* At 0x4f99ecd–0x4f99ee3 the threshold is min(64, ceil(n/2)).
  D01–D08 and 0x4f9a0f3–0x4f9a157 reverse only a strictly descending
  interval. Equality ends descent before that row. An insufficient run
  returns to 0x4f99fb4 **before** reversal. Eager takes up to 32 rows
  through D20. Deferred takes up to the threshold and records twice the
  length at 0x4f9a01c. Sorted intervals carry the low bit at 0x4f9a160.
* The stack pop at 0x4f9a23e combines the preceding length with the
  current one. Two deferred intervals fitting scratch concatenate without
  moving rows (0x4f9a252–0x4f9a268). Otherwise the left base is end minus
  their sum, the right base is left plus left length. D18/D19 sort pending
  sides. A final deferred interval takes **another** call at 0x4f9a4f6
  with original base and length through the same 0x64eb548 → 0x4e880e0.
  Thus 65 disordered rows can reach partition even when neither initial
  piece was longer than 33. Length alone does not imply partition.
* D09–D17 merge adjacent intervals. With left copied, equality emits
  scratch first and advances only its head. With right copied, equality
  emits scratch at the end and retreats only its tail. See 0x4f9a401–411
  and 0x4f9a473–48b. The untouched side stays in place when scratch empties.
  Otherwise 0x4f9a1e2–1f1 copies the remaining scratch span in order via
  memcpy at slot 0x64df508. Both directions implement the same tie order.

### Small helper and partition

Q01–Q06 bound the separate helper at 0x5403600 to 32 rows and send depth
exhaustion back to eager runs. Each half starts with one row for n < 8,
otherwise four. For M01–M11 let (a,b) and (c,d) be the two ordered pairs.
The low test is c < a and the high test d < b. The first output is c on
low, else a. The last is b on high, else d. The middle candidates before
the strict final comparison are (b,c), (c,d), (a,b), (a,d) for low/high
00, 01, 10, 11 respectively. These follow the conditional moves in
0x5403688–36e9 and 0x5403756–37ff. In particular the candidates are
already in wire order on ties. Both tails insert strictly (M12–M15 and
0x5403a17–3a77). M16–M20 fill floor(n/2) positions from each end, left
first at the head and right first at the tail on equality. For odd n,
0x5403b5f–3b93 selects the left head only if below its adjusted end,
otherwise the right head. This consumes the sole remaining row.

For n ≥ 33 with depth left, pivot selection reads rows without moving them.
Q09–Q12 put keys below the pivot in front. Q16–Q18 put keys at most the
pivot in front when no smaller row exists. This latter precondition follows
from either a zero front count or the inherited lower bound on a right
child meeting Q07–Q08. The saved pivot at 0x4e881d7–1e6 supplies that
bound via 0x4e883e3. Equal keys cannot split across a partition.

1. Before input i let f be the front count. The two destinations are f
   and n−1−i+f, hence the j-th back write goes to n−1−j (zero based).
   Crucially the skipped comparison at the pivot still writes it **in
   sequence**. At 0x4e882a0–2bc it consumes a back slot. At 0x4e8846e–498
   it consumes a front slot and increments f. Both resume at i+1.
2. The front is copied intact at 0x4e882e2 or 0x4e884b2. Back pairs
   (0x4e88340–37c and 0x4e88520–559) read end−24−24t then
   end+24(t XOR 0x1ffffffffffffffe). For even t the second displacement
   is −24(t+2) modulo 2^64. The odd tail uses 24 times bitwise complement
   of t, i.e. −24(t+1), also for a singleton. This restores encounter
   order on both sides. In particular zero front restores the original
   pivot position before retrying with the inclusive predicate.
3. Q15 recurses on the right and 0x4e883ee loops on the left. The
   inclusive case skips the equal prefix at Q19. These steps, eager
   fallback and the merges preserve the interval invariant.

### Wire length versus retained length

W10–W26 exchange the whole first equal pair and replace the previous
retained row on each later equality. W27–W30 choose storage **after** this
pass. The frozen 65/66-row controls each have an ascending prefix followed
by its minimum key again. The singleton right side wins the backward tie
at the later output position. The first pair swap retains (flag 1, value
777) over (0, 0), leaving 64 small or 65 tree rows respectively.

For retained k > 64, T01–T10 enter 0x4fa4110 with unique ascending rows.
The scan reaches k at 0x4fa431e, clears the threshold and skips reversal
at 0x4fa4393. The descriptor 2k+1 goes through 0x4fa443f and 0x4fa4210.
Depth is now one and cursor k. The end path at 0x4fa4231 jumps via
0x4fa423b to 0x4fa4746, then 0x4fa4765 exits on the sorted bit. No row
moves in this second sort. On each distinct key 0x26735e7 saves the next
flag via 0x267360f and emits the previous row. Exhaustion at 0x26735aa
also emits the buffered last row via 0x26735fc. The builder reads key,
scalar and flag at stack +0x28/+0x30/+0x38 and stores them in leaf
(0x1d0e60b–61a) or internal slots (0x1d0e784–79a).

## Replay and limits

From the repository root after `make index fde-index`, using a fresh output
directory and GNU binutils 2.42. FDEs bound linear decoding. Only selected
instructions are printed, with symbol annotations omitted and no byte masks.

```sh
p=research/work-items/RE-012-node115-peers-response-set
e=$p/long-sort
w=work/ties3911-replay
mkdir -p "$w"
python3 -I "$p/verify_target.py" --binary artifacts/node/115/hl-node --outdir "$w/parent"
python3 -I "$e/controls.py" > "$w/static.log"
cmp "$w/static.log" "$e/static.log"
export CARGO_TARGET_DIR="$PWD/$w/target"
cargo +stable test --locked --offline --manifest-path src/node115-peers-response-set/Cargo.toml --test api --test corpus -- --nocapture
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

[Checks](tests.log) before and after use unchanged Rust and frozen corpus.
The [controls](controls.py) check hand-derived index equations, including
deliberate non-strict middle and omitted reverse-copy variants. The 256
rank inputs cover all weak orders on four positions. Binary half pairs
and forced pivots are boundary checks. These results supplement the
instruction argument. They do not execute or emulate the target or certify
the full CFG. Assumptions include successful allocation and ordinary memcpy.
No ABI, binary identity, panic, tree rebalancing or progress claim. Next
trace how the caller enumerates internal versus leaf payloads.
