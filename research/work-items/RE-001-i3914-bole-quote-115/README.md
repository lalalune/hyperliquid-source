# RE-001 · #3914 · Explicit deposits at 0x2c62820

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The FDE is [0x2c62820, 0x2c64862). The question was whether an explicit
supply or repayment from 0x2c619b0 takes only one attempt, and which
amount the caller should credit. The independent implementation is in
`src/l1-shared/src/bole_quote.rs`, with the export in `lib.rs`, a Rust
comparison in `tests/bole_quote_115.rs` in that crate and a repository
test in `tests/test_l1_shared_bole_quote_115.py`.

## Observed

The registry miss exits with tag 2. Both tags 1 and 2 in the request
take the loop at 0x2c629f0. Each trial starts with the original inputs.
The cap result in RBX at 0x2c632e2 precedes the scale. R10 at 0x2c639c5
is the quantity after scaling. A refused trial advances through the
unscaled integer, 0.99 and 0.90, each applied to a freshly capped base.
With cash at u64::MAX minus 95, a 100 supply tried 100, 99 and 90. The
third attempt moved 90. With an insolvent reserve, 1 could retry at 0
and finish with tag 2. This differs from the single explicit attempt
at 0x2bb52a0.

At 0x2c62e37 the comparison uses the **floor** of the requested shares.
Only when this is below the holding does 0x2c62e6a add the remainder
bit for the residual balance calculation. With index 100000000000001,
100 shares, request 100 and minimum 20, the floor is 99 and the ceiling
is 100. Testing the ceiling for full coverage gave 100 in the original
Rust trial (initial-failure.log). The node caps to 80. It burns 79 shares
at 0x2bbf970 and returns 21 shares with carried value 22 from 109.
Conversely a request of 199 at index 100000000000000 against 100 shares
reaches the update as 199 and returns 100 at output +0xf0.

The projection interprets the two sides as borrow and supply, and the
three balance fields as cash, realized fees and pending fees. It accepts
an already rounded minimum and a resolved reserve. At equal clocks the
0x36a0237 path still transfers pending fees. The caller checks the
absolute change of cash plus realized fees and checks the request bound.

## Replay

Run from the repository root.

```sh
q=research/work-items/RE-001-i3914-bole-quote-115
python3 -B "$q/verify.py"
cargo +1.95.0 test --locked --offline --manifest-path src/l1-shared/Cargo.toml
python3 tools/run_tests.py tests --only tests/test_l1_shared_bole_quote_115.py
```

The static interpreter follows the node's map lookups, price conversion,
128-bit division, clone and entry helpers, equity, reserve update, minimum,
direction and equal-time accrual. Only allocation of the single 40-byte
position row, deallocation, memcpy and the overflow notification are
modeled. The interpreter checks input preservation and clone ownership.
No node process or chain access. Metadata uses equal decimal counts. The
other side has unit index. Trials include deliberately inconsistent totals,
saturation, zero index and missing registry. The raw vectors contain
384 returns (325 applied, 24 no-op, 35 refused), cap and quantity traces,
pre-update equity call counts and alert counts. The final tuple records
movement, user shares, carried value, total shares and the three balances.
Rust compares the first cap, tag and returned tuple. Only the interpreter
records the intermediate calls and alerts. Eight isolated byte changes
must each affect a returned result. See offline.log for counts and versions.

## Full-function probe remains partial

The earlier RE-004-i3908-bole-quote-2c62820 probe also compared the
ceiling before testing full coverage. To reproduce comparison.log, apply
the change to a disposable copy in a fresh work directory.

```sh
base=research/work-items/RE-004-i3908-bole-quote-2c62820
d=$(mktemp -d work/quote.XXXXXX)
mkdir "$d/try1"
cp -a "$base/harness" "$d/try1/harness"
patch -d "$d/try1/harness" -p1 < "$q/repayment.patch"
CARGO_TARGET_DIR="$PWD/$d/build" CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps' \
  cargo +1.95.0 build -j 4 --manifest-path "$d/try1/harness/Cargo.toml" \
  --release --target x86_64-unknown-linux-gnu --offline --locked
python3 -B "$base/compare.py" --deps "$d/build/x86_64-unknown-linux-gnu/release/deps"
```

The probe is 8286 bytes against 8258. The frame is 0x5e8 against 0x9c8.
The earlier comparator abstracts registers, stack offsets, RIP displacements
and transfers for diagnostics. It leaves 72 rebuilt call relocations versus
76 target calls. Neither that alignment nor the Rust replay establishes
byte identity. Borrow, withdrawal, elapsed-time accrual, other container
layouts, diagnostic side effects, helper identity, unwind and whole-ELF
closure remain outside this result. No window, ownership or gate change.

## Second quote at 0x55e16d0

The second FDE is [0x55e16d0, 0x55e3762) in the same image. Run
`python3 -B "$q/paired.py"` to compare the two frames. For all 384
deposit requests under both mode bytes, the traces, outputs and visit
order agree after pairing seven helper roles. On success this includes
all 248 result bytes and the cloned 40-byte position row in the same
synthetic address space. Unused bytes start with the interpreter's
fill pattern. Byte equality on these fixtures cannot identify padding.
The helper pairs and counts in paired.log are specific to this path.
In particular 0x2517c30 and 0x4fd5510 occur inside the two one-row
clones. Other clone branches are outside this comparison.

At 0x2c64039 R8 is zero. At 0x55e2f2e it points to the record built
at 0x55e2aa1. The record holds the metadata pointer and three bytes,
(3, 2, 0) or (2, 0, 0) in input mode order. The last byte reaches
the user-cap check via 0x5a0b48a. The paired interpreter checks this
argument, the amount, shares and operation flags on all 782 updates
per side. Two mutations change the policy record and two change the
returned projection via retry scaling.

For the second diagnostic build, start from the first patched copy
above. The extra patch supplies the policy record to the opaque callee.
Point the existing comparator at the second FDE in a scratch copy.

```sh
patch -d "$d/try1/harness" -p1 < "$q/policy.patch"
CARGO_TARGET_DIR="$PWD/$d/build" CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps' \
  cargo +1.95.0 build -j 4 --manifest-path "$d/try1/harness/Cargo.toml" \
  --release --target x86_64-unknown-linux-gnu --offline --locked
sed 's/0x2c62820/0x55e16d0/g;s/0x2c64862/0x55e3762/g;s/^ROOT = .*/ROOT = Path.cwd()/' \
  "$base/compare.py" > "$d/second.py"
python3 -B "$d/second.py" --deps "$d/build/x86_64-unknown-linux-gnu/release/deps"
```

The second probe in second.log spans 8570 bytes against 8338, frame
0x608 against 0x9d8. Both probe builds use the earlier harness's opaque
helpers. The paired replay compares the two target functions directly.
It does not establish either full Rust probe's identity.

## Nested settlement at 0x2bb7270

The FDE [0x2bb7270, 0x2bb9893) has an independent optional quantity
at request +0/+8 and a separate operation and request bound at +0x10/+0x18.
The wrapper at 0x2762570 copies both pairs at 0x276258b, 0x276258e,
0x276267b and 0x276268f before calling at 0x27626a6. The simulation
reserve map adds one level of indirection here. The outermost two
overrides are empty in the fixtures.

* Without the optional quantity, the registered cases match the first
  quote's limits, retries, initial equity counts, alerts and projections
  in both modes. With no reserve, the inner function returns tag 3,
  code 12. The portfolio entry checks the registry first and returns 2.
* A supplied quantity branches from 0x2bb7489 to 0x2bb8040 on the
  first pass. There is no initial price conversion or cap computation.
  At 0x2bb7df8 the quantity tag ends the loop even on refusal. Reserve
  updates and minimum checks still run for nonzero deposits. Setting
  the supplied quantity to the request bound changed 53 of 384 projected
  results relative to the portfolio quote.
* The check at 0x2bb8ddb uses the amount **after** the reserve update.
  An increase beyond the bound gives code 8. On success the extra bytes
  include the input address at +0xf0, movement at +0x108 and inflow
  at +0x110. These differ from the shorter portfolio return layout.

Run `python3 -B "$q/settlement.py"` and the Rust test above.
[settlement.txt](settlement.txt) indexes the first file's cases from zero.
Each uses the calculated path and distinct supplied quantities from zero,
the bound and its saturating successor. Both modes give the same 1514
records. The Rust test compares every tag, refusal byte and seven-value
success projection. The three controls in [settlement.log](settlement.log)
change retry termination, the bound comparison and the refusal byte.
The log includes hashes for the extended Rust implementation and test,
superseding only the earlier source hashes in offline.log.

The two selector pairs come from the [caller study](../RE-001-i3914-bole-levels-115/).
Deposit tags and optional amounts here are direct synthetic inputs.
The observed two-leg caller passes withdraw and borrow. No claim is
made that the caller supplies every tested combination. Access checks
and the balance check after return to the wrapper are outside this
replay. The Rust projection omits address and direction fields, inactive
bytes and alert side effects. No byte window is claimed.

## One-token borrowing and withdrawal

The additional question is how the limits change when the user requests
the maximum borrow or withdrawal. [outflow.py](outflow.py) exercises the
two portfolio entries and the nested settlement function without an
override amount. It follows the actual account functions at 0x2bbd0b0,
0x5493c30 and 0x2bbbba0, the value conversion through 0x434f790, and
the utilization bound at 0x36a0fe0. The first two call 0x369ff10 to
check the ratio after the update. The third performs that check inline.

For one position and equal decimal counts, a price of 5000000 with
500 supplied shares and 100 borrowed shares, unit indexes and 50% LTV
gives a concrete distinction. With room in the reserve the two modes
allow 150 and 275 more borrowing, or 300 and 366 withdrawal. An absent
LTV permits an unweighted withdrawal. A present zero with positive
debt can reach division by zero and refuse the quote. The operation
flags differ in both outflows, so 0x2bbf970 rounds shares up. For a
final withdrawal the amount becomes the value of the holding rounded
down. The state check after a trial can still refuse it.

[The vectors](outflow.txt) cover 504 requests per entry, including
both modes, utilization enabled and disabled, fractional indexes,
around the LTV threshold, cash and share limits and zero holdings.
All three agree on the traces listed and the returned projection.
The portfolio pair also agrees on the reserve-update arguments, full
successful return and cloned row. The nested frame checks the address
and outflow bit. The Rust comparison checks 304 applied results, 161
no-ops and 39 refusals. The first word for success is the reserve's
LTV option tag. It can be 0 or 1. Three independent changes to the
limits and weight threshold change projected outputs.

Run `python3 -B "$q/outflow.py"` and the crate test above.
[outflow.log](outflow.log) contains the new source hashes and run.
The projection in SingleTokenAccount is restricted to one token, equal
decimal counts, a supplied reserve and equal timestamps. Portfolio-wide
aggregation, interest over elapsed time and the enclosing exchange
check remain open. The selected margin is sufficient for these two
modes. No general account classifier or identity credit follows.

## In-place outflows at 0x55defd0

[inline.py](inline.py) interprets the 9978-byte FDE ending at 0x55e16ca
with six captured pointers and operation 0 or 3. It compares each of
the 504 one-token cases to the result and reserve update arguments of
0x2c62820. Both mode bytes are direct fixtures. The [caller study](../RE-001-i3914-bole-levels-115/)
limits what can be inferred about their use. The in-place variant calls
0x5493080 for valuation and passes the policy record to 0x5a0b300.

There are four runs per case. The override container has capacity one,
either empty or holding the token. In the latter run the backing reserve
has zero cash while the override retains the fixture balance. The user
at capture +0x20 either owns a one-position allocation or starts with
word 0x8000000000000001 and a pointer to a separate user. The latter
path reads through the pointer at 0x55df00e and skips the old allocation
release at 0x55e144b. The original borrowed user stays unchanged.

On success 0x55e155e..0x55e1595 writes the 56-byte user into the capture's
destination. The call to 0x4dd2ca0 at 0x55e15ab inserts or replaces the
184-byte keyed reserve. The harness follows that call and both insertion
helpers, 0x57eb7c0 and 0x5816410. It checks the full row, container
header, user and 40-byte cloned position, and the moved amount returned
in RAX. The base reserve stays unchanged. No-op and refused results
return zero with unchanged destinations and no retained clone. The
allocation hooks check release of the old position only on owned success.

Run `python3 -B "$q/inline.py"` and the same Rust test. [inline.log](inline.log)
records 1216 commits, 644 no-ops and 156 refusals. Twelve further
disabled or blocked calls bypass all tracked helpers. Changing the
access branch, the user store or the returned register independently
breaks the comparison. The Rust method simulates the state changes for
an already selected reserve and account. Container allocation, tree
storage, inflow checks, elapsed time and multiple positions remain
outside that implementation. This replay gives no byte identity credit.

## Two calls sharing a temporary account and reserves

[sequence.py](sequence.py) drives 0x55defd0 from its actual parent
[0x55ded30, 0x55defc5). The [assets comparison](../RE-010-node115-wei-pair-closure-sum/)
already covers the parent body. This replay tests behavior inside both
invocations of the closure and their interaction. There is no change
to component ownership. The capture is the same for op 3 at 0x55dedca
and op 0 at 0x55dedd9. The caller begins with a borrowed account and an
empty override. The reserve lookup now goes through both levels of the
override chain. Growth of the temporary container follows 0x4561220,
0x43bc4b0 and 0x43bd550 down to the allocation hook.

The [outputs](sequence.txt) index [outflow.txt](outflow.txt) from zero.
The original operation column selects the side with the fixture index,
caps and carried balance. Every sequence then tries withdrawal followed
by borrowing. RAX returns the withdrawal, RDX the sum. At index 168
the standalone borrow is 137. After a withdrawal of 156 the second
operation borrows just 1, yielding (156, 157). Of 504 trials, 34 move
both amounts, 342 only withdraw and 128 move neither. All inputs stay
unchanged and every temporary allocation is released. The overflow
branch at 0x55dee78 saturates by inspection. None of these pairs reaches
it. The disabled, blocked and missing-token controls return two zeros.
Changing the operation order, addition or second return register breaks
the comparison.

Run `python3 -B "$q/sequence.py"` and the same crate test for
[sequence.log](sequence.log). The Rust projection takes the resolved
reserve by value. The two modes, one-position and equal-time limits
of the in-place trial still apply.

## Compiled caller and in-place closure

[composed.patch](composed.patch) extends the second diagnostic build.
The question is whether the closure with the two override levels, the
mode-dependent policy, the operation guard and the actual trial loop
can be compiled in the caller's context and reproduce both calls.
The build uses a borrowed account, a temporary reserve map and two
calls to one closure. The earlier assets probe used a stand-in for this
body. The names, padding and opaque helper signatures are hypotheses.

From the repository root use an empty directory at this depth so the
harness's relative paths resolve.

```sh
q=research/work-items/RE-001-i3914-bole-quote-115
base=research/work-items/RE-004-i3908-bole-quote-2c62820
d=work/quote-rebuild/clean
mkdir -p "$d"
cp -a "$base/harness" "$d/"
for delta in repayment policy composed; do
  patch -d "$d/harness" -p1 < "$q/$delta.patch"
done
CARGO_TARGET_DIR="$PWD/work/composed-build" CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps' \
  cargo +1.95.0 build -j 4 --manifest-path "$d/harness/Cargo.toml" \
  --release --target x86_64-unknown-linux-gnu --offline --locked
python3 -B "$q/composed.py" --deps work/composed-build/x86_64-unknown-linux-gnu/release/deps
```

[composed.py](composed.py) checks both compiler bodies, relocations,
literal bytes and operation-table destinations against [the saved
records](composed.json). Omit --deps to replay those records alone.
With --deps it also compares the caller's frame and exception sites.
[The clean build](composed.log) agrees with the first extraction.
The caller matches all bytes outside twelve compiler-specified
four-byte fields, and both call relocations name the rebuilt closure.
The caller retains the existing assets registration.

The interpreter places the caller and closure at 0x18000000 and
0x18010000. It resolves the two direct calls to that closure, computes
the signed operation offsets from the object's four table relocations
and uses the compiler's floating point constants. DIRECT and GOT bind
the exercised external roles to the same #115 helpers and hooks as the
target replay. This tests the reconstructed bodies with target callees.
It gives no independent identity proof for those callees. The 34
unresolved fields, including source locations and cleanup paths, point
to unmapped addresses. No comparison of opaque pointer identity is
intended. Neither the captured ELF nor the probe is executed natively.

Across 504 pairs both runs agree on the two return registers, 1008
intermediate account and reserve snapshots, 410 reserve updates, 786
allocations, alert counts and the order of 75646 tracked helper visits
including closure entry. The blocked, disabled and absent cases agree.
Routing withdrawal through the supply arm breaks the blocked case.
An unresolved first closure call stops interpretation.

The closure measures 9903 bytes against 9978. Its stack allocation is
0x648 against 0xb88 and it has 40 exception sites against 33. The
compiler dispatches to relative offsets 0x9c and 0xaa where the target
uses 0x9b and 0x91. The arm grouping agrees but the table at 0x927af8
remains unmatched. No closure or data registration follows. Multi-token
and tree paths, elapsed time, inflow checks and cleanup on unwind remain
outside the replay.

## Outflow settlement and refusal order at 0x2bb7270

[requested.py](requested.py) replays 504 accounts from outflow.txt
with a computed maximum and ten explicit quantities each. These explicit
requests are synthetic. Each invokes exactly one attempt without the
initial conversion. In [requested.txt](requested.txt) the first column
is the zero-based input index. N is tag 2, R followed by a number is tag
3 with the error byte at +8, and a success is the option tag followed
by the same seven output words as outflow.txt.

[The Rust comparison](requested.log) covers all 5544 results. In addition
to the deposit errors, the outflow projection distinguishes post-update
health (1), insufficient cash (2) and utilization (4). In case 47, a
borrow of 109 succeeds and uses all the cash. A request for 500 fails
with 2 at 0x2bbfc53. Asking for 1001 exceeds the user cap and gives 3
before the cash subtraction. In case 65, borrowing 500 fails utilization
at 0x2bb94d2 before the account check. Borrowing one instead fails the
account check at 0x2bb9559 before the minimum. Three byte substitutions
independently alter the returned codes. A missing reserve gives 12 even
when the quantity is zero. The Rust scope still requires one token, no
decimal difference and no change of reserve timestamp.

[nested.py](nested.py) additionally follows both legs of 0x2c622f0
through 0x2c62590 and 0x2762570 to the settlement entry. It checks the
absence of an explicit override and the operation and policy on entry.
Both outputs, both intermediate states and the trace in sequence.py
agree with 0x55ded30 in all 504 cases. The helper comparison pairs the
corresponding roles in ROLES, excluding the separate wrapper and
settlement entries and the 195 calls to 0x369ff10 whose calculation is
inline at 0x2bb9280. [The wrapper results](nested.log) include 410
successes, 520 no-ops and 78 refusals. Denial returns 10 before entering
settlement. A missing token returns 12 from settlement. Both collapse
to zero at the caller. Controls mutate the forwarded selector and the
denial code. The latter changes the wrapper result while leaving the
two returned amounts unchanged.

Run `python3 -B "$q/requested.py"`, `python3 -B "$q/nested.py"` and
the crate comparison above. The nested caller always receives a user.
The null-user lookup, other selector pairs and the inflow check remain
unverified here. No ownership or comparison window changes.

## Compiled nested settlement at 0x2bb7270

[leg.patch](leg.patch) continues from the composed harness. It replaces
the two-call parent with the nested settlement body and uses the earlier
flag-based update signature. In a fresh copy follow the composed build
commands with `d=work/quote-rebuild/leg-clean`, the patch list
`repayment policy composed leg` and target directory `work/leg-build`.
Use the following comparison in place of composed.py.

```sh
python3 -B "$q/leg.py" --deps work/leg-build/x86_64-unknown-linux-gnu/release/deps
```

[leg.py](leg.py) checks [the object records](leg.json) on rebuild and
replays them without --deps. The 0x60-byte input is inferred from the
loads and the writer at 0x276264c. The selected fields are the optional
amount, operation, two pointers, token, time, address and two selectors.
The probe uses the same isolated code and constant addresses as the
closure comparison. It resolves the helper roles to this variant,
including valuation at 0x2bbbba0 and the zero flag at 0x2bbf970.
Twenty-one fields remain unresolved and cannot be called or read
through. This comparison uses the pinned helpers for both sides.

[The clean rebuild](leg.log) matches 3028 deposit and 5544 outflow
cases on status, code, projected state, initialized fields of successful
results, the cloned position, alert count and tracked helper order.
It also matches 4536 synthetic outflow trials, crossing three utilization
selectors, four level selectors and maximum, one and 100 units on 126
accounts. These are direct inputs to settlement. The observed caller
only supplies the two pairs in the earlier study.

On the computed outflow path the six branches through 0x60920c share
four destinations. Level 0 at 0x2bb8e9d rejects borrowing and allows
withdrawal to start from the full holding. Level 1 reaches 0x2bb7bcc
and refuses with 12. Levels 2 and 3 use the relaxed and ordinary sums.
Utilization selectors 0 and 2 choose 95% and 90% when enabled. Selector
1 skips that bound at 0x2bb757d and 0x2bb92a6. Supplying the quantity
bypasses the maximum calculation. Post-update checks still apply.
Redirecting compiled table entry 3 to 1 turns a withdrawal of 300
into refusal 12.

**Raw difference.** All 5828 successes differ at reserve +0xac..+0xaf.
The target loads +0xa8 as a dword at 0x2bb8a1c and +0xa0 as a qword at
0x2bb8a29. It leaves the next four bytes untouched in the stack copy.
With stack fills 0xa5 and 0xc3 those bytes follow the fill. The rebuild
copies the input bytes instead, including the 0x12345678 control.
The field comparison excludes these four inferred padding bytes and
the gap +0x104..+0x107 after the address. It compares +0..+0xab,
+0xb0..+0x103 and +0x108..+0x110, all inclusive. For failed or empty
results only the active tag and any error byte are defined.

The rebuilt body is 10906 bytes against 9763, with stack allocation
0x648 against 0x868 and 38 exception sites against 30. The six
compiler table relocations target the same four arms with different
offsets. No text or data window is registered. Unwind cleanup, larger
accounts and elapsed time remain open.

## Standalone retry callers and discarded updates

[dual.py](dual.py) compares the two standalone Rust objects described above
with the corresponding node FDEs. Both are rebuilt from the earlier
RE-004 harness, first with the floor check, then with the policy argument
as well. The saved [flag](quote-2c62820.json) and [policy](quote-55e16d0.json)
records include raw text, literal bytes and relocation fields. Each includes
the compiled 187-byte drop routine for Applied. The interpreter places the
quote at 0x18010000 and its drop at 0x18000000. It never executes the
captured ELF. The binding of the five registry searches to 0x4556410
includes the initial membership check. The other two deque searches use
the override and user-position bindings for the respective node caller.
Valuation targets are 0x2bbd0b0 and 0x5493c30. Update arguments are checked
at 0x2bbf970 and 0x5a0b300, including the flag or policy. Both Rust objects
still have 23 unresolved fields each, including cold cleanup paths.
The probe stops on an attempted call through an unresolved field.

[Offline replay](dual.log) uses 768 deposits and 504 outflows per object.
The result tags, moved amounts, saturation counts, update arguments, and
71,813 visits to shared helper entries agree per comparison. Each compiled
caller also enters its own drop routine 40 times. Only these entries are
removed when comparing helper visits. The 954 successes per build agree
on 244 of 248 output bytes and all 40 cloned bytes. Four bytes at +0xac
behave as in the nested settlement experiment. Changing stack fill and
input independently confirms the node leaves stack fill there while the
rebuild copies the input. The exclusion is confined to those bytes.
No cap or scale register values are compared across compiler layouts.

Changing either floating-point retry factor in each compiled body turns a
successful 90-unit result into a result without a transfer. Returning
immediately from the compiled drop leaves an allocation live on the next
attempt. Both controls are checked on copies in memory. An exploratory
build that forced map lookup inlining had different sizes and required
a separate UserBole drop binding. The comparisons here use the original
inlining choices. The bodies still differ in size, stack and exception
handling. The flag build has 40 call sites in the exception table and
the policy build has 36, against 30 for each node FDE. These are partial
behavioral comparisons with real node helpers, without new window credit.

Run from the root with Rust 1.95.0 and the same Python dependencies.
Omit both dependency directories and the build steps for stored replay.

```sh
q=research/work-items/RE-001-i3914-bole-quote-115
base=research/work-items/RE-004-i3908-bole-quote-2c62820
d=$(mktemp -d work/quote.XXXXXX)
for variant in flag policy; do
  mkdir "$d/$variant"
  h="$d/$variant/harness"
  cp -a "$base/harness" "$h"
  patch -d "$h" -p1 < "$q/repayment.patch"
  if [ "$variant" = policy ]; then patch -d "$h" -p1 < "$q/policy.patch"; fi
  CARGO_TARGET_DIR="$PWD/$d/$variant/build" CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps' \
    cargo +1.95.0 build -j 4 --manifest-path "$h/Cargo.toml" \
    --release --target x86_64-unknown-linux-gnu --offline --locked
done
deps=build/x86_64-unknown-linux-gnu/release/deps
python3 -B "$q/dual.py" --deps "$d/flag/$deps" "$d/policy/$deps"
```

## Portfolio outflows and the strict position limit

RE-001 #3914, baseline 0568940ceac, same Linux x86-64 #115 digest.
Do the other tokens cover the debt if the active supply loses its
collateral weight? The one-token cases could only answer this when debt
was zero. [The new replay](portfolio.py) supplies two or three sorted
positions to both quote callers and the nested settlement. The 40-byte
rows and their 184-byte keyed reserves have distinct tokens. All three
bodies run in the offline interpreter with the existing allocator, copy
and alert models. The clone size and free size must now be 80 or 120.
The check covers the input, every untouched leg, the complete returned
clone, and the returned reserve. The two standalone quotes must agree
on the reserve and clone, quantities and alerts. The settlement comparison
uses tag, movement, updated shares and carried amount, reserve total,
cash and both fee words. Refusals retain the nested error byte.

In 0x2bbd0b0, 0x2bbd5f6 adds debt before 0x2bbd604 compares the key
with the optional exclusion. The branch at 0x2bbd616 skips the weight
calculation. Other collateral is still counted. For a standard withdrawal
of a position with 500 supply, 100 debt, both LTVs at 50% and both
prices 5,000,000, the second holding changes the maximum as follows.

| Other supply | Maximum | Explicit 500 |
| ---: | ---: | --- |
| 0 | 300 | unhealthy |
| 199 | 480 | unhealthy |
| 200 | 500 | accepted |

At 199 the remaining active supply would be below 20, so the minimum
binds. At 200 the entire debt is covered and the leg may close. Inverting
the equality test at 0x2bbd60d, 0x549418d or 0x2bbc1ba turns the first
row's computed withdrawal into a refusal.

An additional boundary appeared with large unweighted balances. The
conversion through 0x434f790 tests the high half and then compares the
rounded quotient with 0x28f5c28f5c28f5c at 0x434f832..0x434f844. The
low half must be strictly below u64::MAX / 100. This applies to plain
supply even without LTV and before weighting. At half price (50 here),
twice that limit minus one rounds to the limit for debt and one below
for supply. Changing setb to setbe at 0x434f83f admits the equal supply
in all three callers. The earlier single-token Rust returned a u64
without this bound and skipped unweighted supply valuation.

[Stored rows](portfolio.txt) have the active token first. Its index
applies to the changed side only, the opposite index is 10^14. Other
tokens use their recorded index on both sides. [Results](portfolio.log)
cover 476 pairs of quotes and 2,380 nested settlements including four
explicit amounts per input. There were 1,069 successes, 88 empty
results, and 915 health, 175 generic and 133 minimum refusals.
The Rust method settle_portfolio_same_time uses resolved token and
reserve pairs, rounds each token separately and combines the selected
weighted values with saturating addition. See also the
[summary arithmetic](../RE-004-bole-summary-115/) and
[class-zero cutoff](../RE-001-i3914-bole-retries-115/limit.log).
No aggregate saturation occurs here. No claim covers mismatched
decimals, other clocks, lookup failure, allocator failure, original
source layout or complete instruction identity. No window or gate added.

Replayed on Linux x86-64 with Python 3.14.10 and Rust 1.95.0.

```sh
python3 -B -m unittest discover -s tests -p test_l1_shared_bole_quote_115.py -k portfolio
CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test --offline --locked \
  --manifest-path src/l1-shared/Cargo.toml --target-dir "$(mktemp -d work/portfolio.XXXXXXXX)" -j3
```

## Mixed token units in capped outflows

RE-001 #3914, node #115 as pinned above, base c8530e9c5ab.
The [decimal replay](decimals.py) replaces the equal-decimal assumption
for the three outflow paths in [portfolio.py](portfolio.py). The harness
populates metadata at offsets 0x48 and 0x49 within each 344-byte token
row. The active index is 17 and one or two other tokens follow. Both
quote callers and the nested settlement use the original division
routine through 0x64dfaf8. The reserve clock stays fixed.

* 0x434f7b0 subtracts size decimals from wei decimals. Bits 0 through
  4 of the gap select powers of ten. With factor F equal to ten raised
  to that gap, the denominator at 0x434f7de is the **wide** product
  100 times F. Supply rounds down and debt rounds up. The strict value
  bound still applies after rounding.
* 0x4217e81 reads the same pair. At 0x4217e97 the input times F is
  divided by the price. The free value uses the 10^15 clamp followed
  by multiplication by 100 and rounds down. The minimum uses 10^8 and
  rounds up. A nonzero high word after rounding means no u64 result.
* Reversed decimals and gaps 20, 32 and 255 reach the panic slot at
  0x434f8ee and 0x4217f78 with l1/src/spot_meta.rs:1206:57.
  TokenPosition::new returns None at that boundary. The replay stops
  before panic handling. No claim covers validity under token admission.

The [rows](decimals.txt) include a withdrawal with price 50000003,
decimals 2 and 21, supply 500 and debt 100. The minimum exceeds u64.
The maximum and explicit 499 fail with byte 12. Explicit 500 closes the
position successfully and moves 500. Eagerly rejecting the conversion
would reject this full close. The Rust path now checks the minimum for
an explicit amount only when the resulting balance is nonzero.

The [log](decimals.log) covers 292 pairs of maximum quotes and 1,460
settlements with 715 successes, 53 empty results and refusals 1, 7 and
12. Patching either subtraction to use offset 0x49 twice changes a
179-unit borrow in all three callers. It becomes a health refusal
without the valuation factor, or 17 without the inverse factor.
The unscaled API uses F equal to one. All earlier single-token and
portfolio fixtures remain unchanged. No byte window, general pricing
rule, changed-clock result or progress gate follows.

```sh
p=research/work-items/RE-001-i3914-bole-quote-115
python3 -B "$p/decimals.py"
python3 -B -m unittest discover -s tests -p test_l1_shared_bole_quote_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/l1-shared/Cargo.toml \
  --target-dir "$(mktemp -d work/decimals.XXXXXXXX)" -j3
```

## Elapsed time on capped operations

On Linux x86-64 node #115 the calls at 0x2c6435b, 0x55e325b, 0x2bb8d86
and 0x55e0f68 use GOT slot 0x64e7828 for the 1,709-byte interest helper
at 0x36a0200. The two standalone quotes and the in-place caller take
12 clock bytes from state +0x60. The settlement takes them from request
+0x38. The fee rate comes from the registry at +0x20. The trial already
contains the position change. Accrual precedes the final balance and
request checks.

[clock.py](clock.py) compares the four sites using the existing #115
interpreter, copy, allocation and alert models. It records the first
172 bytes of the changed reserve, the target clock and the fee argument
at each helper entry for comparison in memory. The last four reserve
bytes are outside this check. The 1,926 [settlements](clock.txt)
include 326 computed amounts also checked on both standalone callers.
All 160 computed outflows also run through the in-place closure.
The calls cover both modes, all four operations, equal and backwards
clocks, a nanosecond, a millisecond, the Julian year boundary and
intervals on either side. Large rates and near-overflow balances are
arithmetic controls. Changing the fee displacement to +0x28 in all
four caller images changes the published result of every operation.

The settlement produced 1,282 changes, 320 no-ops and 324 refusals.
Of 1,449 interest calls, three groups of three exercise retries. With
150 debt shares, 1,000 total, cash u64::MAX minus 95, a quarter fee
rate and a year of interest, repayment succeeds on the third attempt
at 90, leaving 60 user shares and 910 total. All attempts start at the
original clock. In 161 cases settlement refuses after calling interest.
The clock and updated reserve are published only on success.

[The paired replay](preview-clock.txt) follows 0x55ded30 through both
calls to 0x55defd0 on 20 more inputs. At an LTV one unit below half
and supply index one unit over scale, withdrawal returns 297. With the
starting clock borrowing returns 1. After one millisecond the second
operation returns 0. A zero-rate curve preserves the 1 and the second
operation receives the advanced clock. One millisecond beyond a Julian
year both operations receive the old clock.

The Rust settlement and preview methods accept the interest operation
as a callback, as in the uncapped retry. The [exchange integration
test](../../../src/exchange/tests/bole_retry_accrual_115.rs) uses
ReserveRecord::accrue_interest for each trial. It compares error codes,
amounts, active holdings, cash, fees, indices, accrual counts and clocks.
These timed cases concern one-token reserves. Other portfolio clocks,
unwind and the differing caller bodies remain open. No new byte window
or gate credit.

```sh
p=research/work-items/RE-001-i3914-bole-quote-115
python3 -B "$p/clock.py"
python3 -B -m unittest discover -s tests -p test_l1_shared_bole_quote_115.py
cargo +1.95.0 test --manifest-path src/l1-shared/Cargo.toml --offline --locked
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --offline --locked --test bole_retry_accrual_115 --test backstop_withdrawal
```
