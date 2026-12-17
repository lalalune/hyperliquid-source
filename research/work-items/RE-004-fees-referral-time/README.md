# RE-004 #3913 · Referral history timestamp at 0x5197c10

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline ea35af179f0cb414cf807f0c11b51748e16600aa.
The [exchange packet](../RE-010-node115-exchange-state-serializers/) left
the one-field record's parent unresolved. Both writers are already registered
in exchange-p01.json. [Wave 4](../RE-004-node115-fee-owner-corrections-4/)
now attributes them to fees. This study independently checks both chains
and adds the unwind, helper and fixture comparisons. No new registration, ownership transfer or gate change.

## Evidence

Change types: non-ui

Test results: two builds reproduce one 278-byte FDE with 262 raw-equal
bytes. The other copy is checked independently against the same object.
Every byte agrees after five field bindings. The comparator rejects
278 single-bit corruptions. One Rust test checks ten fixture encodings.

Proof of change: [Object extract](bodies.bin), [full target, call sites,
relocations and unwind records](census.json).

Runtime logs: [Offline comparison](offline.log) and [fixture log](tests.log).
Only independent Rust tests execute.

### Observations

The two chains in offline.log use decoded E8 instructions. Each destination
has only the printed incoming caller in the direct-call scan. The second
chain starts with the key at 0x5febd6 loaded at 0x28b7e27. At both
0x28b7e45 and 0x5679a11 the serializer passes r15+0xf8, the referrer map
offset in the registration and assignment routines. The first chain starts with the key referrer_states at ELF VA
0x9290f0, loaded at 0x56799f3. The call at 0x5679a1e reaches 0x4da9070.
Through 0x5279c20 the parent at 0x51981a0 loads key s at 0x519834b
and calls 0x52bba60 at 0x5198452. That routine calls 0x5197c10 at
0x52bbe20. The FDE at 0xf5a9f0 covers [0x5197c10,0x5197d26).
The writer counts zero fields for three dwords (0xf6401a, 0, 0),
one otherwise. Serializer +0xb selects a map or array header. The
nonempty named form writes t from 0x91e568, then both forms reach
0x5307510. The zero-field form skips both key and value.

### Reconstruction and controls

[build.sh](build.sh) extends temporary copies of the
[fee writer harness](../RE-004-node115-fee-day-parent-owned-rmp/harness)
with [timed.rs](timed.rs). It retains chrono 0.4.38, serde 1.0.229,
rmp-serde 1.3.0 and the original Cargo.lock and profiles. Rust 1.95.0
release, ThinLTO, opt-level 3, overflow checks on. The tracker
monomorphization uses a borrowed Vec writer. Its owned counterpart is
343 bytes. A generic default test on the Time newtype recovers the
two-stage equality check. Comparing directly with UNIX_EPOCH in the
initial experiment gave 277 bytes. [checks.rs](checks.rs) exercises the
epoch, adjacent second and nanosecond, previous second and following day
in named and compact forms. The date interpretation and string encoding
are inferences from the chrono build and helper signature.

Four PLT32 fields at +71/+113/+160/+197 bind to 0x57ce100, 0x57ceba0,
0x57cf860 and 0x5307510. PC32 at +147 binds to the identical literal t.
All widths are four bytes with addend -4. The target destinations are
observations. The 24-byte CIE is equal. The 72-byte FDE matches outside
the CIE and initial PC references at +4 and +8. No vtable site observed.
Twin 0x2766d10 has different callees and receives no credit. The borrowed
variant 0x3c1f260 passes the Time newtype to an out-of-line serializer and
is covered by [the two writer specializations](../RE-004-fees-time-writers/).

The actual tracker symbol for collect_str leads to a 337-byte helper.
It agrees at 294 raw bytes, and at all bytes after binding 11 four-byte
PC32, PLT32 or GOTPCREL references with addend -4. The NaiveDate and
NaiveTime formatting calls correspond to slots 0x64e1158 and 0x64e1160.
The call through [rax+0x20] at 0x5307586, formatting vtable, error data
and helper unwind rows remain open. The helper calls the same write_str
symbol as the key writer. That function is 1,266 versus 1,201 bytes, and
both container headers are 670 versus 735. These are uncredited helper
comparisons. Payload identity, whole-image placement and the fees denominator
remain open. Next compare the borrowed writer headers at 0x57ce100 and 0x57ceba0.

## Reproduce

From the root on Linux x86-64, Python 3.12 with pyelftools 0.33, start
with a fresh work/referral-time. The root manifest supplies the lockfile
for the tests. The standalone ftypes manifest cannot resolve the yanked
serde version offline without it.

```sh
p=research/work-items/RE-004-fees-referral-time
bash "$p/build.sh"
python3 "$p/census.py" >work/referral-time/compare.log
diff -u "$p/offline.log" work/referral-time/compare.log
bash "$p/test.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write to census.py to regenerate census.json and bodies.bin.
