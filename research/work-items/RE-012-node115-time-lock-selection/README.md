# RE-012 — Which indices initialize the two time-lock alerters?

Component `node-runtime`. The code under study runs inside Linux x86-64
node #115. Sole input `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `043140db1f03cf49f10d462436a5f385ad28abb3`.
Addresses below are hexadecimal ELF VAs with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: [time_lock.rs](../../../src/node-runtime/src/time_lock.rs)
reads the override, creates the two directories when needed, initializes
the two counters independently and supplies the worker name and captured
values to the scheduler. [The runtime](../../../src/node-runtime/src/lib.rs)
exports the module. [The staging constant](../../../src/node-runtime/src/firewall.rs)
now includes the full suffix used by the first worker request.
[The tests](../../../src/node-runtime/tests/time_lock.rs) cover non-UTF-8
filenames, dangling and directory symlinks, decimal and whitespace
boundaries, independent failure and retry, and formatter padding.

Test results and runtime logs: [validation.txt](validation.txt) includes
the offline builds and fixture runs, earlier lockfile failure and successful
retry, repository checks and remaining unrelated full-suite failures.
No captured program execution, user runtime files, networking, chain
actions or hosted CI. Only the new Rust driver accesses temporary fixtures.

## What the node reads

The earlier [collector proof](../RE-001-node115-time-lock-files/)
establishes a last-element read but leaves the provider open. Here,
15623e0 is reached through 64e1208 with a non-directory path set,
a base directory and the five bytes at 93ae93. The supplied set
comes from 15021d0. Its enumeration at 153f900 calls 150bad0.
A failed individual entry or failed UTF-8 conversion is skipped.
A metadata failure sets the directory flag to zero. 1540a40
drops entries whose flag is one. The corresponding wrapper uses
15b59e0 to build the path set. File contents have no part in this
directory scan.

1. 1562454 formats the directory with a trailing slash. 1532810
   consumes paths through 153c970. At 15685ae and 15685d0 the prefix
   and suffix must agree. 156863e through 15686fa retain unsigned
   decimal values, allowing a leading plus and rejecting overflow.
2. 15625c4 through 15625ee insert in ascending unsigned order for
   two to twenty values. At twenty-one the call uses 64e10b0 to
   15504d0. 15331c0 and 1532490 format the numbers back into paths
   through 440ec7, using 1689420. Different spellings of the same
   number yield repeated canonical names. This agrees with the
   [base implementation](../../../src/node115-base/src/numeric_paths.rs).
3. 5961a30 requests the final component via 5cab560 and 5c8e790.
   The canonical paths take tag 9 and the successful UTF-8 branch
   at 16815e0. The numeric collector preserves that order. For
   this provider the last accepted item at 5a69fef is the numeric
   maximum. Inputs with no accepted name reach 5a6a4c9, with the
   diagnostic at 93ae98. Failed enumeration or an empty result
   initializes the first counter to zero.
4. The second 5a69c10 directory check precedes the independent
   `/active` read via 64e09d8. At 1502320 the reader applies
   150caf0 to trim Unicode whitespace. The unsigned parse at
   5a6a21c accepts the full u64 range. Failed reads and bad
   decimals warn and produce zero. Either counter can be larger.

## Startup and handoff

* 2aebe8a and 2cb74aa invoke 5a69e60 through 64e7420. 64e0918
  resolves to the static configuration at 64f06c0. Templates
  435d62 and 44f615 use its +18 cham directory. The override file
  is `hyperliquid_data/spawn_visor_time_lock_alerter`. 50dad90 checks
  the path and handles this extensionless file through 5258670.
  525f900 reads a JSON boolean and 52586f0 checks trailing JSON
  whitespace. With a missing file or decode error the caller uses
  chain tag 3 and requires the byte at the second argument to differ
  from 2. Its wider startup type remains unresolved.
* When enabled, target zero precedes target one. 5a69c10 selects
  93ad97 or 93ada6 and requests recursive directory creation on a
  failed directory probe. A failure still returns the formatted path
  after the warning. The second probe retries independently.
* The stores at 5a6a43b through 5a6a449 place last index, active
  index, chain and target at +0, +8, +10 and +11. The task descriptor
  at 64b87e0 has size 18, alignment 8 and entry 5a35f50. 5a35fbc
  through 5a35fd8 select 31 or 51 bytes respectively from 93add8
  and 93adf7. These reads include `_FOR_USE`. The previous exported
  string stopped after `NOT_READY`.

## Reproduction and byte comparison

Use two fresh relative output paths from the repository root. The
[build script](build.sh) reuses the peer comparison's locked graph
and retains ThinLTO objects from the actual [driver](driver.rs).

```sh
p=research/work-items/RE-012-node115-time-lock-selection
bash "$p/build.sh" build82
bash "$p/build.sh" build83
python3 -B "$p/verify.py" work/runtime-gossip-115/build{82,83}
```

[Cases](cases.tsv) have chain, startup byte, override bytes, then
directory entries and active bytes for each target. File contents
are hex. A dash means absent. An exclamation mark denotes a file
at the directory path. f, l and d indicate file, dangling link
and directory. [Static results](target.tsv) and [Rust results](rust.tsv)
record resulting directory flags, warning class and target (D creation,
L local selection, A active read), worker order, names, full index
vectors and both captured counters. All 602 cases agree, with 448
two-worker launches. [Verification](verify.py) also distinguishes 29
single-byte changes to reached instructions.

[The byte comparison](bodies.py) uses the full symbol sections of
both builds and the target's exact unwind extents. [Records](records.json)
include each relocation, binding, byte difference, target bytes,
file locations and visited instruction counts. [Rebuilt bytes](rebuilt.hex)
are concatenated in record order. The warning formatter at 582a0a0
has ten references across the node's directory, initialization and worker
bodies. It dispatches to 5a2e340 and uses a bounded writer with three
checked method slots. Its 120 bytes have 103 raw equal bytes and 100
of 100 non-relocation bytes equal. The only masks cover four-byte PC32
fields at 26, 38, 45, 103 and GOTPCREL at 61. Each one-bit edit in
each byte is rejected by the comparison or its destination check.
The 54-byte inner Debug and 50-byte Display bodies also qualify.
Both already have registry entries. Only the 120-byte specialization
is added to [the registry](../../byte-windows.json), with the corresponding
[census](../../../tests/test_first_party_byte_census_115.py) and
[catalogue](../../../tests/test_node115_catalogue.py) counts regenerated
or adjusted. An earlier write_str version returned the right unpadded
names but had a 51-byte body. The final implementation uses the observed
formatter padding call.

## Limits

[The evaluator](replay.py) supplies filesystem outcomes, the initial
UTF-8 path set, initialized configuration, allocation, byte operations,
error objects, the string sink, logging and task launch. Filesystem
behavior is checked separately by the real fixture runs. Warning
categories and targets are compared, with operating system error text
and logger output outside the comparison. These tests use an explicit
absolute cham directory. The callback represents the scheduling boundary.
The ensuing long-running monitor, request transport, signature checks,
clock behavior and process-level integration remain outside this packet.
No full-component or whole-ELF gate changes.
