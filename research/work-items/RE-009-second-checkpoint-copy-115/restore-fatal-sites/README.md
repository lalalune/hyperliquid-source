# RE-009 #3910 storage | Preserve fatal restore sites in Rust

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 718664aa7159ecc8a2cbce86c0a2c528bafbe9e4. Existing node115-db
manifest and lockfile, rustc 1.95.0, GNU binutils 2.42, Python 3.12.3.
Independent Rust and static ELF reads. No captured code executed.

## Evidence

Change types: non-ui

Proof of change: The old staged restore erased the origin of each error.
The same errno 13 now yields distinct locations for live and backup
callbacks through DbHome::replay_evm_checkpoint. Existing callers recover
the original IO error through into_io_error. RestoreFailure models the
fatal branch as data. Rust does not panic on the tested paths.

The preceding [dispatch comparison](../restore-unwrapping/README.md)
binds the four nonzero branches to the unwrap helper in the
0x44681e0..0x4468b62 FDE. All addresses are ELF VAs. check.py reads the
actual file, line and column from the relocated records and compares
them with both builds. The two live copy callbacks report 291:88.
Backup preparation and execution both report 302:106. The marker
publication error is discarded at 0x446852f. Blocking the sidecar
destination after that failure exhausts retries and reports 310:34,
with no subsequent height publication. A failed height publication
is likewise discarded at 0x446879f.

target.log shows initial directory creation failure at 0x44682d8
passing through 0x1500b90 and a separate unwrap at 286:44. The shared
prepare_first_copy_with_mode API combines home creation and source
checks. PrepareLive therefore leaves the location unresolved, avoiding
classification by error text. The binary's error Debug body, unwind and
post-crash recovery remain open.

The initial live preparation used the standalone argument cache. Reads
at 0x446827f, 0x4468546 and 0x44687b4 all address 0x64f01d8. The DbHome
path now supplies OwnedDbDir::initialize_build_mode to the existing copy
helper. results.log follows the debug test's actual linked call through
the callback thunk to the directory BUILD_MODE static. Absolute linked
addresses may vary. Standalone public copy preparation remains separate.

## Reproduce

From repository root with the locked dependencies available offline run

```sh
p=research/work-items/RE-009-second-checkpoint-copy-115
d=$p/restore-fatal-sites
mkdir -p work
bash "$p/restore-unwrapping/replay.sh"
bash "$d/target.sh"
python3 -B "$d/check.py"
python3 -B "$d/mutations.py"
bash "$p/source-rejection/checks.sh"
```

Runtime logs: target.log, results.log, mutations.log and checks.log.
before.log records the missing API with the new test alone applied on
the base and the debug test command from results.log. The existing
checks use synthetic temporary trees including local cp and mv.
Mutations run in an isolated crate copy. No new dependencies, byte
masks, window registrations or milestone changes. The linked cache
edge is a semantic check only. Next split the two early failure paths
at the shared copy preparation boundary when that dependency is in scope.

Test results: 65 focused tests per profile passed, including the new
fatal-site test. All six new mutations compiled and caused assertion
failures. Earlier controls rejected 26 ELF and 16 Rust mutants.
The six existing source manifests were rechecked after replay, resolving
src/ paths from root and packet files locally. The initial global
make verify run stopped in verify_packets on an unrelated digest mismatch
for ../../../src/exchange/src/perp_trade_limits.rs. Global verification
and catalogue consistency are left to the combined-tree run.
