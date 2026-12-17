# RE-010 #3919 exchange residual selection across the physical ring end

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1da7eb1c5a8ec1d77a04345a32eeda3c850a93f0. MIT. From repository root

    p=research/work-items/RE-010-node115-exchange-funding/wrapped-residual
    bash "$p/run.sh" >work/pairs.log
    diff -u "$p/offline.log" work/pairs.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: payment-reset stopped at one completed record. This
comparison follows two competing payments from overwritten rates through
both serial settlements, correction, vector disposal and sample reset.
After validating the moved map at ELF VA 0x4205370, pairs.py replaces
the earlier single-record assertion with checks on the returned pair.
The five-slot position and size deques both start at slot four. The
0x3cd25c0 key, position pointer at 0x4203e80 and size pointer at
0x4206ff2 connect selection to the two physical slots. Rust drives
distribute_to and CompactFundingLedger on a split VecDeque.

At 0x4205be5 through 0x4205bf1 the unsigned comparison skips replacement
on equality. Sizes 2 and 2 yield payments 250 and 500 yet correct asset
zero, including when isolated. Sizes 1 and 3 select asset one. With
2 and -1 the payments cancel, neither size total changes and no user is
touched. The second settlement flips the first margin bit. These results
distinguish logical order, payment magnitude and absolute notional.

Runtime logs: offline.log records toolchain, hashes, FDEs, call slots,
instruction bytes and target outputs. Numeric lines give signed sizes,
mode bits, then twice the row, selected key (-1 absent), cross word,
touched count and two groups of asset, payment, size, rate bits, notional,
isolated word, three accumulators and absolute size total as u64.
Free denotes the checked 288-byte release and Rust drop. Ten sample lengths
follow. Insert lines repeat the parent map checks.

Test results: 24 streams, 48 settlements, 96 records compared in each
build. The tie mutation selects one and the correction guard mutation
skips one. Static instruction interpretation inherits payment-reset's
separate images and allocator, TLS, logging and copy contracts. No
captured execution, normalization, scheduling, whole-function identity,
registration or acceptance change. Next check interrupted secondary
leverage writes before the enclosing reset.
