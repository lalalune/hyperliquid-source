# RE-004 #3908 — batch interval recovery

Assets, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `685618a3599e6bc5697075423c606d9a3f9e34d3`. Independent MIT Rust
in src/node115-spot-scalar-conversions/src/lib.rs. Interval is an inferred
name. This resolves the missing output +0x50 in dual-divisor-consumer.

## Reproduce

Run `bash research/work-items/RE-004-node115-spot-amount-batch-handoff/rounded-interval/replay.sh`
from root. Only static ELF reads and independent local builds execute.
See offline.log for tool versions, source and lock hashes, ELF layout,
FDEs, raw bytes and output hashes. Edition 2024, default host linker.

## Evidence

ELF VAs (.text file offset VA minus 4096). Both FDEs decode completely.
The previous packet tracks producer +40 to RSI+32. In [0x2a80cb0,0x2a8113f)
0x2a80d07 saves this double via rsp+112. 0x2a80eb2 multiplies by 1000.
The indirect call uses slot 0x64e1890, unique RELATIVE addend 0x63efe40.
That helper ends at 0x63efeb1 exclusive. It adds the signed predecessor
of 0.5 then clears fractional bits according to the biased exponent.
0x2a80ee3 sends infinities and NaNs directly to the zero path. Finite
values clamp to [0,2^64]. The two signed truncations split at 2^63,
with values above the last binary64 below 2^64 selecting u64::MAX.

At 0x2a80ff7 let t = n >> 5. MUL and SHR compute floor(t*m/2^69).
Since 1875*m = 2^69 + 163 and 163*t < 2^69, the excess is strictly
less than 1/1875, too small to reach the next integer even at remainder
1874. Thus the store at 0x2a8104b is floor(n/60000) for every u64.

## Implementation and comparison

Change types: non-ui
Proof of change: before.log shows the missing field on base. The Rust
projection now maps 59.9995 to 1 and positive infinity to 0.
Test results: 42326/42326 per opt 0 and 3 against a bit-mask and
signed-conversion reference, including raw producer values near saturation,
half-step neighbors, random encodings and nonfinite inputs. Zeroing the bias
fails 5107 cases and decrementing the multiplier fails 5636. Prior replays
and three locked Cargo tests passed.
Runtime logs: offline.log and before.log.

## Results and limitations

Assumes default nearest-even and masked FP exceptions. Synthetic values
probe the consumer independently of producer reachability. No native
execution, compiled identity comparison, masks, registration or gate.
Metadata names, persistence and the alternate discriminator remain open.
Next trace how the alternate route handles the same scaled input.
