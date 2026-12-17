# RE-006 #3915 · Base-token limits in spot order admission

Orderbook on Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 335720884e02ed3ca7f538e51b1e50d3b6f5ba5e.

## Evidence

Change types: non-ui

Proof of change: The earlier indexed path supplied capacity and amount.
Scaled::check_limited in src/node115-order-group-admission/src/conversion/consumer.rs
now joins the quote flag path to consumer/spot_limits.rs. Both supplied
methods and the flag callback panic in this driver. The static caller
starts at 0x55650b0. At 0x5af1d65 the spot state plus 0x510 and the
base token address enter 0x4dc0590. A miss returns null and yields
0x6a even with malformed scale metadata. A present zero is distinct.
The tree value array starts at +96 decimal with length at +186. The
deque helper at 0x57f47c0 returns a logical position. The caller loads
the selected qword before slot 0x64e4ed8 at 0x5af1d8d.

The amount helper 0x3c4b1a0 selects the same stride-344 base row used in
scaling. Byte +73 minus byte +72 must be in 0..19 inclusive. Borrow or
unrepresentable power takes the cold call at 0x3c4b261. The projection
reports InvalidDecimals there and stops. For a valid power, product
overflow clears the success tag, yielding 0x6b. The caller ignores the
low payload then. Otherwise the unsigned comparison accepts equality
with the capacity shifted right once. Capacity is an inferred role.
See offline.log for FDEs, relocation, hashes and visited instructions
with original VAs (text file offsets subtract 4096).

Test results: Run from the repository root with Python 3 and Capstone

    p=research/work-items/RE-010-node115-order-group-admission
    bash "$p/spot-limits/check.sh"
    bash "$p/spot-flags/check.sh"
    bash "$p/spot-trigger/check.sh"

Runtime logs: offline.log and regression.log. Rust 1.95.0 debug and
release passed 23 tests, 4060 new cases and 1080 plus 5544 prior cases
each. Formatting and Clippy passed. Of 4060, 480 stop for zero lots,
716 for absent capacity, 384 for bad scale and 1864 for 0x6b (640
overflows). 616 continue. Strict comparison, unscaled and wrapping
mutants change 312, 620 and 172 outputs. Both markets use wrapped
deque or tree leaf inputs. The 345-byte record comparison inherits
spot-flags, including heap hooks, zero padding of inactive fields,
fixed scratch and synthetic user, class and token answers. No active
output masks. Cold exits compare classification and prior events only.
No captured execution, standalone codegen claim or registration. The
existing foundation and assets registrations cover lookup and conversion.
No gate requested. Next replace the class callback at 0x5af1d16.
