# Which count reaches zero before the flag changes?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The decrement at +88 in the pointed-to object gates a
byte compare-exchange at +40. Its failure calls through
0x64e01f8 with 1000000000 in edx and returns to the same
flag store at +80. The call to 0x5963c70 receives +16
and +40. Both the ordinary and unwind paths release the
count at offset zero through the saved pointer.

The model assumes exclusive flag access while the lock
is held. The middle wait argument is unspecified and
the helper contracts remain open. An atomic flag store
built with the address calculation after the store.
A protected byte reproduces the observed order. Check
the helper for the corresponding unlock operation.

Run python3 research/work-items/RE-001-i3929-notification-count-guard/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 109/128 raw, 104/104 fixed, 6 placements
and 128 mutations. No captured code runs.
