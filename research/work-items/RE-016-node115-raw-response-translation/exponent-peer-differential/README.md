# RE-011 #3922 Exponent failures inside forwarded error data

evm-rpc, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6acd93c763590bf60342b7fc2989efab37b9a330. MIT comparison probe.
No production source change. This checks the composition of the response
collector, existing position helper and public finish_forward_body.

## Reproduce

Run from the root with Linux x86-64, Rust 1.95, Python 3.12.3, Capstone
5.0.7 and GNU readelf. Requires the sibling exponent-diagnostics packet
and cached Wave 13 crates. Only rebuilt Rust runs.

    d=research/work-items/RE-016-node115-raw-response-translation/exponent-peer-differential
    bash "$d/replay.sh" > work/peer-diff.log
    cmp work/peer-diff.log "$d/offline.log"

The temporary Cargo harness uses the existing Wave 13 lock as seed
because a new offline resolution rejects the yanked serde version.
The reduced lock hash is checked before both locked runs. Reference
serde_json 1.0.154 with raw_value retains its MIT/Apache-2.0 terms.
See RE-002-node115-rmp-serde-json-monomorph-census/licenses.json.
The existing unused read_aws_name_fallback import warns on stderr.

## Evidence

The previously linked dependency windows in RE-002-node115-json-numeric-link
and RE-002-node115-json-numeric-aliases-link cover the numeric subroutines.
This does not assume the entire vendored JSON parser matches upstream.
See response-significand for overlong input routing and response-forward-poll
for the decode failure sentinel and message selector.

offline.log adds focused ELF VA instructions to the replayed diagnostic
helper evidence. The normal calls at 0x16ffd34 and 0x16ffe81 reach
0x1700420. Fractional overflow at 0x5c524b5 calls 0x5c515f0. Each
stores the consumed exponent marker, optional sign and then the first
available byte at reader +40 before rejecting a nondigit. EOF takes tag
5 without that last advance. Finite scaling overflow takes tag 14.
Both exponent overflow slots reach 0x5c525c0. Its positive exponent,
nonzero significand error calls 0x5c52670 with 14 at 0x5c5264a.
The diagnostic location uses the consumed prefix in all these cases.
The outer poll at 0x174ab57 translates a bad reply to tag 2, category
7 and -32000 without peer data. The Rust comparison checks this full
response independently of checking the internal cursor.

## Results and limitations

Before this check the scalar probes stopped at tag and cursor. Here a
nested error.data array drives both public and internal Rust paths.
Four significands cross the short, fractional, long integer and dropped
fractional digit paths. Inputs vary line breaks, UTF-8 widths, exponent
signs, missing digits, ASCII nondigits, scaling limits and i32 overflow.

Per profile, 6208 comparisons passed including 48 EOF, 5728 invalid
numbers, 200 out-of-range numbers and 232 accepted peer errors. All
5976 error locations agree with the reference. A one-byte lag disagrees
5976 times and a peek disagrees in all 5928 non-EOF cases. Valid data
is compared byte for byte after reserialization. No discrepancy required
a production edit. These are synthetic differential tests against a
licensed reference with static target anchors. No target execution,
new compiled window, gate or claim about transport, CPU dispatch,
runtime logging or other vendor changes. Next trace the outer non-object
diagnostic at 0x17006b0 through its expected-type formatter.
