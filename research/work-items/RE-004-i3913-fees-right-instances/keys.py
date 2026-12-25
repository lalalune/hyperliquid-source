"""Two committed harnesses with placeholder keys, given the keys of the node's FeeTracker: keys.py SOURCE OUT."""
import sys
from pathlib import Path
KEYS = {
    "exchange_locus_wave6.rs": [
        ('st.field_ref_ser("123456789012", &s.f000)?;', "fee_schedule"),
        ('st.field_ser_ref("1234567890123456", &s.f158)?;', "unrewarded_users"),
        ('st.field_ser_ref("12345678901", &s.f0b0)?;', "user_states"),
        ('st.field_ref_ser("123456789012345", &s.f0f8)?;', "referrer_states"),
        ('st.field_ref_ser("a234567890123456", &s.f118)?;', "code_to_referrer"),
        ('ser_key_u64(st.se, "1234567890123456789012", s.u170)?;', "referral_bucket_millis"),
        ('ser_key_u64(st.se, "1234567890123456789012345", s.u180)?;', "total_spot_fees_collected"),
        ('ser_key_u32(st.se, "123456789012345", s.u188)?;', "trials_disabled")],
    "lib.rs": [
        ('mk_multi_const!(HU64K20, U64K20, "u64_key_len_20_aaaaa");', "total_fees_collected"),
        ('mk_multi_const!(HU64K25, U64K25, "u64_key_len_25_aaaaaaaaaa");', "total_spot_fees_collected")]}
source, out = map(Path, sys.argv[1:])
text = source.read_text()
if source.name == "exchange_locus_wave6.rs":
    head, sub10, tail = text.partition("pub fn ser_sub10_679(")
    sub10, end, rest = tail.partition("\n}\n")
    parts = [head + "pub fn ser_sub10_679(", sub10, end + rest]
else:
    parts = ["", text, ""]
for line, key in KEYS[source.name]:
    assert parts[1].count(line) == 1, line
    old = line.split('"')[1]
    assert len(old) == len(key), key
    parts[1] = parts[1].replace(line, line.replace(old, key))
out.write_text("".join(parts))
