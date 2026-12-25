#[path = "../native_string.rs"]
mod native_string;

use native_string::StringPlan;
use node115_twap_action_wire::Error;

#[test]
fn prefix_wrap_preserves_copy_count() {
    let limit = 1u64 << 32;
    let last = StringPlan::native(limit - 1);
    assert_eq!(last.checked_header().unwrap(), &[0xdb, 255, 255, 255, 255]);
    for (low, expected) in [
        (0, &[0xa0][..]),
        (31, &[0xbf]),
        (32, &[0xd9, 32]),
        (256, &[0xda, 1, 0]),
        (65536, &[0xdb, 0, 1, 0, 0]),
    ] {
        let plan = StringPlan::native(limit + low);
        assert_eq!(plan.payload_len(), limit + low);
        assert_eq!(plan.header(), expected);
        assert_eq!(plan.checked_header(), Err(Error::StringTooLong));
    }
}
