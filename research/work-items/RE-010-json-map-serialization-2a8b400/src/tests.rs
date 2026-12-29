use super::{
    fixtures::{exchange, serializer, trace},
    target::serialize,
    *,
};
use std::mem::{offset_of, size_of};
use std::panic::{catch_unwind, AssertUnwindSafe};

const KEYS: [&str; 17] = [
    "ctx", "cls", "scl", "ftr", "ust", "chn", "pdl", "uaR", "blp", "qus", "ctr", "uac", "vlt",
    "hcm", "pmu", "msc", "aux",
];
const OFFSETS: [usize; 17] = [
    0, 0x7c0, 0x80, 0x7d8, 0x968, 0xb9a, 0xb98, 0x9f8, 0x670, 0xb78, 0xa78, 0x9b0, 0xa18, 0xb99,
    0xb90, 0xa38, 0xb9b,
];

fn expected() -> String {
    let fields = KEYS.map(|k| format!("\"{k}\": 0"));
    format!("{{{}}}", fields.join(","))
}

#[test]
fn serializer_map_and_result_layout() {
    assert_eq!(size_of::<Serializer>(), 40);
    assert_eq!(offset_of!(Serializer, out), 0);
    assert_eq!(offset_of!(Serializer, indent), 8);
    assert_eq!(offset_of!(Serializer, depth), 24);
    assert_eq!(offset_of!(Serializer, has_value), 32);
    assert_eq!(size_of::<Map>(), 16);
    assert_eq!(offset_of!(Map, tag), 0);
    assert_eq!(offset_of!(Map, state), 1);
    assert_eq!(offset_of!(Map, ser), 8);
    assert_eq!(size_of::<Code>(), 24);
    assert_eq!(size_of::<Location>(), 24);
    assert_eq!(size_of::<Status>(), 8);
}

#[test]
fn exchange_projections() {
    macro_rules! offsets {
        ($($name:ident),*) => { [$(offset_of!(Exchange, $name)),*] };
    }
    assert_eq!(
        offsets!(
            ctx, cls, scl, ftr, ust, chn, pdl, ua_r, blp, qus, ctr, uac, vlt, hcm, pmu, msc, aux
        ),
        OFFSETS
    );
    assert_eq!(size_of::<Exchange>(), 0xba0);
}

#[test]
fn all_field_addresses_and_order() {
    let mut out = Vec::new();
    let x = exchange();
    let base = std::ptr::from_ref(&x) as usize;
    serialize(&x, &mut serializer(&mut out)).unwrap();
    trace(|t| {
        let expected = KEYS
            .into_iter()
            .zip(OFFSETS)
            .map(|(k, offset)| (k.to_owned(), base + offset))
            .collect::<Vec<_>>();
        assert_eq!(t.values, expected);
    });
}

#[test]
fn preallocated_success_returns_ok_and_finishes_once() {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"prefix");
    let initial = out.capacity();
    let mut s = serializer(&mut out);
    let status = serialize(&exchange(), &mut s);
    assert_eq!(status, Ok(()));
    assert_eq!(s.depth, 0);
    assert!(s.has_value);
    assert_eq!(s.out.capacity(), initial);
    assert_eq!(s.out.as_slice(), format!("prefix{}", expected()).as_bytes());
    trace(|t| assert_eq!((t.finished, t.syntax_calls), (1, 0)));
}

#[test]
fn entry_resets_value_and_first_key_state_at_nested_depth() {
    let mut out = Vec::new();
    let mut s = serializer(&mut out);
    s.depth = 8;
    serialize(&exchange(), &mut s).unwrap();
    assert_eq!(s.depth, 8);
    trace(|t| {
        assert_eq!(
            t.keys,
            [
                ("ctx".into(), 1, false, 9),
                ("cls".into(), 2, true, 9),
                ("scl".into(), 2, true, 9),
                ("ftr".into(), 2, true, 9),
            ]
        )
    });
}

#[test]
fn grow_for_opening_brace_preserves_full_buffer() {
    for n in [0, 8, 64] {
        let mut out = vec![b'x'; n];
        assert_eq!(out.capacity(), n);
        serialize(&exchange(), &mut serializer(&mut out)).unwrap();
        assert!(out.capacity() > n);
        assert_eq!(&out[..n], vec![b'x'; n]);
        assert_eq!(&out[n..], expected().as_bytes());
    }
}

fn separators(spare: usize) {
    // Fixture keys occupy five bytes, with one comma between adjacent fields.
    for (i, offset) in [6, 15, 24, 33].into_iter().enumerate() {
        let cap = offset + spare;
        let mut out = Vec::with_capacity(cap);
        serialize(&exchange(), &mut serializer(&mut out)).unwrap();
        trace(|t| {
            assert_eq!(t.before_separator[i], (offset, cap));
            let (len, after) = t.after_separator[i];
            assert_eq!(len, offset + 2);
            assert_eq!(after > cap, spare < 2);
        });
        assert_eq!(out, expected().as_bytes());
    }
}

#[test]
fn each_separator_grows_a_full_buffer() {
    separators(0);
}

#[test]
fn each_separator_grows_with_one_byte_left() {
    separators(1);
}

#[test]
fn each_separator_fits_two_remaining_bytes() {
    separators(2);
}

#[test]
fn every_writer_error_short_circuits_and_preserves_its_code() {
    for i in 0..KEYS.len() {
        let mut out = Vec::new();
        let mut s = serializer(&mut out);
        trace(|t| t.fail = Some(i));
        let error = serialize(&exchange(), &mut s).unwrap_err();
        assert_eq!(error.get(), 100 + i);
        assert_eq!(s.depth, 1);
        assert_eq!(s.has_value, i != 0);
        assert!(s.out.ends_with(format!("\"{}\": ", KEYS[i]).as_bytes()));
        trace(|t| {
            assert_eq!(t.values.len(), i + 1);
            assert!(t
                .values
                .iter()
                .map(|v| v.0.as_str())
                .eq(KEYS[..=i].iter().copied()));
            assert_eq!(t.keys.len(), (i + 1).min(4));
            assert_eq!((t.finished, t.syntax_calls), (0, 0));
        });
    }
}

#[test]
fn bad_tag_after_each_key_panics_before_separator() {
    for i in 0..4 {
        let mut out = Vec::new();
        let mut s = serializer(&mut out);
        trace(|t| t.invalid_key = Some(i));
        let panic = catch_unwind(AssertUnwindSafe(|| serialize(&exchange(), &mut s))).unwrap_err();
        assert_eq!(
            panic.downcast_ref::<String>().unwrap(),
            "internal error: entered unreachable code"
        );
        assert!(s.out.ends_with(format!("\"{}\"", KEYS[i]).as_bytes()));
        trace(|t| assert_eq!((t.keys.len(), t.values.len(), t.finished), (i + 1, i, 0)));
    }
}

#[test]
fn nonzero_tag_after_chn_returns_syntax_error_before_pdl() {
    for tag in [1, 2, 255] {
        let mut out = Vec::new();
        let mut s = serializer(&mut out);
        trace(|t| t.change_tag = Some(tag));
        assert_eq!(serialize(&exchange(), &mut s).unwrap_err().get(), 0xcafe);
        assert!(s.out.ends_with(br#""chn": 0"#));
        trace(|t| assert_eq!((t.values.len(), t.syntax_calls, t.finished), (6, 1, 0)));
    }
}

#[test]
fn chn_error_precedes_tag_check() {
    let mut out = Vec::new();
    let mut s = serializer(&mut out);
    trace(|t| {
        t.fail = Some(5);
        t.change_tag = Some(1);
    });
    assert_eq!(serialize(&exchange(), &mut s).unwrap_err().get(), 105);
    trace(|t| assert_eq!((t.syntax_calls, t.finished), (0, 0)));
}

#[test]
fn depth_overflow_leaves_output_and_flags_untouched() {
    let mut out = b"prefix".to_vec();
    let mut s = serializer(&mut out);
    s.depth = usize::MAX;
    let panic = catch_unwind(AssertUnwindSafe(|| serialize(&exchange(), &mut s))).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"depth overflow"));
    assert_eq!(s.depth, usize::MAX);
    assert!(s.has_value);
    assert_eq!(s.out, b"prefix");
    trace(|t| assert!(t.keys.is_empty() && t.values.is_empty() && t.finished == 0));
}

#[test]
fn largest_valid_depth_reaches_the_writer() {
    let mut out = Vec::new();
    let mut s = serializer(&mut out);
    s.depth = usize::MAX - 1;
    serialize(&exchange(), &mut s).unwrap();
    trace(|t| assert_eq!(t.keys[0].3, usize::MAX));
    assert_eq!(s.depth, usize::MAX - 1);
}
