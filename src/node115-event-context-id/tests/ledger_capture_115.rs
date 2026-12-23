#[path = "../ledger_capture.rs"]
mod ledger_capture;
use ledger_capture::{capture, Capture, Entry, Outcome};

#[test]
fn sample_order_and_append_boundaries() {
    let mut rows = Vec::new();
    let mut context = [0; 108];
    context[96..].fill(0xa1);
    let clocks = std::cell::Cell::new(0);
    let mut sample = || {
        clocks.set(clocks.get() + 1);
        [0xbb; 12]
    };
    let mut tokens = [[0; 344]; 2];
    tokens[1][73] = 2;
    let mut expected = Vec::new();
    for i in 0..129u64 {
        let mut data = [0; 74];
        let offset = if i % 3 == 0 { 16 } else { 0 };
        data[offset..offset + 8].copy_from_slice(&(100 * i).to_le_bytes());
        data[offset + 8] = 1;
        data[32..52].fill(i as u8);
        let input = match i % 3 {
            0 => Capture::First(data[..53].try_into().unwrap()),
            1 => Capture::Second(&data),
            _ => Capture::Third(data[..54].try_into().unwrap()),
        };
        let fill = !(i as u8);
        let before = (rows.as_ptr(), rows.capacity());
        assert_eq!(
            capture(None, input, &context, &[], &mut sample, fill),
            Outcome::Disabled
        );
        assert_eq!(clocks.get(), 2 * i);
        assert_eq!(
            capture(
                Some(&mut rows),
                input,
                &context,
                &tokens[..1],
                &mut sample,
                fill
            ),
            Outcome::MissingToken(1)
        );
        assert_eq!(clocks.get(), 2 * i + 1);
        assert_eq!((rows.as_ptr(), rows.capacity()), before);
        assert_eq!(rows.len(), i as usize);
        assert_eq!(
            capture(Some(&mut rows), input, &context, &tokens, &mut sample, fill),
            Outcome::Sent
        );
        let cap = if i as usize == before.1 {
            (before.1 * 2).max(4)
        } else {
            before.1
        };
        assert_eq!(rows.capacity(), cap);
        let mut bytes = [fill; 248];
        bytes[..8].copy_from_slice(&((1 << 63) | (i % 3)).to_le_bytes());
        bytes[8..16].copy_from_slice(&(i as f64).to_le_bytes());
        bytes[16..36].fill(i as u8);
        match i % 3 {
            1 => bytes[36..57].fill(0),
            2 => bytes[36] = 0,
            _ => {}
        }
        bytes[200..232].fill(0);
        bytes[232..244].fill(0xa1);
        expected.push(bytes);
        assert!(rows
            .iter()
            .map(|e: &Entry| e.0)
            .eq(expected.iter().copied()));
    }
    assert_eq!(clocks.get(), 258);
}

#[test]
fn clock_failure_precedes_mutation() {
    let mut rows = vec![Entry([7; 248])];
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        capture(
            Some(&mut rows),
            Capture::First(&[0; 53]),
            &[0; 108],
            &[[0; 344]],
            || panic!("sample"),
            0,
        );
    }));
    assert!(result.is_err());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, [7; 248]);
}
