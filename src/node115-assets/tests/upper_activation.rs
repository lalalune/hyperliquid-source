//! Only the two #115 upper-address layouts in the sealed RE-001 corpus.
use node115_assets::perp_admission::{CompactActivation, ExtendedActivation};
use std::mem::offset_of;

#[test]
fn activation_layouts() {
    assert_eq!(offset_of!(CompactActivation, base), 0x10);
    assert_eq!(offset_of!(CompactActivation, counter), 0x28);
    assert_eq!(offset_of!(CompactActivation, current), 0x60);
    assert_eq!(offset_of!(CompactActivation, minimum), 0x4228);
    assert_eq!(offset_of!(CompactActivation, required), 0x4294);
    assert_eq!(offset_of!(ExtendedActivation, minimum), 0x4d98);
    assert_eq!(offset_of!(ExtendedActivation, required), 0x4e04);
}

#[test]
fn sealed_activation_cases() {
    let inputs =
        include_str!("../../../research/work-items/RE-001-mixed-tuple-threshold-115/inputs.jsonl");
    let outputs = include_str!(
        "../../../research/work-items/RE-001-mixed-tuple-threshold-115/expected.jsonl"
    );
    assert_eq!(inputs.lines().count(), outputs.lines().count());
    let mut counts = [0; 2];
    for (row, (input, output)) in inputs.lines().zip(outputs.lines()).enumerate() {
        if input.starts_with("[1,") {
            continue;
        }
        let values: Vec<u64> = input[1..input.len() - 1]
            .split(',')
            .map(|v| v.parse().unwrap())
            .collect();
        let [layout, a, b, c, d, e, f, counter, base, minimum] = values[..] else {
            panic!("bad row {row}")
        };
        let word = |v| u32::try_from(v).unwrap();
        let current = (word(a) as i32, word(b), word(c));
        let required = (word(d) as i32, word(e), word(f));
        let status = match layout {
            0 => CompactActivation::new(current, required, counter, minimum, base).status(),
            2 => ExtendedActivation::new(current, required, counter, minimum, base).status(),
            _ => panic!("unknown layout"),
        };
        counts[layout as usize / 2] += 1;
        assert_eq!(status, output.parse::<u8>().unwrap(), "row {row}");
    }
    assert_eq!(counts, [5949, 5949]);
}
