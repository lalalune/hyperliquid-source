//! Rows interpreted from node #115 0x1686bd0 (RE-001-node115-even-leaf-emulation).

use node115_newline_requests::write_lines;

#[repr(align(8))]
struct Aligned([u8; 64]);

#[test]
fn requests_status_and_flag_match_target_rows() {
    let mut checked = 0;
    for row in include_str!("target_emulation.tsv").lines().skip(1) {
        let field: Vec<&str> = row.split('\t').collect();
        let text = field[0].trim_matches('-');
        let align: usize = field[1].parse().unwrap();
        let mut storage = Aligned([0xee; 64]);
        let input = &mut storage.0[align..align + text.len() / 2];
        for (at, byte) in input.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).unwrap();
        }
        let input = &*input;
        // call:status:flag edit, applied to one callback request
        let action: Vec<&str> = field[3].split(':').collect();

        let mut flag: u8 = field[2].parse().unwrap();
        let mut events = Vec::new();
        let status = write_lines(input, &mut flag, |flag, piece| {
            let call = events.len().to_string();
            let offset = (piece.as_ptr() as usize).wrapping_sub(input.as_ptr() as usize);
            events.push(if offset < input.len() {
                format!("{offset}:{}@{flag}", piece.len())
            } else {
                assert_eq!(piece, b"    ");
                format!("i@{flag}")
            });
            if action[0] != call {
                return 0;
            }
            if action[2] != "-" {
                *flag = action[2].parse().unwrap();
            }
            action[1].parse().unwrap()
        });
        assert_eq!(status.to_string(), field[4], "{row}");
        assert_eq!(flag.to_string(), field[5], "{row}");
        assert_eq!(events.join(" "), field[6].trim_matches('-'), "{row}");
        checked += 1;
    }
    assert_eq!(checked, 3717);
}
