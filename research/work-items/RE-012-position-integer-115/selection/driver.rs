use selection::{select, View};
fn main() {
    let mut rows = vec![[0u8; 96]; 10000];
    for (i, row) in rows.iter_mut().enumerate() {
        row[32..40].copy_from_slice(&(!((i as u64) * 13)).to_le_bytes());
    }
    let first = [[0x11u8; 96]];
    let groups = [&first[..], &rows[..], &rows[..0]];
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let grouped = fields.next().unwrap() == "1";
        let asset = fields.next().unwrap().parse().unwrap();
        let size = fields.next().unwrap().parse().unwrap();
        let tag = fields.next().unwrap().parse().unwrap();
        let view = if grouped {
            View::Grouped {
                groups: &groups,
                tag_zero_word: -19,
            }
        } else {
            View::Direct(&rows)
        };
        match select(view, asset, size, tag) {
            Ok(s) => println!(
                "{} {} {} {} {} {:?}",
                s.size, s.tag, s.group, s.index, s.mark, s.scan_word
            ),
            Err(e) => println!("{e:?}"),
        }
    }
}
