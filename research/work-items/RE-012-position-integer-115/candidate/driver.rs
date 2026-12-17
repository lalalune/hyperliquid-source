use candidate::{candidate, Resolved};
use node115_risk_candidate_scan::Row;
use selection::{select, View};

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let v: Vec<i64> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [mode, size, mark, entry, divisor, decimals, helper_result, adjustment, kind] = v[..]
        else {
            panic!()
        };
        let mut marks = [[0u8; 96]];
        marks[0][32..40].copy_from_slice(&mark.to_le_bytes());
        let groups = [&marks[..]];
        let view = if mode < 0 {
            View::Direct(&marks)
        } else {
            View::Grouped {
                groups: &groups,
                tag_zero_word: -700000,
            }
        };
        let position = select(view, 0, size, mode as u32).unwrap();
        let row = Row {
            tag: 0,
            upper: 0,
            word_10: 100000,
            byte_18: 1,
            lower: 0,
        };
        let rows = match kind {
            0 => vec![],
            1 => vec![Row { tag: 2, ..row }, row],
            2 => vec![Row { word_10: -1, ..row }],
            3 => vec![row],
            4 => vec![
                Row {
                    tag: 1,
                    upper: 1,
                    word_10: 200000,
                    ..row
                },
                row,
            ],
            _ => panic!(),
        };
        match candidate(
            &position,
            entry as u64,
            divisor as u32,
            decimals as u8,
            Resolved {
                rows: &rows,
                helper_result,
                adjustment,
            },
        ) {
            Err(e) => println!("{e:?}"),
            Ok(c) => {
                let (tag, bits) = c.words();
                let branch = match c {
                    candidate::Candidate::Bypassed => "skip",
                    candidate::Candidate::Exhausted => "miss",
                    candidate::Candidate::Found(_) => "hit",
                };
                println!("{branch} {tag} {bits:?}");
            }
        }
    }
}
