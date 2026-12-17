use node115_snapshot_selectors::*;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let row: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let mut raw = [0; 27];
        for (slot, word) in raw.chunks_exact_mut(8).zip(&row[1..4]) {
            slot.copy_from_slice(&word.to_le_bytes());
        }
        raw[24..].copy_from_slice(&[row[4] as u8, row[5] as u8, row[6] as u8]);
        let d = dispatch(
            [WrapperKind::First, WrapperKind::Second][row[0] as usize],
            &raw,
            row[7],
            row[8],
        );
        print!("{:?} {}", d.outer.path, d.outer.normalized_mode);
        if let Some(w) = d.worker {
            print!(
                " {:?} {:?} {} {:?}",
                w.words, w.flags, w.callback_va, w.mode_context
            );
        }
        match d.next {
            NextStage::SpecialBuilder { offset, builder_va } => {
                println!(" special {offset} {builder_va}")
            }
            NextStage::Collection { offset } => println!(" all {offset}"),
            NextStage::Parse { parser_va } => println!(" parse {parser_va}"),
            NextStage::Limit {
                release,
                header,
                exit,
            } => println!(" limit {release:?} {header:?} {exit:?}"),
        }
    }
}
