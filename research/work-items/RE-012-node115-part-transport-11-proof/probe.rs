use node115_http_header_block::{Group, Name, append_block};
use node115_http_header_writer::append;

fn main() {
    let name = Name::Builtin(38);
    let rows = [Group {
        name,
        values: &[b"", b"v"],
    }];
    let spell = [Group {
        name,
        values: &[b"hOST"],
    }];
    for count in 0..=1 {
        for title in [false, true] {
            let mut lines = [b'!'; 64];
            let mut block = lines;
            let n = append(&rows[..count], &spell, title, &mut lines, 1).unwrap();
            let m = append_block(&rows[..count], &spell, title, &mut block[..n + 2], 1).unwrap();
            for part in [&lines[..n], &block[..m]] {
                for byte in part {
                    print!("{byte:02x}");
                }
                println!();
            }
        }
    }
}
