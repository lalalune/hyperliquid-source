// MIT. Compare both RocksDB size encodings with each complete native vector.
use node115_db::{block_reader::OfflineBlockReader, rocks_db::BlockHandle};
use std::io::{Read, stdin};

fn word(input: &mut impl Read) -> u32 {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes).unwrap();
    u32::from_le_bytes(bytes)
}

fn footer(version: &str) -> Vec<u8> {
    let row = include_str!("expected.txt")
        .lines()
        .find(|s| s.starts_with(&format!("sst {version} 4 ")))
        .unwrap();
    let field = row.split_whitespace().nth(4).unwrap();
    (0..field.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&field[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    let mut input = stdin().lock();
    let footers = [footer("0"), footer("5")];
    let (mut cases, mut bytes) = (0, 0);
    loop {
        let tag = word(&mut input);
        if tag == 0 {
            break;
        }
        assert!(matches!(tag, 4 | 5));
        let size = word(&mut input);
        let mut block = vec![0; word(&mut input) as usize];
        let mut expected = vec![0; size as usize];
        input.read_exact(&mut block).unwrap();
        input.read_exact(&mut expected).unwrap();
        let mut current = Vec::new();
        let mut n = size;
        while n > 127 {
            current.push((n & 127) as u8 | 128);
            n >>= 7;
        }
        current.push(n as u8);
        for (mut raw, trailer) in [u64::from(size).to_le_bytes().to_vec(), current]
            .into_iter()
            .zip(&footers)
        {
            raw.extend(&block);
            let handle = BlockHandle {
                offset: 0,
                size: raw.len() as u64,
            };
            raw.extend([tag as u8, 0, 0, 0, 0]);
            raw.extend(trailer);
            let result = OfflineBlockReader::new(&raw)
                .read_block_contents(handle, expected.len())
                .unwrap();
            assert_eq!(result.unverified_contents.as_ref(), expected);
            cases += 1;
            bytes += expected.len();
        }
    }
    assert_eq!(cases, 4680);
    println!("PASS {cases} blocks, {bytes} decoded bytes");
}
