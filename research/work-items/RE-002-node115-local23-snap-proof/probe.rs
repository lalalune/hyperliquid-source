// MIT. Only the local Rust implementation runs.
use node115_db::block_handle_codec::BlockHandle;
use node115_db::block_reader::OfflineBlockReader;
use node115_db::block_reader::block_contents::ContentsError;

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut data: Vec<u8> = line
            .split_whitespace()
            .map(|x| u8::from_str_radix(x, 16).unwrap())
            .collect();
        let size = data.len() as u64;
        let header =
            snap::raw::decompress_len(&data).map_or_else(|_| "err".to_string(), |x| x.to_string());
        data.extend([1, 0, 0, 0, 0]);
        let result =
            OfflineBlockReader::new(&data).read_block_contents(BlockHandle { offset: 0, size }, 1);
        let outcome = match result {
            Ok(x) if x.unverified_contents.as_ref() == b"A" => "A",
            Ok(x) if x.unverified_contents.is_empty() => "zero",
            Err(ContentsError::InvalidSnappy) => "invalid",
            Err(ContentsError::OutputLimit { .. }) => "limit",
            other => panic!("unexpected {other:?}"),
        };
        println!("{header} {outcome}");
    }
}
