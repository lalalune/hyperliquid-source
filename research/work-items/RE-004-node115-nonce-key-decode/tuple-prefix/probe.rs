use node115_nonce_key_decode::tuple::{read_tuple, Failure, TupleError::*};
fn main() {
    let input = b"[\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",[0,1]]";
    for mode in 0..=255 {
        for depth in 0..=255 {
            let tag = match read_tuple(input, mode, depth, &mut Vec::new()) {
                Err(DepthZero) => 'Z',
                Err(DepthOne) => 'D',
                Err(List(Failure::DepthOne)) => 'L',
                Ok((r, n)) if r.key == [170; 20] && r.values == [0, 1] && n == input.len() => 'S',
                other => panic!("{other:?}"),
            };
            print!("{tag}");
        }
        println!();
    }
}
