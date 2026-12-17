#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::DecoderError;
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let [stage, base, data, table] = std::array::from_fn(|_| fields.next().unwrap());
        let object = [data.to_le_bytes(), table.to_le_bytes()].concat();
        let slots: Vec<_> = fields.by_ref().take(5).flat_map(u64::to_le_bytes).collect();
        let payload: Vec<_> = fields.map(|x| x as u8).collect();
        let result = DecoderError::Rmp([stage, base + 1, 0, 0]).checkpoint_detail_from_snapshot(
            |addr| match addr {
                a if a == base => Some(&object),
                a if a == table => Some(&slots),
                _ => None,
            },
            |_, _| unreachable!(),
            |function, receiver| {
                print!("{function:x} {receiver:x} ");
                String::from_utf8(payload).ok()
            },
        );
        println!("{}", result.unwrap());
    }
}
