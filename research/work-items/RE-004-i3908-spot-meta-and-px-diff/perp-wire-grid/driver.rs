fn main() {
    retain();
    use std::io::BufRead;
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let mut next = || fields.next().unwrap();
        let d = next() as u8;
        let id = next() as usize;
        let wire = next();
        let row = |sz_decimals| PerpAssetInfo {
            _pad0: [0xff; 29], sz_decimals, _pad1: [0xff; 2],
        };
        let meta = PerpMeta {
            universe: vec![row(255), row(d)], _pad0: [0; 56], pdi: 3,
        };
        match std::panic::catch_unwind(|| e1_perp_meta_px_from_wire(wire, id, &meta)) {
            Ok(Ok(px)) => println!("{px}"),
            Ok(Err(UserError::InvalidPx)) => println!("reject"),
            Err(_) => println!("trap"),
            _ => unreachable!(),
        }
    }
}
