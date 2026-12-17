use node115_digest_support_gate::FlatRows;

fn probe<const N: usize>() {
    for cap in 0..=16 {
        let slots = vec![[0; N]; cap];
        for head in (0..2 * cap).chain([usize::MAX]) {
            let limit = if head == usize::MAX { 0 } else { cap };
            for len in 0..=limit {
                let (a, b) = FlatRows {
                    slots: &slots,
                    head,
                    len,
                }
                .spans()
                .unwrap();
                let offset = |s: &[[u8; N]]| s.as_ptr() as usize - slots.as_ptr() as usize;
                println!(
                    "{N} {cap} {head} {len} {} {} {} {}",
                    offset(a),
                    offset(a) + a.len() * N,
                    offset(b),
                    offset(b) + b.len() * N
                );
            }
        }
    }
}

fn main() {
    probe::<104>();
    probe::<96>();
}
