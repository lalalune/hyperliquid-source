
fn reserve_slots(v: &mut Vec<Slot>, n: usize) {
    v.reserve(n)
}

fn copy_prefix(p: &Vec<u8>) -> Vec<u8> {
    p.to_vec()
}
