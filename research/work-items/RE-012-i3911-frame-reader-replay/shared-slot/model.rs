fn main() {
    for tag in 0..2 {
        for tick in [
            63u64,
            4095,
            20005,
            40002,
            262143,
            16777215,
            1073741823,
            68719476735,
        ] {
            let mut slot = tick;
            while slot >= 64 {
                slot /= 64;
            }
            for order in ["ABC", "ACB", "BAC", "BCA", "CAB", "CBA"] {
                let mut lists = [Vec::new(), Vec::new()];
                print!("{tag} {tick} {order}");
                for (step, id) in format!("ABCD{order}D").chars().enumerate() {
                    let list = &mut lists[usize::from(id == 'D')];
                    if step < 4 {
                        list.insert(0, id);
                    } else {
                        list.retain(|&item| item != id);
                    }
                    let mut mask = 0u64;
                    let mut state = String::new();
                    let mut links = [['-'; 2]; 4];
                    for (j, chain) in lists.iter().enumerate() {
                        state.push(*chain.first().unwrap_or(&'-'));
                        state.push(*chain.last().unwrap_or(&'-'));
                        if !chain.is_empty() {
                            mask |= 1 << (slot ^ j as u64);
                        }
                        for pair in chain.windows(2) {
                            links[pair[0] as usize - 65][1] = pair[1];
                            links[pair[1] as usize - 65][0] = pair[0];
                        }
                    }
                    state.extend(links.into_iter().flatten());
                    print!(" {state}/{mask}");
                }
                println!();
            }
        }
    }
}
