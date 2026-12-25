// Independent offline model. Slots are ordered lists of stable node identities.
fn case(now: u64, tick: u64, shape: u8, occupied: bool) {
    let level = (0..6)
        .rev()
        .find(|i| (now ^ tick) >= 64u64.pow(*i))
        .unwrap_or(0);
    let slot = (tick / 64u64.pow(level)) % 64;
    let mut bitmap = 1u64 << (slot ^ 1);
    if occupied {
        bitmap |= 1u64 << slot;
    }
    let mut list = Vec::new();
    if shape & 1 != 0 {
        list.push('L');
    }
    list.push('X');
    if shape & 2 != 0 {
        list.push('R');
    }
    list.retain(|&node| node != 'X');
    if list.is_empty() {
        bitmap ^= 1u64 << slot;
    }
    let first = list.first().unwrap_or(&'-');
    let last = list.last().unwrap_or(&'-');
    let neighbors = if list.len() == 2 { "RL" } else { "--" };
    println!(
        "{now} {tick} {shape} {} {level} {first}{last}{neighbors}-- {bitmap}",
        u8::from(occupied)
    );
}

fn main() {
    for i in 1..=6 {
        let boundary = 64u64.pow(i);
        for tick in [boundary - 1, boundary, boundary * 2] {
            for shape in 0..4 {
                case(0, tick, shape, true);
            }
        }
    }
    for (now, tick) in [
        (63, 64),
        (64, 65),
        (4095, 4096),
        (4096, 4159),
        (0, u64::MAX - 1),
    ] {
        case(now, tick, 0, true);
    }
    case(0, 63, 0, false);
}
