use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let input = line.unwrap();
        let mut data = input.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let len = data.next().unwrap() as usize;
        let head = data.next().unwrap() as usize;
        let mut cursor = data.next().unwrap();
        let mut slots: Vec<_> = data.by_ref().take(len + 1).collect();
        slots.rotate_left(head);
        for size in (2..=len).rev() {
            let width = size as u64;
            let limit = width << width.leading_zeros();
            loop {
                let product = u128::from(data.next().unwrap()) * u128::from(width);
                cursor += 2;
                if (product as u64) < limit {
                    slots.swap(size - 1, (product >> 64) as usize);
                    break;
                }
            }
        }
        print!(
            "{cursor} pop {} {} {}",
            (head + 1) % slots.len(),
            len - 1,
            slots[0]
        );
        slots.rotate_right(head);
        for value in slots {
            print!(" {value}");
        }
        println!();
    }
}
