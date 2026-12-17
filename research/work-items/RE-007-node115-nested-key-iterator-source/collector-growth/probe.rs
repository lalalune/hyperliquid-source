use node115_oracle_nested_keys::{Address, FilterCursor, Map, filtered_keys};

#[repr(C)]
struct Row(Address, u64);
const _: () = assert!(size_of::<Row>() == 32 && align_of::<Row>() == 8);

fn main() {
    for n in 0..=35 {
        let rows = |start: u64, len: u64| {
            Map::Ring(
                (start..start + len)
                    .flat_map(|k| [(2 * k, 7), (2 * k + 1, 9)])
                    .collect(),
            )
        };
        let cut = n / 3;
        let outer = Map::Ring([([1; 20], rows(0, cut)), ([2; 20], rows(cut, cut))].into());
        let tail = rows(2 * cut, n - 2 * cut);
        let supplement = FilterCursor {
            address: [3; 20],
            rows: &tail,
            wanted: 7,
        };
        let result: Vec<_> = filtered_keys(None, &outer, 7, Some(supplement))
            .map(|pair| Row(pair.address, pair.key))
            .collect();
        print!("{} {} ", result.len(), result.capacity());
        for Row(address, key) in result {
            for byte in address {
                print!("{byte:02x}");
            }
            print!("/{key} ");
        }
        println!();
    }
}
