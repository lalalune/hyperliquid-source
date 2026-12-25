// Node #115, 0x22be3b8 and 0x26c8986. Exercise all byte positions
// with duplicate keys before and after the sort dispatch boundary.
use node115_stake_count_gate::evaluate;

#[test]
fn distinct_keys_on_both_sort_paths() {
    for byte in 0..20 {
        let key = |x| {
            let mut k = [0x80; 20];
            k[byte] = x;
            k
        };
        let weights = [(key(0), 2), (key(255), 1)].into();
        let members = [key(0), key(255)].into();
        for n in [2, 3, 19, 20, 21, 22, 64, 65, 204, 205] {
            let mut keys = vec![key(0); n];
            // Duplicating key zero cannot cross either strict tie.
            for both in [false, true] {
                if both {
                    keys[n - 1] = key(255);
                }
                for _ in 0..n {
                    let all = [key(0), key(255)];
                    assert_eq!(evaluate(&keys, &all, &weights, 0.5, &members), both);
                    assert_eq!(evaluate(&all, &keys, &weights, 0.5, &members), both);
                    keys.rotate_left(1);
                }
            }
        }
    }
}
