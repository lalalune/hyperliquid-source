use node115_startup_admission::View;
use node115_startup_sorted_admission::collect_sorted_paths;
use std::collections::BTreeSet;

#[test]
fn projected_count_controls_sort_and_retained_buffers_move() {
    for count in [0, 1, 2, 11, 12, 20, 21, 171] {
        for (view, flag) in [(View::Directories, true), (View::NonDirectories, false)] {
            let mut pairs = BTreeSet::new();
            let mut expected = Vec::new();
            for i in (0..count).rev() {
                let mut key = String::with_capacity(80);
                key.push_str(&format!("root/é/{i}"));
                expected.push((key.clone(), key.as_ptr(), key.capacity()));
                pairs.insert((key.clone(), !flag));
                pairs.insert((key, flag));
            }
            pairs.insert(("only rejected".to_owned(), !flag));
            expected.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            let result = collect_sorted_paths(view, pairs);
            assert_eq!(result.len(), count);
            for (actual, (key, ptr, capacity)) in result.iter().zip(expected) {
                assert_eq!(actual, &key);
                assert_eq!((actual.as_ptr(), actual.capacity()), (ptr, capacity));
            }
        }
    }
}
