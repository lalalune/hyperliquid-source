use node115_scheduled_factor::scheduled::projected_cell;

fn main() {
    for index in 0..79 {
        let cell = projected_cell(index).unwrap();
        println!(
            "{} {:016x} {:016x}",
            cell.state,
            cell.observer.setting.unwrap().to_bits(),
            cell.observer.body
        );
    }
    assert!(projected_cell(79).is_none());
    assert!(projected_cell(usize::MAX).is_none());
}
