fn add(total: usize, contribution: usize) -> usize {
    let (sum, carry) = total.overflowing_add(contribution);
    if carry {
        total.saturating_add(contribution)
    } else {
        sum
    }
}
