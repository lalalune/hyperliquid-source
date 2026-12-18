fn main() {
    std::hint::black_box(&table::TABLE);
    std::hint::black_box(&table::LAYOUT);
    #[cfg(retain_power)]
    std::hint::black_box(table::POWER);
}
