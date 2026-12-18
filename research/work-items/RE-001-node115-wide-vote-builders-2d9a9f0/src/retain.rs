fn main() {
    std::hint::black_box((
        map_rows::actions as fn(_) -> _,
        map_rows::tracker as fn(_) -> _,
        map_rows::votes as fn(_) -> _,
    ));
}
