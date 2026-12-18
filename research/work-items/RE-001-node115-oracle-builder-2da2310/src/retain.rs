use map_rows::*;

// Keep every typed constructor reachable through the ThinLTO link.
fn main() {
    std::hint::black_box((
        changes as fn(_) -> _,
        names as fn(_) -> _,
        strings as fn(_) -> _,
        word as fn(_) -> _,
        nonzero as fn(_) -> _,
        plain as fn(_) -> _,
        byte as fn(_) -> _,
        mode as fn(_) -> _,
        hint as fn(_) -> _,
        wrapped as fn(_) -> _,
    ));
}
