use map_rows::*;

fn main() {
    std::hint::black_box((
        build0 as fn(_) -> _,
        build1 as fn(_) -> _,
        build2 as fn(_) -> _,
        build3 as fn(_) -> _,
        release0 as fn(_),
        release1 as fn(_),
        release2 as fn(_),
        release3 as fn(_),
    ));
}
