//! Run with `cargo run -p restorekit --example inspect_t2_image -- path/to/Mac.dmg`.
fn main() -> restorekit::Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .expect("provide a prepared image");
    let image = restorekit::t2::inspect_image(path.as_ref())?;
    println!("macOS {} (snapshot {})", image.build, image.snapshot);
    Ok(())
}
