fn main() {
    if std::env::var("PROFILE").as_deref() == Ok("release") && tauri_build::is_dev() {
        panic!(
            "Refusing to build a release binary without `--features custom-protocol` \
             (otherwise WebView loads http://localhost:1420 instead of embedded ../dist). \
             Run: cargo build --release --features custom-protocol"
        );
    }
    tauri_build::build();
}
