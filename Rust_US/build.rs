use std::env;
use std::path::PathBuf;

fn main() {
    // Get the directory containing the C codebase (1 level up)
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let parent_dir = PathBuf::from(&manifest_dir)
        .parent()
        .unwrap()
        .to_string_lossy()
        .to_string();
    let c_lib_path = format!("{}/C/target", parent_dir);
    println!("cargo:rustc-link-search=native={}", c_lib_path);

    // Standard system library search paths
    let standard_lib_paths = [
        "/usr/lib/x86_64-linux-gnu",
        "/usr/local/lib",
        "/usr/lib",
    ];
    for path in standard_lib_paths {
        if std::path::Path::new(path).exists() {
            println!("cargo:rustc-link-search=native={}", path);
        }
    }

    // Link against C loader library and libbpf
    println!("cargo:rustc-link-lib=static=loader");
    println!("cargo:rustc-link-lib=bpf");

    // Tell cargo to rebuild if C files change
    println!("cargo:rerun-if-changed={}", c_lib_path);
}
