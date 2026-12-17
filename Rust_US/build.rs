use std::env;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let c_dir = manifest_dir.parent().unwrap().join("C");
    let c_lib_dir = c_dir.join("target");
    let loader_h = c_dir.join("loader.h");
    let shared_h = c_dir.join("shared.h");

    // ---- Linking -----------------------------------------------------------
    println!("cargo:rustc-link-search=native={}", c_lib_dir.display());
    for path in ["/usr/lib/x86_64-linux-gnu", "/usr/local/lib", "/usr/lib"] {
        if Path::new(path).exists() {
            println!("cargo:rustc-link-search=native={}", path);
        }
    }
    println!("cargo:rustc-link-lib=static=loader");
    println!("cargo:rustc-link-lib=bpf");

    println!("cargo:rerun-if-changed={}", loader_h.display());
    println!("cargo:rerun-if-changed={}", shared_h.display());
    println!(
        "cargo:rerun-if-changed={}",
        c_lib_dir.join("libloader.a").display()
    );
    println!("cargo:rerun-if-env-changed=LIBCLANG_PATH");

    // Bindings are regenerated from the headers on every change, but
    // libloader.a is not — linking a library built against an older header
    // would reintroduce exactly the layout mismatch bindgen exists to prevent.
    assert_lib_fresh(&c_dir.join("target/libloader.a"), &[&loader_h, &shared_h]);

    // ---- FFI bindings from C/loader.h (+ shared.h) -------------------------
    // Allowlists keep out the kernel types dragged in by <linux/ipv6.h>;
    // dependencies of allowlisted items (e.g. in6_addr) are pulled in
    // automatically.
    let bindings = bindgen::Builder::default()
        .header(loader_h.to_str().expect("C header path must be UTF-8"))
        .clang_arg(format!("-I{}", c_dir.display()))
        .clang_arg(format!(
            "-I/usr/include/{}-linux-gnu",
            env::var("CARGO_CFG_TARGET_ARCH").unwrap()
        ))
        // Types
        .allowlist_type("event")
        .allowlist_type("ipv4_rule_key")
        .allowlist_type("ipv6_rule_key")
        .allowlist_type("port_rule_key")
        .allowlist_type("rule_value")
        .allowlist_type("conn_key")
        .allowlist_type("rule_action_t")
        .allowlist_type("rule_direction_t")
        .allowlist_type("policy_t")
        .allowlist_type("block_cause_t")
        // Functions
        .allowlist_function("load_epbf|get_bpf_obj|cleanup|poll_logs|manage_.*_rule|manage_policy")
        // #define constants
        .allowlist_var(
            "MAX_BLOCKED_.*|IPTYPE_.*|INGRESS_BLOCK.*|EGRESS_BLOCK.*|POLICY_.*|REASON_.*",
        )
        // RULE_ACTION_UPSERT instead of rule_action_t_RULE_ACTION_UPSERT
        .prepend_enum_name(false)
        .derive_default(true)
        .derive_debug(true)
        .derive_copy(true)
        // Generated #[test]s asserting size/align/offset of every struct
        .layout_tests(true)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("bindgen failed to parse C/loader.h");

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out.join("bindings.rs"))
        .expect("could not write bindings.rs");
}

/// Fail the build if `lib` is missing or older than any of `headers`.
fn assert_lib_fresh(lib: &Path, headers: &[&Path]) {
    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified());
    let lib_time = mtime(lib)
        .unwrap_or_else(|_| panic!("{} not found — run `make -C C` first", lib.display()));
    for header in headers {
        if mtime(header).is_ok_and(|t| t > lib_time) {
            panic!(
                "{} is newer than {} — run `make -C C` to rebuild the C loader",
                header.display(),
                lib.display()
            );
        }
    }
}
