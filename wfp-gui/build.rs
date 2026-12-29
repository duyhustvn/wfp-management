fn main() {
    #[cfg(target_os = "windows")]
    {
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("app.manifest");
        println!("cargo:rerun-if-changed={}", manifest.display());
        println!("cargo:rerun-if-env-changed=PROFILE");

        // Embed UAC `requireAdministrator` only in release builds so `cargo test`
        // (debug profile) executes cleanly without elevation prompts.
        if std::env::var("PROFILE").as_deref() == Ok("release") {
            println!("cargo:rustc-link-arg-bin=wfp-gui=/MANIFEST:EMBED");
            println!("cargo:rustc-link-arg-bin=wfp-gui=/MANIFESTUAC:NO");
            println!(
                "cargo:rustc-link-arg-bin=wfp-gui=/MANIFESTINPUT:{}",
                manifest.display()
            );
        }
    }
}
