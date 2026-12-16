use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_embedded_init_elf)");
    println!("cargo:rustc-check-cfg=cfg(has_embedded_initramfs_gz)");
    println!("cargo:rerun-if-env-changed=AMPUL_EMBED_INIT_BIN");
    println!("cargo:rerun-if-env-changed=AMPUL_EMBED_INITRAMFS");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let (arch_name, musl_target) = match target_arch.as_str() {
        "aarch64" => ("aarch64", "aarch64-unknown-linux-musl"),
        "x86_64" => ("x86_64", "x86_64-unknown-linux-musl"),
        _ => return,
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ws_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf);

    // 1. Prefer prebuilt static musl `ampul-init` ELF (explicit env override or workspace target/).
    let mut elf_candidates: Vec<PathBuf> = Vec::new();
    if let Ok(explicit) = env::var("AMPUL_EMBED_INIT_BIN") {
        if !explicit.trim().is_empty() {
            elf_candidates.push(PathBuf::from(explicit));
        }
    }
    if let Some(ref root) = ws_root {
        let target_base = root.join("target").join(musl_target);
        for profile in ["release-init", "release", "debug"] {
            elf_candidates.push(target_base.join(profile).join("ampul-init"));
        }
    }

    for cand in &elf_candidates {
        if cand.is_file() {
            if let Ok(bytes) = fs::read(cand) {
                if bytes.starts_with(b"\x7fELF") {
                    println!("cargo:rerun-if-changed={}", cand.display());
                    let dest = out_dir.join("embedded-ampul-init.elf");
                    fs::write(&dest, &bytes).expect("write embedded-ampul-init.elf");
                    println!("cargo:rustc-cfg=has_embedded_init_elf");
                    return;
                }
            }
        }
    }

    // Track default build path so building `ampul-init` later triggers re-embedding.
    if let Some(ref root) = ws_root {
        let default_init = root
            .join("target")
            .join(musl_target)
            .join("release-init")
            .join("ampul-init");
        println!("cargo:rerun-if-changed={}", default_init.display());
    }

    // 2. Fallback: embed pre-packed cached `.cpio.gz` initramfs if explicitly provided or cached.
    if let Ok(explicit_gz) = env::var("AMPUL_EMBED_INITRAMFS") {
        let p = PathBuf::from(explicit_gz);
        if p.is_file() {
            if let Ok(bytes) = fs::read(&p) {
                if bytes.starts_with(&[0x1f, 0x8b]) {
                    println!("cargo:rerun-if-changed={}", p.display());
                    let dest = out_dir.join("embedded-ampul-init.cpio.gz");
                    fs::write(&dest, &bytes).expect("write embedded-ampul-init.cpio.gz");
                    println!("cargo:rustc-cfg=has_embedded_initramfs_gz");
                    return;
                }
            }
        }
    }

    if let Ok(home) = env::var("HOME") {
        let cache_dir = PathBuf::from(home).join(".ampul").join("initramfs");
        let prefix = format!("ampul-init-{arch_name}-");
        if let Ok(entries) = fs::read_dir(&cache_dir) {
            let mut matches: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|s| s.starts_with(&prefix) && s.ends_with(".cpio.gz"))
                })
                .collect();
            matches.sort();
            if let Some(latest) = matches.pop() {
                if let Ok(bytes) = fs::read(&latest) {
                    if bytes.starts_with(&[0x1f, 0x8b]) {
                        println!("cargo:rerun-if-changed={}", latest.display());
                        let dest = out_dir.join("embedded-ampul-init.cpio.gz");
                        fs::write(&dest, &bytes).expect("write embedded-ampul-init.cpio.gz");
                        println!("cargo:rustc-cfg=has_embedded_initramfs_gz");
                    }
                }
            }
        }
    }
}
