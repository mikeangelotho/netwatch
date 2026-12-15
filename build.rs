use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/netwatch.rc");
    println!("cargo:rerun-if-changed=assets/netwatch.ico");
    println!("cargo:rerun-if-changed=assets/netwatch.manifest");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => return,
    };
    let rc_path = manifest_dir.join("assets").join("netwatch.rc");
    if !rc_path.is_file() {
        return;
    }

    let Some(windres) = find_windres() else {
        return;
    };

    let out_dir = match env::var("OUT_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => return,
    };
    let res_obj = out_dir.join("netwatch_resources.o");

    let status = Command::new(&windres)
        .arg("-I")
        .arg(manifest_dir.join("assets"))
        .arg("-O")
        .arg("coff")
        .arg("-i")
        .arg(&rc_path)
        .arg("-o")
        .arg(&res_obj)
        .status();

    if let Ok(st) = status {
        if st.success() && res_obj.is_file() {
            println!("cargo:rustc-link-arg-bin=netwatch-ai={}", res_obj.display());
        }
    }
}

fn find_windres() -> Option<PathBuf> {
    let candidates = [
        "x86_64-w64-mingw32-windres.exe",
        "llvm-windres.exe",
        "windres.exe",
    ];
    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            for name in candidates {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    if let Ok(local_app) = env::var("LOCALAPPDATA") {
        let winget_pkgs = PathBuf::from(local_app)
            .join("Microsoft")
            .join("WinGet")
            .join("Packages");
        if let Ok(entries) = fs::read_dir(&winget_pkgs) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.contains("llvm-mingw") {
                    let root = entry.path();
                    if let Ok(sub) = fs::read_dir(&root) {
                        for s in sub.flatten() {
                            let bin = s.path().join("bin");
                            for tool in candidates {
                                let p = bin.join(tool);
                                if p.is_file() {
                                    return Some(p);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}
