use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    // KDE caches icons by name: a new design needs a new name, so the name carries a hash.
    let svg = std::fs::read("assets/polso.svg").expect("assets/polso.svg");
    let hash = svg.iter().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(*b)).wrapping_mul(0x0100_0193));
    println!("cargo:rustc-env=ICON_NAME=polso{hash:08x}");
    println!("cargo:rerun-if-changed=assets/polso.svg");
    println!("cargo:rerun-if-changed=ebpf/polso.bpf.c");
    println!("cargo:rerun-if-changed=assets/icons/polso.ico");
    // The icon and name Windows Explorer shows for the .exe.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icons/polso.ico").set("ProductName", "Polso").set("FileDescription", "Polso");
        if let Err(e) = res.compile() {
            println!("cargo:warning=no Windows icon: {e}");
        }
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("polso.bpf.o");
    let mut clang = Command::new("clang");
    clang.args(["-O2", "-g", "-Wall", "-Werror", "-target", "bpf", "-D__TARGET_ARCH_x86"]);
    // Debian and Ubuntu keep asm/types.h under the multiarch folder.
    let multiarch = Path::new("/usr/include/x86_64-linux-gnu");
    if multiarch.is_dir() {
        clang.arg("-I").arg(multiarch);
    }
    let status = clang
        .args(["-c", "ebpf/polso.bpf.c", "-o"])
        .arg(&out)
        .status()
        .expect("clang is needed to build the kernel part (and libbpf headers)");
    assert!(status.success(), "clang failed on ebpf/polso.bpf.c");
}
