// cetuspqccore/build.rs
// Build script to link against the C library

fn main() {
    println!("cargo:rustc-link-search=native=/root/cetuspqccore/target/release");
    println!("cargo:rustc-link-lib=static=cetuspqccore");
    println!("cargo:rustc-link-lib=dylib=cetuspqccore");
}
