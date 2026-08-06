fn main() {
    // Link against the C core library
    println!("cargo:rustc-link-search=native=/root/cetuspqccore/lib");
    println!("cargo:rustc-link-lib=static=cetuspqccore");

    // Link against liboqs and OpenSSL (dependencies of the C library)
    println!("cargo:rustc-link-search=native=/usr/local/lib64");
    println!("cargo:rustc-link-lib=dylib=oqs");
    println!("cargo:rustc-link-lib=dylib=ssl");
    println!("cargo:rustc-link-lib=dylib=crypto");
}
