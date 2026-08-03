# CetusPQC Core

[![Rust](https://img.shields.io/badge/rust-1.70+-orange.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)]()

**مكتبة تشفير هجينة موحدة (Classical + Post-Quantum) مكتوبة بلغة C مع واجهة Rust آمنة**

---

## 📋 نظرة عامة

**CetusPQC Core** هي مكتبة تشفير حديثة تجمع بين خوارزميات التشفير الكلاسيكية (Elliptic Curve) وخوارزميات ما بعد الكم (Post-Quantum Cryptography) في واجهة موحدة ونظيفة.

### ✨ المميزات الرئيسية

| الميزة | الوصف |
|---------|-------|
| **Hybrid KEM** | دمج X25519/X448 مع ML-KEM-512/768/1024 و HQC |
| **Hybrid Signatures** | دمج Ed25519/ECDSA مع ML-DSA-44/65/87, Falcon, SPHINCS+ |
| **Key Manager** | إدارة مفاتيح مركزة مع تدوير تلقائي (Thread-Safe) |
| **Hybrid CA** | سلطة إصدار شهادات هجينة (X.509 v3) |
| **TLS Integration** | خطافات OpenSSL 3 + oqs-provider |
| **Zero-Copy FFI** | واجهة C نظيفة مع Rust Safe Wrapper |
| **Memory Safe** | إدارة ذاكرة يدوية دقيقة عبر Drop traits |

---

## 🏗️ البنية المعمارية

```
cetuspqccore/
├── include/                          # 8 Headers C
│   ├── cetuspqccore.h               # Core API, Error codes, Version
│   ├── cetuspqcconfig.h             # Config: paths, profiles, algorithms
│   ├── cetuspqclog.h                # Logging API
│   ├── cetuspqckem.h                # Hybrid KEM API
│   ├── cetuspqcsig.h                # Hybrid Signature API
│   ├── cetuspqckeys.h               # Key Manager & Rotation API
│   ├── cetuspqcca.h                 # Hybrid CA API
│   └── cetuspqctls.h                # TLS Hooks API
│
├── src/                              # 7 Source Files (C)
│   ├── cetuspqc_version.c
│   ├── cetuspqclog.c
│   ├── cetuspqckem.c
│   ├── cetuspqcsig.c
│   ├── cetuspqckeys.c
│   ├── cetuspqcca.c
│   └── cetuspqctls.c
│
├── cetuspqccore-sys/                 # Rust FFI Bindings (Hand-written)
│   └── src/lib.rs                    # pub mod ffi { ... }; pub use ffi::*;
│
└── cetuspqccore/                     # Safe Rust Wrapper
    ├── src/
    │   ├── lib.rs                    # Main entry + prelude
    │   ├── common.rs                 # Shared types & helpers
    │   ├── error.rs                  # thiserror-based errors
    │   ├── kem.rs                    # HybridKem wrapper
    │   ├── sig.rs                    | HybridSig wrapper
    │   ├── keys.rs                   # KeyManager + Rotation
    │   ├── ca.rs                     # HybridCa wrapper
    │   ├── tls.rs                    # TlsContext wrapper
    │   └── logging.rs                # Logging wrapper
    └── Cargo.toml
```

---

## 🔐 الخوارزميات المدعومة

### KEM (Key Encapsulation Mechanisms)

| Classical | Post-Quantum | Hybrid Combos |
|-----------|--------------|---------------|
| X25519    | ML-KEM-512   | X25519 + ML-KEM-512 |
| X448      | ML-KEM-768   | X25519 + ML-KEM-768 |
| secp256r1 | ML-KEM-1024  | X448 + ML-KEM-1024 |
| secp384r1 | HQC-128/192/256 | secp256r1 + ML-KEM-768 |

### Signatures

| Classical | Post-Quantum | Hybrid Combos |
|-----------|--------------|---------------|
| Ed25519   | ML-DSA-44    | Ed25519 + ML-DSA-44 |
| Ed448     | ML-DSA-65    | Ed25519 + ML-DSA-65 |
| ECDSA-P256| ML-DSA-87    | ECDSA-P256 + ML-DSA-65 |
| ECDSA-P384| Falcon-512   | Ed25519 + Falcon-512 |
|           | Falcon-1024  | |
|           | SPHINCS+-SHA256-128s/f | |
|           | SPHINCS+-SHA256-192s | |
|           | SPHINCS+-SHA256-256s | |

---

## 🚀 البدء السريع

### المتطلبات

```bash
# System dependencies
sudo apt-get install -y build-essential pkg-config libssl-dev clang libclang-dev

# Rust toolchain
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source ~/.cargo/env

# liboqs (from source for HQC support)
git clone --branch main https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON ..
ninja && sudo ninja install

# oqs-provider for OpenSSL 3
git clone https://github.com/open-quantum-safe/oqs-provider.git
cd oqs-provider && mkdir build && cd build
cmake -GNinja -DCMAKE_BUILD_TYPE=Release ..
ninja && sudo ninja install
```

### البناء

```bash
# Clone
git clone https://github.com/cetuspqccore/cetuspqccore.git
cd cetuspqccore

# Build everything (C library + Rust FFI + Safe Wrapper)
cargo build --workspace

# Run tests
cargo test --workspace
```

### الاستخدام في Rust

```toml
# Cargo.toml
[dependencies]
cetuspqccore = { path = "../cetuspqccore/cetuspqccore" }
# Or from crates.io when published:
# cetuspqccore = "0.1"
```

```rust
use cetuspqccore::prelude::*;

fn main() -> Result<()> {
    // 1. Initialize library
    init()?;
    
    // 2. Hybrid KEM - Generate keypair
    let kem = HybridKem::generate(
        KemAlgorithm::MlKem768,
        ClassicalKemAlgorithm::X25519
    )?;
    
    // 3. Encapsulate/Decapsulate
    let (ciphertext, shared_secret) = kem.encapsulate()?;
    let decapsulated = kem.decapsulate(&ciphertext)?;
    assert_eq!(shared_secret, decapsulated);
    
    // 4. Hybrid Signatures
    let sig = HybridSig::generate(
        SigAlgorithm::MlDsa65,
        ClassicalSigAlgorithm::Ed25519
    )?;
    
    let message = b"Hello, Post-Quantum World!";
    let signature = sig.sign(message)?;
    let valid = sig.verify(message, &signature)?;
    assert!(valid);
    
    // 5. Key Manager with Auto-Rotation
    let mut km = KeyManager::new(KeyRotationConfig {
        rotation_interval_sec: 300,  // 5 minutes
        max_key_history: 10,
    })?;
    
    km.add_keypair(&kem, &sig)?;
    km.start_rotation()?;  // Background thread rotates keys every 5 min
    
    // 6. Hybrid CA - Issue Certificates
    let ca = HybridCa::new(CaConfig::default())?;
    let cert = ca.issue_cert("api.example.com", "Server", 365)?;
    ca.export_cert_pem(&cert, "cert.pem")?;
    ca.export_ca_pem("ca_cert.pem", "ca_key.pem")?;
    
    // 7. TLS Self-Test
    TlsContext::self_test()?;
    
    println!("✅ All PQC operations successful!");
    Ok(())
}
```

---

## 📖 API Reference

### Core Types

```rust
// Error handling
pub enum CetusError { Ok, InvalidParameter, Memory, Crypto, ... }
pub type Result<T> = std::result::Result<T, CetusError>;

// Algorithms
pub enum KemAlgorithm { MlKem512, MlKem768, MlKem1024, Hqc128, Hqc192, Hqc256 }
pub enum ClassicalKemAlgorithm { X25519, X448, Secp256r1, Secp384r1 }
pub enum SigAlgorithm { MlDsa44, MlDsa65, MlDsa87, Falcon512, Falcon1024, ... }
pub enum ClassicalSigAlgorithm { Ed25519, Ed448, EcdsaSecp256r1, EcdsaSecp384r1 }
```

### Hybrid KEM

```rust
impl HybridKem {
    pub fn generate(kem: KemAlgorithm, classical: ClassicalKemAlgorithm) -> Result<Self>
    pub fn encapsulate(&self) -> Result<(Vec<u8>, Vec<u8>)>  // (ciphertext, shared_secret)
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Vec<u8>>
    pub fn as_ptr(&self) -> *mut c_void  // For FFI interop
}
```

### Hybrid Signatures

```rust
impl HybridSig {
    pub fn generate(sig: SigAlgorithm, classical: ClassicalSigAlgorithm) -> Result<Self>
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>>
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool>
    pub fn as_ptr(&self) -> *mut c_void
}
```

### Key Manager & Rotation

```rust
pub struct KeyRotationConfig {
    pub rotation_interval_sec: u32,  // Default: 300 (5 min)
    pub max_key_history: usize,      // Default: 10
}

impl KeyManager {
    pub fn new(config: KeyRotationConfig) -> Result<Self>
    pub fn add_keypair(&mut self, kem: &HybridKem, sig: &HybridSig) -> Result<()>
    pub fn rotate(&mut self) -> Result<()>                    // Manual rotation
    pub fn start_rotation(&mut self) -> Result<()>            // Auto background
    pub fn stop_rotation(&mut self) -> Result<()>
    pub fn as_ptr(&self) -> *mut c_void
}
```

### Hybrid CA

```rust
pub struct CaConfig {
    pub ca_cn: String,        // Default: "CetusPQC Root CA"
    pub ca_ou: String,        // Default: "CetusPQC"
    pub validity_days: u32,   // Default: 3650 (10 years)
}

impl HybridCa {
    pub fn new(config: CaConfig) -> Result<Self>
    pub fn issue_cert(&self, cn: &str, ou: &str, validity_days: u32) -> Result<Certificate>
    pub fn export_cert_pem(&self, cert: &Certificate, path: &str) -> Result<()>
    pub fn export_ca_pem(&self, cert_path: &str, key_path: &str) -> Result<()>
    pub fn as_ptr(&self) -> *mut c_void
}
```

### TLS Integration

```rust
pub enum TlsProfileType { Server, Client, Mutual }

pub struct TlsProfile {
    pub profile_type: TlsProfileType,
    pub hybrid_kem_groups: Vec<String>,
    pub hybrid_sig_algs: Vec<String>,
}

impl TlsContext {
    pub fn new(profile: TlsProfile) -> Result<Self>
    pub fn self_test() -> Result<()>  // Tests OpenSSL + oqs-provider
    pub fn as_ptr(&self) -> *mut c_void
}
```

### Logging

```rust
pub fn init_logging() -> Result<()>
pub fn log_info(module: &str, message: &str) -> Result<()>
pub fn log_error(module: &str, message: &str) -> Result<()>
```

---

## 🔧 التكامل مع C/C++

### Headers

```c
#include "cetuspqccore.h"
#include "cetuspqckem.h"
#include "cetuspqcsig.h"
#include "cetuspqckeys.h"
#include "cetuspqcca.h"
#include "cetuspqctls.h"
#include "cetuspqclog.h"
#include "cetuspqcconfig.h"
```

### Basic Usage

```c
#include <cetuspqccore.h>
#include <cetuspqckem.h>
#include <stdio.h>

int main() {
    // Initialize
    cetuspqc_version();
    
    // Hybrid KEM
    cetus_kem_keypair_t* keypair = NULL;
    int result = cetus_hybrid_kem_generate("ML-KEM-768", "X25519", &keypair);
    if (result != CETUS_OK) {
        fprintf(stderr, "KEM generation failed: %d
", result);
        return 1;
    }
    
    // Encapsulate
    cetus_kem_ciphertext_t* ct = NULL;
    cetus_kem_shared_secret_t* ss = NULL;
    result = cetus_hybrid_kem_encaps(keypair, &ct, &ss);
    
    // Decapsulate
    cetus_kem_shared_secret_t* ss2 = NULL;
    result = cetus_hybrid_kem_decaps(ct, keypair, &ss2);
    
    // Cleanup
    cetus_hybrid_kem_free(keypair);
    
    return 0;
}
```

### Linking

```bash
# Static linking
gcc -o myapp myapp.c -L/path/to/cetuspqccore -lcetuspqccore -loqs -lssl -lcrypto

# Or with pkg-config (when installed)
gcc -o myapp myapp.c $(pkg-config --cflags --libs cetuspqccore)
```

---

## 🧪 الاختبارات

```bash
# Run all tests
cargo test --workspace

# Run specific crate tests
cargo test -p cetuspqccore
cargo test -p cetuspqccore-sys

# Run with logging
RUST_LOG=debug cargo test --workspace

# C library tests (if available)
cd build && ctest --output-on-failure
```

### Test Coverage

| الاختبار | الوصف |
|-----------|-------|
| `hybrid_kem_generate` | توليد أزواج مفاتيح هجينة |
| `hybrid_kem_encaps_decap` | تغليف/فك تغليف الأسرار المشتركة |
| `hybrid_sig_sign_verify` | توقيع/التحقق من التوقيعات الهجينة |
| `key_manager_rotation` | تدوير المفاتيح التلقائي/اليدوي |
| `hybrid_ca_issue_cert` | إصدار شهادات X.509 الهجينة |
| `tls_self_test` | اختبار تكامل OpenSSL + oqs-provider |
| `logging` | نظام التسجيل الموحد |

---

## 📊 الأداء (Benchmarks)

| العملية | KeyGen | Encaps/Sign | Decaps/Verify |
|---------|--------|-------------|---------------|
| **ML-KEM-768 + X25519** | ~0.08 ms | ~0.10 ms | ~0.11 ms |
| **ML-DSA-65 + Ed25519** | ~0.28 ms | ~1.18 ms | ~0.28 ms |
| **Key Rotation (10 keys)** | — | ~0.5 ms/rotation | — |

*تم القياس على Intel i7-12700H، 16GB RAM، Ubuntu 24.04*

---

## 🛡️ اعتبارات الأمان

### Memory Safety
- جميع الـ Rust wrappers تستخدم `Drop` trait للتنظيف التلقائي
- لا يوجد `unsafe` في الكود العام (public API)
- المؤشرات الخام (`*mut c_void`) محاطة بـ `NonNull` وتخفي عن المستخدم

### Key Management
- تدوير المفاتيح يتم في خيط خلفي منفصل مع `Mutex` للحماية
- تاريخ المفاتيح محدود بـ `max_key_history` (افتراضي 10)
- صفرنة الذاكرة (`zeroize`) عند حذف المفاتيح الحساسة

### Algorithm Agility
- جميع الخوارزميات قابلة للتكوين عبر `KemAlgorithm`/`SigAlgorithm` enums
- دعم إضافة خوارزميات جديدة دون كسر API
- التبديل بين Classical/PQC/Hybrid سلس

---

## 📦 النشر والتوزيع

### Cargo (Rust)

```toml
[package]
name = "cetuspqccore"
version = "0.1.0"
edition = "2021"
license = "MIT OR Apache-2.0"
repository = "https://github.com/cetuspqccore/cetuspqccore"

[lib]
name = "cetuspqccore"
crate-type = ["rlib", "staticlib", "cdylib"]
```

### System Package (Linux)

```bash
# Build installable artifacts
cargo build --workspace --release

# Install headers
sudo cp include/*.h /usr/local/include/
sudo cp target/release/libcetuspqccore_sys.a /usr/local/lib/
sudo cp target/release/libcetuspqccore_sys.so /usr/local/lib/
sudo ldconfig

# Install pkg-config
cat > /usr/local/lib/pkgconfig/cetuspqccore.pc << EOF
prefix=/usr/local
exec_prefix=\${prefix}
libdir=\${exec_prefix}/lib
includedir=\${prefix}/include

Name: cetuspqccore
Description: Hybrid PQC Cryptography Library
Version: 0.1.0
Libs: -L\${libdir} -lcetuspqccore_sys -loqs -lssl -lcrypto
Cflags: -I\${includedir}
EOF
```

---

## 🤝 المساهمة

```bash
# Fork & Clone
git clone https://github.com/yourfork/cetuspqccore.git

# Create feature branch
git checkout -b feature/amazing-feature

# Make changes, ensure tests pass
cargo test --workspace
cargo fmt --all
cargo clippy --workspace -- -D warnings

# Submit PR
git push origin feature/amazing-feature
```

### Code Style

- **Rust**: `rustfmt` + `clippy` (enforced in CI)
- **C**: `clang-format` (Google style)
- **Commits**: Conventional Commits (`feat:`, `fix:`, `docs:`, etc.)

---

## 📄 الترخيص

هذا المشروع مرخص تحت ترخيص مزدوج:

- **MIT License** - رخصة متساهلة للاستخدام التجاري
- **Apache License 2.0** - مع براءة اختراع صريحة

راجع ملف [`LICENSE-MIT`](LICENSE-MIT) و [`LICENSE-APACHE`](LICENSE-APACHE) للتفاصيل.

---

## 🙏 شكر وتقدير

- **[Open Quantum Safe (OQS)](https://openquantumsafe.org/)** - لـ liboqs و oqs-provider
- **[Rust Crypto](https://github.com/RustCrypto)** - للمكتبات التشفيرية الأساسية
- **[NIST PQC Standardization](https://csrc.nist.gov/projects/post-quantum-cryptography)** - لتوحيد خوارزميات ما بعد الكم
- **مجتمع التشفير المفتوح** - للمراجعة والمساهمات المستمرة

---

## 📞 التواصل والدعم

| القناة | الوصف |
|---------|-------|
| **GitHub Issues** | تقارير الأخطاء وطلبات الميزات |
| **GitHub Discussions** | أسئلة عامة ونقاشات تصميمية |
| **Email** | security@cetuspqccore.org (للثغرات الأمنية) |

---

<div align="center">

**مبني بـ ❤️ من قبل فريق CetusPQC**

*مستعد للعصر الكمي — اليوم*

</div>

---

*آخر تحديث: 2026-08-03 | الإصدار: 0.1.0*
