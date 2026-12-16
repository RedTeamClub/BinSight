# BinSight — Native Rust PE/ELF Exploit-Mitigation Analyzer

<p align="center">
  <img src="https://github.com/RedTeamClub/BinSight/actions/workflows/ci.yml/badge.svg" alt="CI" />
  <img src="https://img.shields.io/badge/Rust-1.75%2B-orange.svg?logo=rust" alt="Rust" />
  <img src="https://img.shields.io/badge/Dependencies-Zero%20(Stdlib)-2ea44f.svg" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" />
</p>

**BinSight** is a zero-dependency **Rust** binary security analyzer that inspects **Windows PE (`.exe`/`.dll`)** and **Linux ELF** executables at the byte level for exploit mitigations and suspicious section permissions.

---

## Checks

| Format | Mitigations & Indicators |
| :--- | :--- |
| **PE (Windows)** | `ASLR` (`DYNAMIC_BASE`), `DEP/NX` (`NX_COMPAT`), `CFG` (`GUARD_CF`), `No-SEH`, Authenticode Directory, `RWE` (Writable + Executable) sections |
| **ELF (Linux)** | `PIE` (`ET_DYN`), `NX` (`PT_GNU_STACK`), `RELRO` (`PT_GNU_RELRO`), Stack Canary (`__stack_chk_fail`) |

---

## Quick Start

```bash
git clone https://github.com/RedTeamClub/BinSight.git
cd BinSight

cargo build --release
./target/release/binsight /path/to/binary --json
```

### Run Tests

```bash
cargo test
```

---

Maintained by **Jeet Chaudhary**
