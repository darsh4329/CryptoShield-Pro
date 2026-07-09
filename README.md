# CryptoShield Pro 🛡️
[![Python Version](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Cryptography](https://img.shields.io/badge/cryptography-PyCryptodome-orange.svg)](https://pycryptodome.readthedocs.io/)
[![GUI Framework](https://img.shields.io/badge/UI-ttkbootstrap-cyan.svg)](https://ttkbootstrap.readthedocs.io/)

CryptoShield Pro is an industry-grade, educational cryptography suite designed to demonstrate modern, highly secure cryptographic primitives, secure communication envelopes, and zero-knowledge storage mechanisms. 

It features a modern, responsive, and dark-themed Graphical User Interface built with `tkinter` and `ttkbootstrap`, combined with robust backend calculations powered by `PyCryptodome`. It is built to serve as a standout addition to a cybersecurity portfolio, showcasing secure software development practices and cryptosystem design.

---

## 📖 Table of Contents
1. [Core Features](#-core-features)
2. [Security Architecture & Primitives](#-security-architecture--primitives)
3. [Installation & Setup](#-installation--setup)
4. [Usage Guide](#-usage-guide)
5. [Project Structure](#-project-structure)
6. [Future Improvements](#-future-improvements)
7. [Visual Demo & Screenshots](#-visual-demo--screenshots)

---

## ⚡ Core Features

* **Symmetric Encryption Panel**: AES-GCM (128, 192, and 256 bits) file/text encryption with secure random nonces and authenticated tag validation.
* **Asymmetric Encryption Envelope**: RSA-OAEP key pair generator (2048 to 4096 bits) and envelope packaging for secure message transit.
* **Digital Signatures (RSA-PSS)**: Signature signing and verification with SHA-256 and Probabilistic Signature Scheme padding.
* **File & Text Hashing**: Memory-efficient stream-based file hashing (processed in 64KB chunks to prevent RAM starvation) with SHA-256/SHA-512.
* **Zero-Knowledge Secure Vault**: Credentials and notes database stored in SQLite. Master password key is derived using PBKDF2-HMAC-SHA256 (100,000 iterations). Row-level data is fully encrypted with AES-256-GCM.
* **Directory Integrity Checker**: Scans directories recursively, computes SHA-256 baselines, saves snapshots to JSON, and conducts live audits to detect added, modified, or deleted files.
* **Anti-Forensic File Shredder**: Overwrites data in three distinct passes (0x00, 0xFF, random bytes), syncs write buffers to disk (`os.fsync`), truncates the file to 0 bytes, and renames it randomly before removal.
* **Password Strength Analyzer**: Evaluates Shannon entropy ($E = L \log_2 R$) of passwords and checks rule-based complexity constraints, providing live gauge progressbar feedback.
* **Live Benchmarking Suite**: Tests symmetric speeds (AES), hashing speeds (SHA), and asymmetric rates (RSA sign/verify), rendering results on custom Tkinter Canvas charts.
* **Professional PDF Audits**: Generates detailed PDF reports of system operations, audit logs, and vault/integrity statistics using `ReportLab`.

---

## 🛡️ Security Architecture & Primitives

```mermaid
graph TD
    User([Master Password]) --> PBKDF2[PBKDF2-HMAC-SHA256]
    PBKDF2 --> |100,000 Iterations| Key256[AES-256 Master Key]
    
    Database[(Encrypted SQLite DB)] --> |Decrypt Row| GCM[AES-256-GCM Decrypt]
    Key256 --> GCM
    GCM --> Plaintext[Decrypted Credentials in RAM]
    
    File([Source File]) --> |AES-256 Key| AES_Enc[AES-GCM Encrypted Data]
    AES_Key[Random AES Key] --> |RSA Public Key| RSA_Wrap[RSA-OAEP Wrap Key]
    
    AES_Enc --> Pack[Binary Cryptographic Envelope]
    RSA_Wrap --> Pack
    Pack --> OutputFile([.crypt Envelope File])
```

1. **Defense In Depth**: Plaintext inputs are validated to avoid buffer overflows or logical errors. File operations block overwrites by ensuring source and destination files differ.
2. **Zero-Knowledge Principle**: The vault database does not store the master password. Key verification is executed via an encrypted verifier token. Wiping the vault session clears the key from memory.
3. **FIPS-140-2 Compliance Primitives**: Employs secure entropy sources (`secrets` library wraps OS-provided `/dev/urandom` or CryptGenRandom).

---

## ⚙️ Installation & Setup

### Prerequisites
* **Python 3.12+** installed on your system.
* **Tkinter** (usually pre-bundled with Python installations. On Linux, install via `sudo apt-get install python3-tk`).

### Step-by-Step Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/yourusername/cryptoshield-pro.git
   cd cryptoshield-pro
   ```

2. **Create a Virtual Environment** (Recommended):
   ```bash
   # On Windows
   python -m venv venv
   .\venv\Scripts\activate

   # On macOS/Linux
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install Dependencies**:
   ```bash
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

---

## 🚀 Usage Guide

Launch the main application dashboard:
```bash
python main.py
```

### Main Modules Walkthrough
* **Dashboard**: Displays live statistics cards, the real-time scrolling system audit log feed, and the PDF generator trigger.
* **AES Encryption**: Encrypt/decrypt messages or files, generate new secure keys, or load/export key files.
* **RSA Encryption**: Generate private/public keys, view fingerprints, and encrypt/decrypt asymmetric payloads.
* **SHA Hashing**: Calculate digests for text or files, with easy copy-to-clipboard and export options.
* **Digital Signatures**: Sign files/texts using RSA-PSS and verify matching authenticity.
* **Hybrid Encryption**: Package files into secure asymmetric envelopes and unpack them.
* **Integrity Checker**: Setup folder snapshots, load baselines, and verify directories for tampering.
* **Secure Vault**: Set a master password, unlock the database, and run full CRUD credential management.
* **Settings**: Configure visual themes (Cyborg, Darkly, Superhero, Cosmo, etc.), change language locales, clear logs, or wipe databases.

---

## 📂 Project Structure

```text
cryptoshield-pro/
│
├── main.py                   # Main entry point of the application
├── requirements.txt           # Python package dependencies
├── README.md                  # Project documentation
│
├── cryptoshield/              # Core application package
│   ├── __init__.py            # Package initialization & ttkbootstrap monkeypatches
│   ├── config.py              # Application settings, directories, and database paths
│   ├── logger.py              # Real-time secure logging engine
│   │
│   ├── crypto/                # Cryptographic operation backends
│   │   ├── aes.py             # AES-GCM symmetric encryption implementation
│   │   ├── hashing.py         # SHA-256 / SHA-512 text & file stream hashing
│   │   ├── hybrid.py          # Asymmetric envelope packager (RSA-OAEP + AES-GCM)
│   │   ├── rsa.py             # RSA-OAEP key pair generator and envelope logic
│   │   ├── signatures.py      # RSA-PSS signature sign & verification engine
│   │   └── vault.py           # SQLite PBKDF2 + AES-256-GCM Vault backend
│   │
│   ├── gui/                   # User Interface layout & styling
│   │   ├── __init__.py
│   │   ├── app.py             # Main window layout, sidebar, status bar, and logs view
│   │   ├── styles.py          # Custom GUI widgets (Canvas stats cards)
│   │   └── pages/             # Individual module view pages
│   │       ├── dashboard.py
│   │       ├── aes_page.py
│   │       ├── rsa_page.py
│   │       └── ...
│   │
│   └── utils/                 # Utility helper modules
│       ├── i18n.py            # Internationalization & translations controller
│       ├── password_analyzer.py # Entropy-based password strength analyzer
│       ├── pdf_generator.py   # ReportLab PDF audit reporter
│       └── shredder.py        # 3-Pass secure file shredder
│
└── tests/                     # Automated testing suite
    ├── test_aes.py
    ├── test_rsa.py
    └── ...
```

---

## 📈 Future Improvements
* **Hardware Token integration**: Integrate YubiKey or HSM support for storing RSA private keys.
* **Secure Memory Scrubbing**: Ensure all decrypted strings in RAM are overwritten immediately after use to prevent memory dumping attacks.
* **Multi-user access levels**: Implement Role-Based Access Control (RBAC) inside the Vault.

---

## 🖼️ Visual Demo & Screenshots

Here is a visual walk-through of the application modules.
*(Place your screenshots in the `docs/screenshots/` directory to display them here)*

### 1. Application Dashboard
The command center displays system usage statistics, active security status, and a real-time system audit feed.

<img width="1913" height="999" alt="Dashboard" src="https://github.com/user-attachments/assets/4e5c12a8-262d-42a3-8f83-228472e19e05" />

---

### 2. Zero-Knowledge Credentials Vault
Secured by PBKDF2-HMAC-SHA256 master key derivation and row-level AES-256-GCM encryption. Includes an interactive password complexity gauge.

 <img width="1896" height="944" alt="Vault" src="https://github.com/user-attachments/assets/55d458f2-88c4-49ff-b653-f547dee09cc9" />

---

### 3. Asymmetric Envelope Messaging (RSA)
Demonstrating secure key-pair generation (up to 4096 bits) and RSA-OAEP payload encapsulation.

<img width="1915" height="1000" alt="rsa" src="https://github.com/user-attachments/assets/600229f7-896b-40cd-afda-160dc947b894" />
---

### 4. Hash

<img width="1908" height="997" alt="hash" src="https://github.com/user-attachments/assets/4e2a1f6c-6f10-40cd-b001-320e140ff062" />
---

### 5. Directory Integrity Audits
Establishes recursive folder hash baselines and detects alterations (additions, modifications, deletions) in real time.

<img width="1897" height="971" alt="integrity" src="https://github.com/user-attachments/assets/45cc4b84-f9ca-4e45-88ac-301213680f15" />
---
---
