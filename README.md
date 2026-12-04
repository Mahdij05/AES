# AES-128 & SHA-256

A simple Python implementation of **AES-128** encryption/decryption in **ECB** and **CBC** modes, paired with **SHA-256** hash verification.

## Features

- **AES-128 (ECB & CBC):** Encrypts and decrypts a plaintext (≥ 48 bytes with two identical 16-byte blocks) using a 128-bit key via `PyCryptodome`.
- **Integrity Verification:** Computes the **SHA-256** hash (`hashlib`) before encryption and verifies correctness after decryption via both direct plaintext comparison and hash comparison.
- **Hexadecimal Output:** Prints the ciphertext, CBC initialization vector (`IV`), and SHA-256 hashes in hex format.
- **CBC 1-Bit IV Flip Test:** Decrypts CBC ciphertext with a single bit flipped in the `IV` and counts the differing bits (out of 256) in the resulting SHA-256 hash.

## Usage

```bash
pip install pycryptodome
python aes.py
```
