# Secure File Encryption Tool
ITIS 3200 Course Project

This project is a command-line tool that encrypts and decrypts files using a password. It uses AES-256-GCM, which handles both encryption and integrity checking. We also included a broken version to demonstrate what goes wrong when integrity protection is missing.

## Setup

```
pip install cryptography
```

## Files

- `secure_encrypt.py` — secure version using AES-256-GCM with a random nonce
- `insecure_no_tag.py` — broken: no integrity check (AES-CTR, no authentication tag)
- `tamper.py` — simulates an attacker flipping bytes in an encrypted file

---

## Test Case 1 — Normal Encrypt / Decrypt (Success)

This shows the secure version working correctly end-to-end.

**Step 1 — Create a test file:**
```
echo "This is my secret document." > secret.txt
```

**Step 2 — Encrypt it:**
```
python secure_encrypt.py encrypt secret.txt
```

Expected output:
```
Password:
Confirm password:
[+] Encrypted: secret.txt
[+] Output:    secret.txt.enc
```

**Step 3 — Decrypt it:**
```
python secure_encrypt.py decrypt secret.txt.enc
```

Expected output:
```
Password:
[+] Integrity check PASSED
[+] Decrypted: secret.txt
```

The decrypted file will contain the original content unchanged.

---

## Test Case 2 — Tamper Detection with Secure Version (Success)

This shows that the secure version catches file tampering and refuses to decrypt.

**Step 1 — Encrypt:**
```
python secure_encrypt.py encrypt secret.txt
```

**Step 2 — Simulate an attacker flipping bytes:**
```
python tamper.py secret.txt.enc
```

Expected output:
```
[+] Tampering with: secret.txt.enc
[+] Bytes before:   xxxxxxxx
[+] Bytes after:    yyyyyyyy
[+] Done. File has been modified.
```

**Step 3 — Try to decrypt:**
```
python secure_encrypt.py decrypt secret.txt.enc
```

Expected output:
```
Password:
[!] DECRYPTION FAILED: file has been tampered with or the password is wrong.
```

The file is rejected. The authentication tag check catches the modification before any data is returned.

---

## Test Case 3 — Insecure Version Silently Accepts Tampered Data (Failure Case)

This shows that without an authentication tag, tampering goes completely undetected. The file appears to decrypt successfully, but the content is silently corrupted.

**Step 1 — Encrypt with the insecure version:**
```
python insecure_no_tag.py encrypt secret.txt
```

**Step 2 — Tamper:**
```
python tamper.py secret.txt.badenc
```

Expected output:
```
[+] Tampering with: secret.txt.badenc
[+] Bytes before:   xxxxxxxx
[+] Bytes after:    yyyyyyyy
[+] Done. File has been modified.
```

**Step 3 — Decrypt:**
```
python insecure_no_tag.py decrypt secret.txt.badenc
```

Expected output:
```
Password:
[+] Decrypted: secret.txt (no integrity check was performed)
```

The decryption completes without error, but the recovered file contains corrupted data. The user has no way of knowing the file was modified.
