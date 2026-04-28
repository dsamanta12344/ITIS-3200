import os
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.backends import default_backend

SALT_LEN   = 16
NONCE_LEN  = 16
KEY_LEN    = 32
ENC_SUFFIX = ".badenc"
SCRYPT_N   = 2 ** 14
SCRYPT_R   = 8
SCRYPT_P   = 1


def derive_key(password, salt):
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                 backend=default_backend())
    return kdf.derive(password)


def aes_ctr_crypt(key, nonce, data):
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce), backend=default_backend())
    op = cipher.encryptor()
    return op.update(data) + op.finalize()


def encrypt_file(input_path, password):
    plaintext   = read_file(input_path)
    salt        = os.urandom(SALT_LEN)
    nonce       = os.urandom(NONCE_LEN)
    key         = derive_key(password, salt)
    ciphertext  = aes_ctr_crypt(key, nonce, plaintext)
    output_path = input_path + ENC_SUFFIX
    with open(output_path, "wb") as f:
        f.write(salt + nonce + ciphertext)
    print(f"[+] Encrypted: {output_path}")


def decrypt_file(input_path, password):
    bundle      = read_file(input_path)
    salt        = bundle[:SALT_LEN]
    nonce       = bundle[SALT_LEN:SALT_LEN + NONCE_LEN]
    ciphertext  = bundle[SALT_LEN + NONCE_LEN:]
    key         = derive_key(password, salt)
    plaintext   = aes_ctr_crypt(key, nonce, ciphertext)
    output_path = input_path[:-len(ENC_SUFFIX)] if input_path.endswith(ENC_SUFFIX) else input_path + ".decrypted"
    write_file(output_path, plaintext)
    print(f"[+] Decrypted: {output_path} (no integrity check was performed)")


def read_file(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        sys.exit(f"[!] File not found: {path}")


def write_file(path, data):
    with open(path, "wb") as f:
        f.write(data)


def prompt_password(confirm=False):
    pw = input("Password: ")
    if confirm:
        pw2 = input("Confirm password: ")
        if pw != pw2:
            sys.exit("[!] Passwords do not match.")
    return pw.encode("utf-8")


def main():
    usage = "Usage: python insecure_no_tag.py [encrypt|decrypt] <file>"
    if len(sys.argv) != 3:
        sys.exit(usage)
    command, filepath = sys.argv[1], sys.argv[2]
    if command == "encrypt":
        encrypt_file(filepath, prompt_password(confirm=True))
    elif command == "decrypt":
        decrypt_file(filepath, prompt_password(confirm=False))
    else:
        sys.exit(usage)


if __name__ == "__main__":
    main()
