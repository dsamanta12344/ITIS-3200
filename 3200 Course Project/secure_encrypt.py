import os
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend

SALT_LEN   = 16
NONCE_LEN  = 12
KEY_LEN    = 32
ENC_SUFFIX = ".enc"
SCRYPT_N   = 2 ** 14
SCRYPT_R   = 8
SCRYPT_P   = 1


def derive_key(password, salt):
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                 backend=default_backend())
    return kdf.derive(password)


def encrypt_file(input_path, password):
    plaintext  = read_file(input_path)
    salt       = os.urandom(SALT_LEN)
    nonce      = os.urandom(NONCE_LEN)
    key        = derive_key(password, salt)
    aesgcm     = AESGCM(key)
    ct_and_tag = aesgcm.encrypt(nonce, plaintext, None)
    output_path = input_path + ENC_SUFFIX
    with open(output_path, "wb") as f:
        f.write(salt + nonce + ct_and_tag)
    print(f"[+] Encrypted: {input_path}")
    print(f"[+] Output:    {output_path}")


def decrypt_file(input_path, password):
    bundle     = read_file(input_path)
    salt       = bundle[:SALT_LEN]
    nonce      = bundle[SALT_LEN:SALT_LEN + NONCE_LEN]
    ct_and_tag = bundle[SALT_LEN + NONCE_LEN:]
    key        = derive_key(password, salt)
    aesgcm     = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ct_and_tag, None)
    except InvalidTag:
        sys.exit("[!] DECRYPTION FAILED: file has been tampered with or the password is wrong.")
    output_path = input_path[:-len(ENC_SUFFIX)] if input_path.endswith(ENC_SUFFIX) else input_path + ".decrypted"
    write_file(output_path, plaintext)
    print(f"[+] Integrity check PASSED")
    print(f"[+] Decrypted: {output_path}")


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
    usage = "Usage: python secure_encrypt.py [encrypt|decrypt] <file>"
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
