import sys


def tamper(path, offset=32, num_bytes=4):
    with open(path, "rb") as f:
        data = bytearray(f.read())

    if offset + num_bytes > len(data):
        sys.exit(f"[!] File too small to tamper at offset {offset}.")

    print(f"[+] Tampering with: {path}")
    print(f"[+] Bytes before:   {data[offset:offset+num_bytes].hex()}")

    for i in range(offset, offset + num_bytes):
        data[i] ^= 0xFF

    print(f"[+] Bytes after:    {data[offset:offset+num_bytes].hex()}")

    with open(path, "wb") as f:
        f.write(data)

    print(f"[+] Done. File has been modified.")


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python tamper.py <file>")
    tamper(sys.argv[1])


if __name__ == "__main__":
    main()
