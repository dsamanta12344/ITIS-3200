# Lab02HashingProgram.py
# ITIS 3200/6200 - Hashing Demonstration Program
# Hashes files in a directory, saves to JSON, and can verify integrity later

import hashlib
import json
import os
import sys
from pathlib import Path
from datetime import datetime

HASH_ALGORITHM = "sha256"
HASH_TABLE_FILENAME = "file_hashes.json"


def hash_file(filepath: str) -> str:
    """Calculate SHA-256 hash of a file's contents."""
    sha256 = hashlib.sha256()
    
    try:
        with open(filepath, "rb") as f:
            # Read in chunks to handle large files efficiently
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256.update(byte_block)
        return sha256.hexdigest()
    except Exception as e:
        print(f"Error reading {filepath}: {e}")
        return ""


def traverse_directory(directory: str) -> dict:
    """
    Walk through the directory (non-recursively) and compute hashes for all files.
    Returns a dictionary: {relative_path: hash}
    """
    directory = Path(directory).resolve()
    
    if not directory.is_dir():
        print(f"Error: '{directory}' is not a valid directory")
        return {}
    
    hash_table = {}
    
    print(f"Scanning directory: {directory}")
    print("Hashing files...")
    
    for item in sorted(directory.iterdir()):  # sorted for consistent order
        if item.is_file():
            rel_path = str(item.relative_to(directory))
            file_hash = hash_file(str(item))
            if file_hash:
                hash_table[rel_path] = file_hash
                print(f"  Hashed: {rel_path}")
    
    return hash_table


def generate_table(directory: str) -> bool:
    """Generate hash table and save it as JSON."""
    hash_table = traverse_directory(directory)
    
    if not hash_table:
        print("No files were hashed. Hash table not created.")
        return False
    
    output_path = Path(directory) / HASH_TABLE_FILENAME
    
    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(hash_table, f, indent=4, sort_keys=True)
        print(f"\nHash table successfully generated!")
        print(f"Saved to: {output_path}")
        print(f"Total files hashed: {len(hash_table)}")
        return True
    except Exception as e:
        print(f"Error writing hash table: {e}")
        return False


def load_hash_table(directory: str) -> dict:
    """Load existing hash table from JSON file."""
    hash_file_path = Path(directory) / HASH_TABLE_FILENAME
    
    if not hash_file_path.is_file():
        print(f"Hash table not found: {hash_file_path}")
        print("You must generate a hash table first (option 1).")
        return {}
    
    try:
        with open(hash_file_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        print(f"Error reading hash table: {e}")
        return {}


def validate_hashes(directory: str):
    """Compare current files against stored hashes."""
    stored_hashes = load_hash_table(directory)
    if not stored_hashes:
        return
    
    directory = Path(directory).resolve()
    current_files = set()
    
    print(f"\nVerifying files in: {directory}")
    print("-" * 60)
    
    # Check existing files
    for item in directory.iterdir():
        if item.is_file() and item.name != HASH_TABLE_FILENAME:
            rel_path = str(item.relative_to(directory))
            current_files.add(rel_path)
            
            current_hash = hash_file(str(item))
            
            if rel_path in stored_hashes:
                if current_hash == stored_hashes[rel_path]:
                    print(f"VALID   | {rel_path}")
                else:
                    print(f"INVALID | {rel_path}  (contents changed)")
            else:
                print(f"NEW     | {rel_path}  (file added)")
    
    # Check for deleted files
    for stored_path in stored_hashes:
        if stored_path not in current_files:
            print(f"DELETED | {stored_path}  (file removed)")
    
    print("-" * 60)
    print("Verification complete.")


def main():
    print("=== File Hashing & Integrity Checker ===")
    print(f"Hash algorithm: {HASH_ALGORITHM.upper()}")
    print(f"Hash table file: {HASH_TABLE_FILENAME}")
    print("-" * 40)
    print("1) Generate new hash table")
    print("2) Verify hashes")
    print("0) Exit")
    
    try:
        choice = input("\nEnter your choice (0-2): ").strip()
    except KeyboardInterrupt:
        print("\nGoodbye.")
        return
    
    if choice == "0":
        print("Exiting.")
        return
    
    if choice not in ("1", "2"):
        print("Invalid choice. Please run again.")
        return
    
    try:
        dir_path = input("Enter directory path: ").strip()
        dir_path = os.path.expanduser(dir_path)  # support ~/
        dir_path = os.path.abspath(dir_path)
    except KeyboardInterrupt:
        print("\nCancelled.")
        return
    
    if not os.path.isdir(dir_path):
        print(f"Error: '{dir_path}' is not a valid directory")
        return
    
    if choice == "1":
        generate_table(dir_path)
    
    elif choice == "2":
        validate_hashes(dir_path)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nProgram terminated by user.")
    except Exception as e:
        print(f"Unexpected error: {e}")
        sys.exit(1)