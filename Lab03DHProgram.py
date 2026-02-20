"""
Lab 03 - The Stateful Interceptor
Simulates a secure DH communication session and a MITM attack by Mallory.
"""

import hashlib
import os

# ─── DH Parameters (RFC 3526 Group 14, 2048-bit) ────────────────────────────
DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
DH_G = 2


# ─── SecurePRNG ──────────────────────────────────────────────────────────────
class SecurePRNG:
    """
    A stateful PRNG seeded by the DH shared secret.
    Uses SHA-256 to produce keystream bytes and updates state after each block
    to ensure rollback resistance.
    """

    def __init__(self, shared_secret: int):
        # Convert the shared secret integer to a 32-byte seed via SHA-256
        secret_bytes = shared_secret.to_bytes(
            (shared_secret.bit_length() + 7) // 8, byteorder="big"
        )
        self.state: bytes = hashlib.sha256(secret_bytes).digest()  # 32-byte state

    def generate(self, n: int) -> bytes:
        """Produce n pseudorandom bytes, updating state after each 32-byte block."""
        output = b""
        while len(output) < n:
            # Hash current state to produce a keystream block
            block = hashlib.sha256(self.state).digest()
            output += block
            # Update state (rollback resistance): hash the block to advance state
            self.state = hashlib.sha256(b"STATE" + block).digest()
        return output[:n]


# ─── Stream Cipher ───────────────────────────────────────────────────────────
def stream_cipher(prng: SecurePRNG, data: bytes) -> bytes:
    """XOR data with PRNG keystream."""
    keystream = prng.generate(len(data))
    return bytes(a ^ b for a, b in zip(data, keystream))


# ─── Entity (Alice / Bob) ────────────────────────────────────────────────────
class Entity:
    def __init__(self, name: str):
        self.name = name
        # Generate a random private key (256-bit)
        self.private_key: int = int.from_bytes(os.urandom(32), byteorder="big")
        # Compute public key: g^private mod p
        self.public_key: int = pow(DH_G, self.private_key, DH_P)
        self.prng: SecurePRNG | None = None

    def get_public_hex(self) -> str:
        """Return public key as a hex string (already implemented – do not change)."""
        return hex(self.public_key)

    def establish_session(self, other_public_hex: str):
        """Calculate shared secret from the received public key and seed PRNG."""
        other_public = int(other_public_hex, 16)
        shared_secret = pow(other_public, self.private_key, DH_P)
        self.prng = SecurePRNG(shared_secret)
        print(f"[{self.name}] Session established. Shared secret (first 16 bytes): "
              f"{shared_secret.to_bytes((shared_secret.bit_length()+7)//8, 'big')[:16].hex()}...")


# ─── Mallory (Active Adversary / MITM) ───────────────────────────────────────
class Mallory:
    def __init__(self):
        self.name = "Mallory"
        # Mallory's own DH key pair
        self.private_key: int = int.from_bytes(os.urandom(32), byteorder="big")
        self.public_key: int = pow(DH_G, self.private_key, DH_P)

        # PRNGs shared with Alice and Bob respectively
        self.alice_prng: SecurePRNG | None = None
        self.bob_prng: SecurePRNG | None = None

        # Store the real public keys sent by Alice and Bob (not used for crypto here)
        self.alice_real_pub_hex: str | None = None
        self.bob_real_pub_hex: str | None = None

    def get_public_hex(self) -> str:
        return hex(self.public_key)

    def intercept(self, sender: str, message_type: str, data):
        """
        Central interception method.

        message_type == 'key'       → intercept key exchange
        message_type == 'ciphertext' → intercept encrypted message
        """
        if message_type == "key":
            # ── Key exchange interception ──────────────────────────────────
            real_pub_hex: str = data  # the real public key from sender

            if sender == "Alice":
                self.alice_real_pub_hex = real_pub_hex
                # Establish shared secret with Alice using Alice's real key
                alice_shared = pow(int(real_pub_hex, 16), self.private_key, DH_P)
                self.alice_prng = SecurePRNG(alice_shared)
                print(f"[Mallory] Intercepted Alice's public key. "
                      f"Established secret with Alice.")
            elif sender == "Bob":
                self.bob_real_pub_hex = real_pub_hex
                # Establish shared secret with Bob using Bob's real key
                bob_shared = pow(int(real_pub_hex, 16), self.private_key, DH_P)
                self.bob_prng = SecurePRNG(bob_shared)
                print(f"[Mallory] Intercepted Bob's public key. "
                      f"Established secret with Bob.")

            # Return Mallory's own public key to the other party
            return self.get_public_hex()

        elif message_type == "ciphertext":
            # ── Encrypted message interception ────────────────────────────
            ciphertext: bytes = data

            # 1. Decrypt using the PRNG shared with Alice
            plaintext_bytes = stream_cipher(self.alice_prng, ciphertext)
            original_message = plaintext_bytes.decode()
            print(f"[Mallory] Decrypted Alice's message: \"{original_message}\"")

            # 2. Modify the message (replace first word with "COMPROMISED")
            words = original_message.split()
            words[0] = "COMPROMISED"
            modified_message = " ".join(words)
            print(f"[Mallory] Modified message:           \"{modified_message}\"")

            # 3. Re-encrypt using the PRNG shared with Bob
            new_ciphertext = stream_cipher(self.bob_prng, modified_message.encode())
            return new_ciphertext


# ─── Network helpers ──────────────────────────────────────────────────────────
class Network:
    """A simple pass-through network (no interception)."""

    def send_key(self, sender_pub_hex: str) -> str:
        """Forward the public key unchanged."""
        return sender_pub_hex

    def send_message(self, ciphertext: bytes) -> bytes:
        """Forward the ciphertext unchanged."""
        return ciphertext


class MITMNetwork:
    """A network with Mallory plugged in."""

    def __init__(self, mallory: Mallory):
        self.mallory = mallory

    def alice_sends_key(self, alice_pub_hex: str) -> str:
        """Mallory intercepts Alice's key, returns Mallory's key to Bob."""
        return self.mallory.intercept("Alice", "key", alice_pub_hex)

    def bob_sends_key(self, bob_pub_hex: str) -> str:
        """Mallory intercepts Bob's key, returns Mallory's key to Alice."""
        return self.mallory.intercept("Bob", "key", bob_pub_hex)

    def alice_sends_message(self, ciphertext: bytes) -> bytes:
        """Mallory intercepts, decrypts, modifies, and re-encrypts the message."""
        return self.mallory.intercept("Alice", "ciphertext", ciphertext)


# ─── Main ─────────────────────────────────────────────────────────────────────
def main():
    # ── Modify only this line ──────────────────────────────────────────────
    message = "We are meeting at 10am tomorrow."
    # ──────────────────────────────────────────────────────────────────────

    print("=" * 65)
    print("  SCENARIO A: Secure Communication (No Interception)")
    print("=" * 65)

    alice = Entity("Alice")
    bob = Entity("Bob")

    # Step 1 & 2: Key generation and exchange via network
    print("\n[Step 1-2] Alice and Bob generate keys and exchange via Network.")
    net = Network()
    alice_pub_for_bob = net.send_key(alice.get_public_hex())
    bob_pub_for_alice = net.send_key(bob.get_public_hex())

    # Step 3: Establish sessions (calculate shared secrets)
    print("\n[Step 3] Establishing sessions...")
    alice.establish_session(bob_pub_for_alice)
    bob.establish_session(alice_pub_for_bob)

    # Step 4: Alice encrypts the message
    print("\n[Step 4] Alice encrypts the message.")
    plaintext_bytes = message.encode()
    ciphertext = stream_cipher(alice.prng, plaintext_bytes)
    print(f"[Alice]   Plaintext  : \"{message}\"")
    print(f"[Alice]   Ciphertext : {ciphertext.hex()}")

    # Send over network and Bob decrypts
    received_ciphertext = net.send_message(ciphertext)

    # Step 5: Bob decrypts
    print("\n[Step 5] Bob decrypts the message.")
    decrypted_bytes = stream_cipher(bob.prng, received_ciphertext)
    decrypted_message = decrypted_bytes.decode()
    print(f"[Bob]     Decrypted  : \"{decrypted_message}\"")
    print(f"\n✅ Messages match: {message == decrypted_message}")

    # ── Scenario B ────────────────────────────────────────────────────────
    print("\n" + "=" * 65)
    print("  SCENARIO B: MITM Attack (Mallory Intercepts)")
    print("=" * 65)

    alice2 = Entity("Alice")
    bob2 = Entity("Bob")
    mallory = Mallory()
    mitm_net = MITMNetwork(mallory)

    # Step 1-2: Mallory intercepts the key exchange
    print("\n[Step 1-2] Mallory is plugged into the Network.")
    alice_pub_sent = alice2.get_public_hex()
    bob_pub_sent = bob2.get_public_hex()

    # Alice sends her key → Mallory intercepts → Bob receives Mallory's key
    bob_receives = mitm_net.alice_sends_key(alice_pub_sent)
    # Bob sends his key → Mallory intercepts → Alice receives Mallory's key
    alice_receives = mitm_net.bob_sends_key(bob_pub_sent)

    # Step 3: Alice and Bob establish sessions with Mallory (not each other)
    print("\n[Step 3] Alice and Bob establish sessions (unaware they talk to Mallory).")
    alice2.establish_session(alice_receives)   # Alice ↔ Mallory
    bob2.establish_session(bob_receives)       # Bob   ↔ Mallory

    # Step 4: Alice encrypts and sends; Mallory intercepts, modifies, re-encrypts
    print("\n[Step 4] Alice encrypts her message and sends it.")
    plaintext_bytes2 = message.encode()
    ciphertext2 = stream_cipher(alice2.prng, plaintext_bytes2)
    print(f"[Alice]   Plaintext  : \"{message}\"")
    print(f"[Alice]   Ciphertext : {ciphertext2.hex()}")

    print("\n[Mallory intercepts the ciphertext...]")
    tampered_ciphertext = mitm_net.alice_sends_message(ciphertext2)

    # Step 5: Bob decrypts the tampered message
    print("\n[Step 5] Bob decrypts the (tampered) message.")
    decrypted_bytes2 = stream_cipher(bob2.prng, tampered_ciphertext)
    bob_message = decrypted_bytes2.decode()
    print(f"[Bob]     Decrypted  : \"{bob_message}\"")
    print(f"\n⚠️  Bob received a MODIFIED message without any errors!")
    print(f"    Original : \"{message}\"")
    print(f"    Received : \"{bob_message}\"")


if __name__ == "__main__":
    main()
