"""Measure AES ciphertext changes after flipping one plaintext bit.

This is an educational experiment, not a cryptographic security test.
"""

from aes_core import encrypt_block, parse_hex_block

PLAINTEXT = "00112233445566778899aabbccddeeff"
KEY = "000102030405060708090a0b0c0d0e0f"
FLIPPED_BIT = 0  # Most-significant bit of the first plaintext byte.


def hamming_distance(left: bytes, right: bytes) -> int:
    """Count differing bits in two byte strings of equal length."""
    if len(left) != len(right):
        raise ValueError("Hamming distance requires values of equal length.")
    return sum((a ^ b).bit_count() for a, b in zip(left, right))


def main() -> None:
    plaintext = parse_hex_block(PLAINTEXT, "Plaintext")
    key = parse_hex_block(KEY, "Key")
    changed_plaintext = bytearray(plaintext)
    byte_index, bit_in_byte = divmod(FLIPPED_BIT, 8)
    changed_plaintext[byte_index] ^= 1 << (7 - bit_in_byte)

    baseline, _, _ = encrypt_block(plaintext, key)
    changed, _, _ = encrypt_block(bytes(changed_plaintext), key)
    changed_bits = hamming_distance(baseline, changed)

    print("AES-128 one-bit plaintext change analysis")
    print(f"Key                  : {key.hex()}")
    print(f"Original plaintext   : {plaintext.hex()}")
    print(f"Changed plaintext    : {bytes(changed_plaintext).hex()}")
    print(f"Original ciphertext  : {baseline.hex()}")
    print(f"Changed ciphertext   : {changed.hex()}")
    print(f"Different output bits: {changed_bits} / 128 ({changed_bits / 128:.1%})")
    print("Interpretation: this single example illustrates diffusion; it is not a security proof.")


if __name__ == "__main__":
    main()
