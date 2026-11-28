"""Measure ciphertext bit changes for every one-bit change to one AES block."""

import csv
from pathlib import Path
from statistics import mean, median, pstdev

from aes_core import encrypt_block, parse_hex_block

PLAINTEXT = "00112233445566778899aabbccddeeff"
KEY = "000102030405060708090a0b0c0d0e0f"
RESULTS_PATH = Path(__file__).with_name("analysis") / "avalanche_results.csv"


def hamming_distance(left: bytes, right: bytes) -> int:
    if len(left) != len(right):
        raise ValueError("Hamming distance requires values of equal length.")
    return sum((a ^ b).bit_count() for a, b in zip(left, right))


def main() -> None:
    plaintext = parse_hex_block(PLAINTEXT, "Plaintext")
    key = parse_hex_block(KEY, "Key")
    baseline, _, _ = encrypt_block(plaintext, key)
    rows = []

    for bit_index in range(128):
        changed_plaintext = bytearray(plaintext)
        byte_index, bit_in_byte = divmod(bit_index, 8)
        changed_plaintext[byte_index] ^= 1 << (7 - bit_in_byte)
        changed_ciphertext, _, _ = encrypt_block(bytes(changed_plaintext), key)
        rows.append({
            "plaintext_bit_flipped": bit_index,
            "byte_index": byte_index,
            "bit_in_byte_msb_first": bit_in_byte,
            "changed_ciphertext_bits": hamming_distance(baseline, changed_ciphertext),
        })

    RESULTS_PATH.parent.mkdir(exist_ok=True)
    with RESULTS_PATH.open("w", newline="", encoding="utf-8") as result_file:
        writer = csv.DictWriter(result_file, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    distances = [row["changed_ciphertext_bits"] for row in rows]
    print("AES-128 one-bit plaintext diffusion study")
    print(f"Plaintext            : {plaintext.hex()}")
    print(f"Key                  : {key.hex()}")
    print(f"Ciphertext baseline  : {baseline.hex()}")
    print(f"Input bit flips      : {len(rows)}")
    print(f"Minimum changed bits : {min(distances)} / 128")
    print(f"Maximum changed bits : {max(distances)} / 128")
    print(f"Mean changed bits    : {mean(distances):.2f} / 128 ({mean(distances) / 128:.1%})")
    print(f"Median changed bits  : {median(distances):.1f} / 128")
    print(f"Population std. dev. : {pstdev(distances):.2f} bits")
    print(f"Per-bit results      : {RESULTS_PATH.relative_to(Path(__file__).parent)}")
    print("Scope note: statistics describe these 128 flips for this fixed plaintext and key only.")


if __name__ == "__main__":
    main()
