"""Measure ciphertext bit changes for every one-bit change to one AES block."""

import csv
from pathlib import Path
from statistics import mean, median, pstdev

from aes_core import encrypt_block, parse_hex_block

PLAINTEXT = "00112233445566778899aabbccddeeff"
KEY = "000102030405060708090a0b0c0d0e0f"
RESULTS_PATH = Path(__file__).with_name("analysis") / "avalanche_results.csv"
PLOT_PATH = Path(__file__).with_name("analysis") / "avalanche_plot.svg"


def hamming_distance(left: bytes, right: bytes) -> int:
    if len(left) != len(right):
        raise ValueError("Hamming distance requires values of equal length.")
    return sum((a ^ b).bit_count() for a, b in zip(left, right))


def write_plot(distances: list[int]) -> None:
    """Write a dependency-free SVG chart of per-bit ciphertext changes."""
    width, height = 920, 430
    left, top, plot_width, plot_height = 76, 62, 810, 285
    average = mean(distances)
    elements = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">',
        '<title id="title">Ciphertext bits changed after flipping each plaintext bit</title>',
        '<desc id="desc">128 vertical bars show changed ciphertext bits for one fixed plaintext and key. The dashed horizontal line marks the mean.</desc>',
        '<rect width="100%" height="100%" fill="#f1ece2"/>',
        '<text x="76" y="32" font-family="Arial, sans-serif" font-size="19" font-weight="bold" fill="#171615">AES-128 diffusion: one-bit plaintext changes</text>',
    ]
    for tick in (0, 32, 64, 96, 128):
        y = top + plot_height * (1 - tick / 128)
        elements.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + plot_width}" y2="{y:.1f}" stroke="#c9c1b4" stroke-width="1"/>')
        elements.append(f'<text x="{left - 12}" y="{y + 4:.1f}" text-anchor="end" font-family="Arial" font-size="12" fill="#6b6760">{tick}</text>')
    bar_width = plot_width / len(distances)
    for index, count in enumerate(distances):
        bar_height = plot_height * count / 128
        x = left + index * bar_width + 0.5
        y = top + plot_height - bar_height
        elements.append(f'<rect x="{x:.2f}" y="{y:.2f}" width="{max(1, bar_width - 1):.2f}" height="{bar_height:.2f}" fill="#c74b2b"><title>Input bit {index}: {count} output bits changed</title></rect>')
    mean_y = top + plot_height * (1 - average / 128)
    elements.append(f'<line x1="{left}" y1="{mean_y:.1f}" x2="{left + plot_width}" y2="{mean_y:.1f}" stroke="#171615" stroke-width="2" stroke-dasharray="7 5"/>')
    elements.append(f'<text x="{left + plot_width - 4}" y="{mean_y - 7:.1f}" text-anchor="end" font-family="Arial" font-size="12" fill="#171615">Mean: {average:.2f}</text>')
    for tick in range(0, 129, 16):
        x = left + plot_width * tick / 128
        elements.append(f'<text x="{x:.1f}" y="{top + plot_height + 22}" text-anchor="middle" font-family="Arial" font-size="11" fill="#6b6760">{tick}</text>')
    elements.extend([
        f'<text x="{left + plot_width / 2:.1f}" y="{height - 35}" text-anchor="middle" font-family="Arial" font-size="13" fill="#171615">Plaintext bit flipped (index 0 = first byte, most-significant bit)</text>',
        f'<text transform="translate(22 {top + plot_height / 2}) rotate(-90)" text-anchor="middle" font-family="Arial" font-size="13" fill="#171615">Ciphertext bits changed (out of 128)</text>',
        '</svg>',
    ])
    PLOT_PATH.write_text("\n".join(elements) + "\n", encoding="utf-8")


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
    write_plot(distances)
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
    print(f"Plot                 : {PLOT_PATH.relative_to(Path(__file__).parent)}")
    print("Scope note: statistics describe these 128 flips for this fixed plaintext and key only.")


if __name__ == "__main__":
    main()
