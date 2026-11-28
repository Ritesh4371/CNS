"""Check the AES-128 implementation against NIST FIPS-197 Appendix C.1."""

from aes_core import encrypt_block, parse_hex_block

PLAINTEXT = "00112233445566778899aabbccddeeff"
KEY = "000102030405060708090a0b0c0d0e0f"
EXPECTED = "69c4e0d86a7b0430d8cdb78070b4c55a"


def main() -> None:
    ciphertext, trace, round_keys = encrypt_block(
        parse_hex_block(PLAINTEXT, "Plaintext"),
        parse_hex_block(KEY, "Key"),
    )
    actual = ciphertext.hex()
    print("NIST FIPS-197 Appendix C.1 AES-128 known-answer check")
    print(f"Plaintext : {PLAINTEXT}")
    print(f"Key       : {KEY}")
    print(f"Expected  : {EXPECTED}")
    print(f"Actual    : {actual}")
    print(f"Trace     : {len(trace)} states; {len(round_keys)} round keys")
    if actual != EXPECTED:
        raise SystemExit("FAIL: ciphertext does not match the NIST expected value")
    if len(trace) != 41 or len(round_keys) != 11:
        raise SystemExit("FAIL: unexpected trace or round-key count")
    print("PASS: ciphertext matches the NIST vector")


if __name__ == "__main__":
    main()
