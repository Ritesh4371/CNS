"""Check the AES-128 implementation against NIST FIPS-197 Appendix C.1."""

from aes_core import encrypt_block, parse_hex_block

PLAINTEXT = "00112233445566778899aabbccddeeff"
KEY = "000102030405060708090a0b0c0d0e0f"
EXPECTED = "69c4e0d86a7b0430d8cdb78070b4c55a"

# NIST SP 800-38A, Appendix F.1.1 ECB-AES128.Encrypt.
SP800_38A_KEY = "2b7e151628aed2a6abf7158809cf4f3c"
SP800_38A_VECTORS = (
    ("6bc1bee22e409f96e93d7e117393172a", "3ad77bb40d7a3660a89ecaf32466ef97"),
    ("ae2d8a571e03ac9c9eb76fac45af8e51", "f5d3d58503b9699de785895a96fdbaaf"),
    ("30c81c46a35ce411e5fbc1191a0a52ef", "43b1cd7f598ece23881b00e3ed030688"),
    ("f69f2445df4f9b17ad2b417be66c3710", "7b0c785e27e8ad3f8223207104725dd4"),
)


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
    print("PASS: FIPS 197 Appendix C.1 vector")

    key = parse_hex_block(SP800_38A_KEY, "SP 800-38A key")
    for index, (plaintext_hex, expected_hex) in enumerate(SP800_38A_VECTORS, 1):
        actual, _, _ = encrypt_block(parse_hex_block(plaintext_hex, f"SP 800-38A plaintext {index}"), key)
        if actual.hex() != expected_hex:
            raise SystemExit(
                f"FAIL: SP 800-38A ECB-AES128 block {index}: "
                f"expected {expected_hex}, got {actual.hex()}"
            )
        print(f"PASS: SP 800-38A ECB-AES128 block {index}")
    print("All 5 AES-128 known-answer checks passed.")


if __name__ == "__main__":
    main()
