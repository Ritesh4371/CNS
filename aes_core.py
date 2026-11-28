"""Educational AES-128 encryption with an inspectable operation trace.

This implementation is intentionally written in plain Python for learning.
It is not constant-time and must not be used to protect real data.
"""

from dataclasses import dataclass

SBOX = (
    0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
    0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
    0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
    0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
    0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
    0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
    0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
    0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
    0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
    0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
    0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
    0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
    0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
    0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
    0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
    0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16,
)
RCON = (0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36)


@dataclass(frozen=True)
class TraceStep:
    round_number: int
    operation: str
    state: tuple[int, ...]
    explanation: str


def _xtime(value: int) -> int:
    return ((value << 1) ^ (0x1B if value & 0x80 else 0)) & 0xFF


def expand_key(key: bytes) -> list[bytes]:
    if len(key) != 16:
        raise ValueError("AES-128 keys must contain exactly 16 bytes (32 hex digits).")
    words = list(key)
    while len(words) < 176:
        i = len(words)
        temp = words[-4:]
        if i % 16 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // 16 - 1]
        words.extend(words[i - 16 + j] ^ temp[j] for j in range(4))
    return [bytes(words[i:i + 16]) for i in range(0, 176, 16)]


def _add_round_key(state: list[int], key: bytes) -> list[int]:
    return [a ^ b for a, b in zip(state, key)]


def _sub_bytes(state: list[int]) -> list[int]:
    return [SBOX[value] for value in state]


def _shift_rows(state: list[int]) -> list[int]:
    # AES state is column-major: byte at column c, row r is state[4*c+r].
    return [state[4 * ((c + r) % 4) + r] for c in range(4) for r in range(4)]


def _mix_columns(state: list[int]) -> list[int]:
    out = [0] * 16
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = state[i:i + 4]
        out[i] = _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3
        out[i + 1] = a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3
        out[i + 2] = a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3)
        out[i + 3] = (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)
    return out


def encrypt_block(plaintext: bytes, key: bytes) -> tuple[bytes, list[TraceStep], list[bytes]]:
    """Encrypt one 16-byte block and return ciphertext, trace, and round keys."""
    if len(plaintext) != 16:
        raise ValueError("AES encrypts one 16-byte block at a time.")
    round_keys = expand_key(key)
    state = list(plaintext)
    trace = [TraceStep(-1, "Plaintext", tuple(state), "Input block, arranged column by column into the AES state.")]

    state = _add_round_key(state, round_keys[0])
    trace.append(TraceStep(0, "AddRoundKey", tuple(state), "XOR the state with the initial key; this is round 0."))
    for round_number in range(1, 10):
        for operation, transform, explanation in (
            ("SubBytes", _sub_bytes, "Replace every byte using the Rijndael S-box (non-linear substitution)."),
            ("ShiftRows", _shift_rows, "Rotate rows left by 0, 1, 2, and 3 bytes to move values between columns."),
            ("MixColumns", _mix_columns, "Mix each column using arithmetic in GF(2^8) for diffusion."),
        ):
            state = transform(state)
            trace.append(TraceStep(round_number, operation, tuple(state), explanation))
        state = _add_round_key(state, round_keys[round_number])
        trace.append(TraceStep(round_number, "AddRoundKey", tuple(state), f"XOR the state with derived round key {round_number}."))
    for operation, transform, explanation in (
        ("SubBytes", _sub_bytes, "Final byte substitution using the Rijndael S-box."),
        ("ShiftRows", _shift_rows, "Final row rotation; AES omits MixColumns in the last round."),
    ):
        state = transform(state)
        trace.append(TraceStep(10, operation, tuple(state), explanation))
    state = _add_round_key(state, round_keys[10])
    trace.append(TraceStep(10, "AddRoundKey", tuple(state), "Final key XOR produces the 16-byte ciphertext."))
    return bytes(state), trace, round_keys


def parse_hex_block(value: str, label: str = "Value") -> bytes:
    cleaned = "".join(value.split()).replace("0x", "").replace("0X", "")
    try:
        result = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"{label} must contain hexadecimal byte pairs.") from exc
    if len(result) != 16:
        raise ValueError(f"{label} must be exactly 16 bytes (32 hex digits).")
    return result
