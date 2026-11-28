# AES-128 Step Visualizer — CNS Project Report

> Draft for the group to complete and review before submission. Replace every bracketed field with accurate course and group details. Do not submit this draft unchanged.

## Cover details

- **Course:** Cryptography and Network Security
- **Project title:** AES-128 Step Visualizer and FIPS-197 Known-Answer Check
- **Institution / department:** [Add institution and department]
- **Group members (3–4):** [Name, roll number, and contribution for each member]
- **Faculty / instructor:** [Add name]
- **Submission date:** [Confirm the year and date with the instructor]

## Abstract

This project implements the AES-128 block cipher in plain Python and presents its encryption process as a sequence of visible state transformations in a Tkinter desktop application. A 128-bit plaintext block and 128-bit key are shown as byte values in a 4 × 4 column-major state. The application records the initial AddRoundKey operation, the nine standard middle rounds, and the final round, and lets a learner move through the resulting trace. Correctness is checked against the AES-128 known-answer example in Appendix C.1 of NIST FIPS 197. The project is intended for instruction and analysis; it is not a secure encryption product.

## 1. Introduction

Cryptographic algorithms are difficult to understand from ciphertext alone. AES performs repeated substitutions, permutations, finite-field mixing, and key addition. This project makes those operations observable by showing the internal 16-byte state after each step and pairing it with a short explanation. The scope is deliberately limited to one AES-128 block so that the round structure can be studied without the additional rules of a message mode.

## 2. Objectives

1. Implement AES-128 encryption in Python without calling a cryptography library for the cipher operations.
2. Record the intermediate state after each AES operation.
3. Provide a desktop visualizer for stepping through the recorded trace.
4. Compare the produced ciphertext with a published NIST known-answer vector.
5. Document the run procedure, observed result, limitations, and evidence needed for a live demonstration.

## 3. Background

AES is a symmetric-key block cipher standardized in NIST FIPS 197. AES uses a 128-bit block and supports 128-, 192-, and 256-bit keys. This project implements the AES-128 variant, which uses 10 rounds and a 128-bit key. The 16 input bytes are represented as a 4 × 4 state in column-major order.

The initial operation is AddRoundKey. Rounds 1–9 apply SubBytes, ShiftRows, MixColumns, and AddRoundKey. The final round applies SubBytes, ShiftRows, and AddRoundKey, omitting MixColumns. The AES-128 key expansion derives 11 round keys from the original key.

## 4. Design and implementation

### 4.1 Tools

- Python 3.13.7 was used for the recorded local execution; Python 3.10 or newer is listed as the project requirement.
- Tkinter supplies the graphical interface.
- The implementation uses Python's standard library and requires no third-party package installation.

### 4.2 Program structure

- `aes_core.py` contains the S-box, key expansion, AES transformations, encryption trace, and hexadecimal input validation.
- `app.py` builds the Tkinter interface, state matrix, explanatory text, round-key view, controls, and step scrubber.
- `verify_vector.py` runs the FIPS 197 Appendix C.1 known-answer check and checks the expected trace and round-key counts.

### 4.3 Trace and visual analysis

The trace contains 41 states: the original plaintext state and 40 transformation results. At each step the application compares the current state with the preceding state and highlights changed bytes. The matrix places state byte `4 × column + row` at visual row `row`, column `column`, matching AES's column-major representation. The round-key panel displays all 11 expanded keys.

## 5. Verification method

The implementation is checked using the following NIST FIPS 197 Appendix C.1 values:

| Item | Hexadecimal value |
|---|---|
| Plaintext | `00112233445566778899aabbccddeeff` |
| Key | `000102030405060708090a0b0c0d0e0f` |
| Expected ciphertext | `69c4e0d86a7b0430d8cdb78070b4c55a` |

Run `python verify_vector.py`. The script compares its computed ciphertext with the expected result and fails if the ciphertext, trace length, or round-key count differs. It also checks all four AES-128 ECB encryption examples in Appendix F.1.1 of NIST SP 800-38A. All five known-answer checks passed locally. The FIPS-197 trace contained 41 states and the key schedule contained 11 round keys. A Python syntax compilation and a Tkinter initialization/navigation smoke check also passed.

## 6. Results and discussion

The local known-answer check produced `69c4e0d86a7b0430d8cdb78070b4c55a`, equal to the expected NIST value. This is evidence that the tested AES-128 input/key pair produces the expected output. It is not a complete validation of every possible input, a formal proof, or a security assessment. The visualizer helps inspect each state transition and the round-key schedule, while the vector check provides a reproducible correctness check for the standard example.

As a small diffusion demonstration, the most-significant bit of the first plaintext byte was flipped while keeping the key fixed. The plaintext changed from `00112233445566778899aabbccddeeff` to `80112233445566778899aabbccddeeff`. The ciphertext changed from `69c4e0d86a7b0430d8cdb78070b4c55a` to `c4b6cc20a1961062ee8104adb441b569`; 65 of 128 ciphertext bits changed (50.8%). This is one reproducible observation for this input and key, not evidence of an average over all inputs or a security proof. Run `python avalanche_analysis.py` to reproduce it.

The follow-up study flips each of the 128 plaintext bits independently, always using the same NIST plaintext and key, and compares each ciphertext with the baseline. In this fixed-input experiment, the changed-bit counts ranged from 47 to 79; the mean was 63.27 bits (49.4%), the median was 63 bits, and the population standard deviation was 5.61 bits. The individual observations are saved in `analysis/avalanche_results.csv` and can be reproduced with `python avalanche_study.py`. Since the plaintext and key are held fixed, these figures describe only this experiment and should not be generalized to all AES inputs or interpreted as a security proof.

![Bar chart of changed ciphertext bits for each of the 128 single-bit plaintext changes. The dashed line marks the mean for this fixed experiment.](analysis/avalanche_plot.svg)

## 7. Limitations and security considerations

- Only AES-128 encryption of one 16-byte block is implemented. AES-192, AES-256, decryption, and multi-block processing are out of scope.
- The application does not implement a mode of operation, authentication, padding, or network protocol.
- The Python implementation is educational and is not constant-time. It must not be used to protect real information.
- One known-answer example does not replace broad testing or a recognized cryptographic validation process.
- The code and interface are designed for clarity, not speed or production hardening.

## 8. Conclusion

The project demonstrates the AES-128 encryption structure through a plain-Python trace and a Tkinter interface. The implementation executed locally and matched the NIST FIPS 197 Appendix C.1 ciphertext for the provided known-answer example. The completed learning objective is to make AES round operations and state changes inspectable; production cryptographic use is outside the project's intended scope.

## 9. Individual contributions

| Group member | Contribution (complete accurately) |
|---|---|
| [Member 1] | [Research / implementation / analysis / report / presentation] |
| [Member 2] | [Research / implementation / analysis / report / presentation] |
| [Member 3] | [Research / implementation / analysis / report / presentation] |
| [Member 4, if applicable] | [Research / implementation / analysis / report / presentation] |

## References

1. National Institute of Standards and Technology, *FIPS PUB 197: Advanced Encryption Standard (AES)*, updated May 9, 2023. <https://csrc.nist.gov/pubs/fips/197/final>
2. Morris Dworkin, National Institute of Standards and Technology, *NIST SP 800-38A: Recommendation for Block Cipher Modes of Operation: Methods and Techniques*, December 2001, Appendix F.1.1. <https://csrc.nist.gov/pubs/sp/800/38/a/final>
3. Project source code and reproducible verification: `aes_core.py`, `app.py`, and `verify_vector.py` in this repository.

## Appendix A — Demonstration outline

1. Start the application with `python app.py`.
2. Load the NIST FIPS-197 vector.
3. Explain the state matrix's column-major layout and initial AddRoundKey.
4. Step through SubBytes, ShiftRows, MixColumns, and AddRoundKey; point out the changed-byte highlights.
5. Show that the final round omits MixColumns and reveal the ciphertext.
6. Run `python verify_vector.py` and compare the actual result with the expected NIST value.
