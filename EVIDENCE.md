# Execution Evidence Checklist

Record evidence from the machine used for the course demonstration. Keep screenshots unedited except for cropping personal information if needed, and include dates and context in filenames.

## Reproducible command output

Environment recorded for this checkpoint: **Python 3.13.7**.

Command:

```powershell
python verify_vector.py
```

Observed output:

```text
NIST FIPS-197 Appendix C.1 AES-128 known-answer check
Plaintext : 00112233445566778899aabbccddeeff
Key       : 000102030405060708090a0b0c0d0e0f
Expected  : 69c4e0d86a7b0430d8cdb78070b4c55a
Actual    : 69c4e0d86a7b0430d8cdb78070b4c55a
Trace     : 41 states; 11 round keys
PASS: FIPS 197 Appendix C.1 vector
PASS: SP 800-38A ECB-AES128 block 1
PASS: SP 800-38A ECB-AES128 block 2
PASS: SP 800-38A ECB-AES128 block 3
PASS: SP 800-38A ECB-AES128 block 4
All 5 AES-128 known-answer checks passed.
```

The current verification script also checks four AES-128 ECB block vectors from NIST SP 800-38A Appendix F.1.1 and prints a PASS line for each.

Additional checks run for this checkpoint:

- `python -m py_compile aes_core.py app.py verify_vector.py` — passed.
- Tkinter smoke check — app initialized with 41 trace states; scrubber reached step 19 and the final step displayed the expected ciphertext.

## One-bit input-change analysis

Command: `python avalanche_analysis.py`

Observed result:

```text
AES-128 one-bit plaintext change analysis
Key                  : 000102030405060708090a0b0c0d0e0f
Original plaintext   : 00112233445566778899aabbccddeeff
Changed plaintext    : 80112233445566778899aabbccddeeff
Original ciphertext  : 69c4e0d86a7b0430d8cdb78070b4c55a
Changed ciphertext   : c4b6cc20a1961062ee8104adb441b569
Different output bits: 65 / 128 (50.8%)
Interpretation: this single example illustrates diffusion; it is not a security proof.
```

## 128-bit one-bit-flip study

Command: `python avalanche_study.py`

Observed summary for the fixed NIST plaintext and key:

```text
Input bit flips      : 128
Minimum changed bits : 47 / 128
Maximum changed bits : 79 / 128
Mean changed bits    : 63.27 / 128 (49.4%)
Median changed bits  : 63.0 / 128
Population std. dev. : 5.61 bits
```

The script writes every individual result to `analysis/avalanche_results.csv` and refreshes `analysis/avalanche_plot.svg`. These measurements apply only to this fixed plaintext/key experiment.

## Screenshots and recording to capture

Save the actual screenshots/recording in this folder before submission. Suggested filenames:

- `verification-terminal.png` — terminal showing the vector command and PASS output.
- `app-first-step.png` — app showing the plaintext state and round 0.
- `app-middle-round.png` — app showing a middle-round operation and changed-byte highlights.
- `app-final-ciphertext.png` — app at the final step showing the ciphertext.
- `demo-walkthrough.mp4` — optional short screen recording for the presentation.

Do not create placeholder or reconstructed screenshots. These files are a checklist; the group should capture genuine application and terminal screens on the presentation machine.

## Evidence log

| Date | Person | Evidence captured | Notes |
|---|---|---|---|
| [YYYY-MM-DD] | [Name] | [Filename / command] | [Machine, Python version, observations] |
