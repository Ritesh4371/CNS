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
PASS: ciphertext matches the NIST vector
```

Additional checks run for this checkpoint:

- `python -m py_compile aes_core.py app.py verify_vector.py` — passed.
- Tkinter smoke check — app initialized with 41 trace states; scrubber reached step 19 and the final step displayed the expected ciphertext.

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
