# CNS AES-128 Step Visualizer

An educational Cryptography and Network Security project that implements AES-128 in plain Python and displays the internal state one operation at a time.

Start with the beginner-friendly [HTML guide](guide.html) for a plain-language explanation of the AES flow and each step.

## Project stack

- Python 3.10 or newer
- Tkinter for the desktop interface (included with most standard Python installations)
- Python standard library only; no package installation is required

The interface borrows the reference visualizer's warm paper background, rust accent, state matrix, and step-by-step learning approach. The cipher and trace are implemented in Python in this project.

## Run

From this folder, run:

```powershell
python app.py
```

Select **Load NIST FIPS-197 vector** to load the standard AES-128 example, then use **Previous**, **Next**, **Reset**, or **Finish** to navigate the trace. The app accepts a 16-byte plaintext block and 16-byte key as 32 hexadecimal digits each.

## NIST known-answer example

The included FIPS-197 Appendix C.1 input is:

```text
Plaintext: 00112233445566778899aabbccddeeff
Key:       000102030405060708090a0b0c0d0e0f
Expected:  69c4e0d86a7b0430d8cdb78070b4c55a
```

Run the independent vector check with:

```powershell
python verify_vector.py
```

Run the one-bit input-change analysis with:

```powershell
python avalanche_analysis.py
```

It flips one plaintext bit and reports the Hamming distance between the two ciphertexts. This is a small illustrative diffusion experiment, not a statistical claim or security proof.

`python verify_vector.py` also checks all four AES-128 ECB encryption blocks from Appendix F.1.1 of [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final), in addition to the FIPS-197 Appendix C.1 example.

For a fuller fixed-input study, run `python avalanche_study.py`. It flips each of the 128 plaintext bits in turn, summarizes the changed ciphertext-bit counts, writes the individual measurements to `analysis/avalanche_results.csv`, and refreshes a report-ready SVG plot at `analysis/avalanche_plot.svg`.

## Project scope

This version demonstrates single-block AES-128 encryption: initial AddRoundKey, rounds 1–9 (SubBytes, ShiftRows, MixColumns, AddRoundKey), and the final round (SubBytes, ShiftRows, AddRoundKey). It shows the column-major 4×4 state and all 11 expanded round keys.

The program does not implement a secure message-encryption mode, decryption, networking, or authentication. The from-scratch AES code is for teaching only, is not constant-time, and must not be used to protect real information.

## Execution evidence for the course submission

See [EVIDENCE.md](EVIDENCE.md) for this checkpoint's recorded command output and the screenshot/recording checklist. Capture and retain:

1. A terminal screenshot showing `python verify_vector.py` and its successful expected/actual comparison.
2. A screenshot of the running app at the first trace step and another at the final ciphertext step.
3. A short screen recording stepping through several AES operations for the in-class demonstration.
4. The Python version, run commands, test-vector inputs and expected result in the report.

Suggested project checkpoints for your own commits:

1. Python AES core and NIST vector verification.
2. Tkinter visualizer and controls.
3. Documentation, report, evidence, and final polish.

Make each commit yourself so the repository history records your contribution and project progress.

## Academic group/report checklist

- Add the names and responsibilities of all 3–4 group members to the final report.
- Explain AES rounds, the key schedule, column-major state representation, and the FIPS-197 known-answer result.
- Include implementation details, execution screenshots, analysis, limitations, citations, and demonstration steps.
- Confirm your instructor's deadline and submission format; the notice states November 10 but does not specify a year.

The editable technical report draft is in [REPORT.md](REPORT.md). Complete all group and course details and review the content before submission.

## Reference and attribution

The visual design and educational flow were informed by [harpoonsecurity/AES-demo](https://github.com/harpoonsecurity/AES-demo), a project under the MIT License. This repository contains a separate Python implementation. Review the upstream license and attribution requirements before distributing derived material.

The AES specification and test vector are from [NIST FIPS 197](https://csrc.nist.gov/pubs/fips/197/final).

## Browser demo (recommended)

Run python server.py, then open http://127.0.0.1:8000 in your browser.
The lab uses the existing Python AES implementation and plain HTML, CSS, and
JavaScript. No packages are required. Select a plaintext bit, compare the two
traces, and use the round chart to jump between round endpoints. Use Ctrl+C
in the terminal to stop the server. The original desktop demo is available
with python app.py.
