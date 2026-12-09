"""Tkinter interface for the CNS AES-128 step visualizer."""

import tkinter as tk
from tkinter import messagebox, ttk

from aes_core import encrypt_block, parse_hex_block

PAPER = "#f1ece2"
PAPER_SOFT = "#e8e1d3"
INK = "#171615"
MUTED = "#6b6760"
ACCENT = "#c74b2b"
HIGHLIGHT = "#f7d8a5"
FIPS_PT = "00112233445566778899aabbccddeeff"
FIPS_KEY = "000102030405060708090a0b0c0d0e0f"


class AESVisualizer(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("AES-128 | Cryptography & Network Security")
        width = min(1100, self.winfo_screenwidth() - 60)
        height = min(800, self.winfo_screenheight() - 110)
        self.geometry(f"{width}x{height}")
        self.minsize(440, 300)
        self.configure(bg=PAPER)
        self.trace = []
        self.round_keys = []
        self.ciphertext = b""
        self.cursor = 0
        self._build_ui()
        self.load_fips()

    def _build_ui(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TButton", font=("Consolas", 10), padding=8)
        style.configure("TCombobox", fieldbackground=PAPER, background=PAPER)

        footer = tk.Frame(self, bg=PAPER)
        footer.pack(side="bottom", fill="x")
        viewport = tk.Frame(self, bg=PAPER)
        viewport.pack(fill="both", expand=True)
        canvas = tk.Canvas(viewport, bg=PAPER, highlightthickness=0)
        scrollbar = ttk.Scrollbar(viewport, orient="vertical", command=canvas.yview)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        canvas.configure(yscrollcommand=scrollbar.set)
        content = tk.Frame(canvas, bg=PAPER)
        content_window = canvas.create_window(0, 0, window=content, anchor="nw")
        content.bind("<Configure>", lambda event: canvas.configure(scrollregion=canvas.bbox(content_window)))

        header = tk.Frame(content, bg=PAPER, padx=16, pady=20)
        header.pack(fill="x")
        tk.Label(header, text="CRYPTOGRAPHY & NETWORK SECURITY  /  LAB 01", bg=PAPER,
                 fg=MUTED, font=("Consolas", 10, "bold")).pack(anchor="w")
        tk.Label(header, text="AES, visualized", bg=PAPER, fg=INK,
                 font=("Georgia", 30, "italic")).pack(anchor="w", pady=(6, 0))
        subtitle = tk.Label(header, text="Follow one 128-bit block through every AES-128 encryption operation.",
                 bg=PAPER, fg=INK, font=("Georgia", 12), justify="left")
        subtitle.pack(anchor="w", pady=(2, 0))

        inputs = tk.Frame(content, bg=PAPER_SOFT, padx=18, pady=14,
                          highlightbackground=INK, highlightthickness=1)
        inputs.pack(fill="x", padx=16, pady=(0, 14))
        self.pt_var = tk.StringVar()
        self.key_var = tk.StringVar()
        self._input_row(inputs, 0, "PLAINTEXT · 16 BYTES / 32 HEX DIGITS", self.pt_var)
        self._input_row(inputs, 1, "KEY · AES-128 / 32 HEX DIGITS", self.key_var)
        buttons = tk.Frame(inputs, bg=PAPER_SOFT)
        buttons.grid(row=4, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Button(buttons, text="Load NIST example", command=self.load_fips).pack(side="left", padx=(0, 8))
        ttk.Button(buttons, text="Encrypt", command=self.encrypt).pack(side="left")

        self.status = tk.Label(content, text="", bg=PAPER, fg=ACCENT, font=("Consolas", 10))
        self.status.pack(anchor="w", padx=16, pady=(0, 8))
        self.step_title = tk.Label(content, text="", bg=INK, fg=PAPER,
                                   font=("Georgia", 17, "italic"), padx=16, pady=12, anchor="w")
        self.step_title.pack(fill="x", padx=16)

        body = tk.Frame(content, bg=PAPER, padx=16, pady=16)
        body.pack(fill="both", expand=True)
        left = tk.Frame(body, bg=PAPER)
        right = tk.Frame(body, bg=PAPER_SOFT, padx=18, pady=18,
                         highlightbackground=INK, highlightthickness=1)


        tk.Label(left, text="STATE MATRIX · COLUMN-MAJOR", bg=PAPER, fg=MUTED,
                 font=("Consolas", 10, "bold")).pack(anchor="w", pady=(0, 10))
        self.matrix = tk.Frame(left, bg=INK, padx=2, pady=2)
        self.matrix.pack(fill="x", anchor="nw")
        self.cells = []
        for row in range(4):
            for col in range(4):
                cell = tk.Label(self.matrix, text="00", width=3, height=2, bg=PAPER,
                                fg=INK, font=("Consolas", 15, "bold"), relief="flat")
                cell.grid(row=row, column=col, padx=1, pady=1, sticky="nsew")
                self.cells.append(cell)
        for col in range(4):
            self.matrix.grid_columnconfigure(col, weight=1, uniform="cell")
        tk.Label(left, text="Round keys (expanded from the input key)", bg=PAPER,
                 fg=MUTED, font=("Consolas", 10, "bold")).pack(anchor="w", pady=(22, 7))
        self.key_schedule = tk.Text(left, height=11, width=1, bg=PAPER_SOFT, fg=INK,
                                    font=("Consolas", 9), relief="solid", bd=1,
                                    wrap="char", state="disabled")
        self.key_schedule.pack(fill="x", anchor="w")

        tk.Label(right, text="WHAT HAPPENS HERE", bg=PAPER_SOFT, fg=MUTED,
                 font=("Consolas", 10, "bold")).pack(anchor="w")
        self.explanation = tk.Label(right, text="", bg=PAPER_SOFT, fg=INK,
                                    font=("Georgia", 15), justify="left", anchor="nw",
                                    wraplength=380)
        self.explanation.pack(fill="both", expand=True, anchor="nw", pady=(12, 16))
        tk.Label(right, text="CIPHERTEXT", bg=PAPER_SOFT, fg=ACCENT,
                 font=("Consolas", 10, "bold")).pack(anchor="w")
        self.output = tk.Label(right, text="Run encryption to see output", bg=PAPER_SOFT,
                               fg=INK, font=("Consolas", 11), justify="left", anchor="w",
                               wraplength=380)
        self.output.pack(fill="x", anchor="w", pady=(5, 0))

        controls = tk.Frame(footer, bg=PAPER, padx=16, pady=12)
        controls.pack(fill="x")
        self.counter = tk.Label(controls, text="", bg=PAPER, fg=MUTED, font=("Consolas", 10))
        self.counter.pack(anchor="w", pady=(0, 4))
        ttk.Button(controls, text="|◀ Reset", command=self.reset).pack(side="left", padx=3)
        ttk.Button(controls, text="◀ Previous", command=self.previous).pack(side="left", padx=3)
        ttk.Button(controls, text="Next ▶", command=self.next).pack(side="left", padx=3)
        ttk.Button(controls, text="Finish ▶|", command=self.finish).pack(side="left", padx=3)
        self.scrubber = tk.Scale(
            footer, from_=0, to=40, orient="horizontal", showvalue=False,
            bg=PAPER, fg=INK, troughcolor=PAPER_SOFT, highlightthickness=0,
            activebackground=ACCENT, command=self.seek,
        )
        self.scrubber.pack(fill="x", padx=16, pady=(0, 6))
        self.disclaimer = tk.Label(content, text="Teaching implementation only — not constant-time; do not use for real data.",
                                   bg=PAPER, fg=MUTED, font=("Consolas", 9))
        self.disclaimer.pack(fill="x", padx=16, pady=(0, 14))

        def resize_content(event):
            width = event.width
            canvas.itemconfigure(content_window, width=width)
            wide = width >= 800
            body.columnconfigure(0, weight=1, uniform="panel")
            body.columnconfigure(1, weight=int(wide), uniform="panel" if wide else "")
            left.grid(row=int(not wide), column=0, sticky="nsew")
            right.grid(row=0, column=int(wide), sticky="nsew",
                       padx=(16, 0) if wide else 0,
                       pady=0 if wide else (0, 16))
            panel_width = (width - 32) // 2 - 16 if wide else width - 32
            for label in (self.explanation, self.output):
                label.configure(wraplength=max(1, panel_width - 38))
            for label in (subtitle, self.status, self.disclaimer):
                label.configure(wraplength=max(1, width - 32))

        canvas.bind("<Configure>", resize_content)
        self.bind("<MouseWheel>", self._scroll_content(canvas))

    @staticmethod
    def _scroll_content(canvas):
        def scroll(event):
            if not isinstance(event.widget, tk.Text):
                canvas.yview_scroll(-int(event.delta / 120), "units")

        return scroll

    def _input_row(self, parent, row, label, variable):
        tk.Label(parent, text=label, bg=PAPER_SOFT, fg=MUTED,
                 font=("Consolas", 9, "bold")).grid(row=row * 2, column=0, sticky="w", pady=(4, 0))
        entry = tk.Entry(parent, textvariable=variable, width=1, bg=PAPER, fg=INK,
                         insertbackground=INK, font=("Consolas", 11), relief="solid", bd=1)
        entry.grid(row=row * 2 + 1, column=0, sticky="ew", pady=(2, 4))
        parent.grid_columnconfigure(0, weight=1)

    def load_fips(self):
        self.pt_var.set(FIPS_PT)
        self.key_var.set(FIPS_KEY)
        self.encrypt()

    def encrypt(self):
        try:
            pt = parse_hex_block(self.pt_var.get(), "Plaintext")
            key = parse_hex_block(self.key_var.get(), "Key")
            self.ciphertext, self.trace, self.round_keys = encrypt_block(pt, key)
        except ValueError as exc:
            messagebox.showerror("Input error", str(exc))
            return
        expected = "69c4e0d86a7b0430d8cdb78070b4c55a" if pt.hex() == FIPS_PT and key.hex() == FIPS_KEY else None
        if expected:
            self.status.config(text="FIPS-197 Appendix C.1 known-answer vector loaded.", fg="#3d7142")
        else:
            self.status.config(text="Custom 16-byte plaintext and key loaded.", fg=MUTED)
        self._render_schedule()
        self.cursor = 0
        self.scrubber.config(to=len(self.trace) - 1)
        self.scrubber.set(0)
        self.render_step()

    def _render_schedule(self):
        self.key_schedule.config(state="normal")
        self.key_schedule.delete("1.0", "end")
        for index, key in enumerate(self.round_keys):
            self.key_schedule.insert("end", f"RK {index:02}: {key.hex()}\n")
        self.key_schedule.config(state="disabled")

    def render_step(self):
        if not self.trace: return
        step = self.trace[self.cursor]
        self.step_title.config(text=f"Round {step.round_number if step.round_number >= 0 else '—'}  ·  {step.operation}")
        self.explanation.config(text=step.explanation)
        self.counter.config(text=f"STEP {self.cursor + 1} / {len(self.trace)}")
        previous = self.trace[self.cursor - 1].state if self.cursor else None
        for row in range(4):
            for col in range(4):
                idx = col * 4 + row
                changed = previous is not None and previous[idx] != step.state[idx]
                self.cells[row * 4 + col].config(
                    text=f"{step.state[idx]:02x}", bg=HIGHLIGHT if changed else PAPER,
                    fg=ACCENT if changed else INK,
                )
        if self.scrubber.get() != self.cursor:
            self.scrubber.set(self.cursor)
        output = self.ciphertext.hex()
        groups = " ".join(output[i:i + 8] for i in range(0, len(output), 8))
        self.output.config(text=groups if self.cursor == len(self.trace) - 1 else "Ciphertext appears at the final step.")

    def reset(self): self.cursor = 0; self.render_step()
    def previous(self): self.cursor = max(0, self.cursor - 1); self.render_step()
    def next(self): self.cursor = min(len(self.trace) - 1, self.cursor + 1); self.render_step()
    def finish(self): self.cursor = len(self.trace) - 1; self.render_step()
    def seek(self, value):
        if not self.trace: return
        self.cursor = max(0, min(len(self.trace) - 1, round(float(value))))
        self.render_step()


if __name__ == "__main__":
    AESVisualizer().mainloop()
