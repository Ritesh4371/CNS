"""Serve the AES avalanche lab on the local machine."""
import json
from dataclasses import asdict
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aes_core import encrypt_block, parse_hex_block


class LabHandler(SimpleHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/api/compare":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 4096:
                raise ValueError("Invalid request size.")
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError("Expected a comparison request.")
            plaintext = data.get("plaintext")
            key = data.get("key")
            bit = data.get("bit")
            if not isinstance(plaintext, str) or not isinstance(key, str):
                raise ValueError("Enter a plaintext and key in hexadecimal.")
            if type(bit) is not int or not 0 <= bit < 128:
                raise ValueError("Select a bit from 0 to 127.")
            original = parse_hex_block(plaintext, "Plaintext")
            key = parse_hex_block(key, "Key")
            modified = bytearray(original)
            modified[bit // 8] ^= 1 << (7 - bit % 8)
            first, left, keys = encrypt_block(original, key)
            second, right, _ = encrypt_block(bytes(modified), key)
            steps = []
            for before, after in zip(left, right):
                step = asdict(before)
                step["modified"] = after.state
                step["distance"] = sum((a ^ b).bit_count() for a, b in zip(before.state, after.state))
                steps.append(step)
            self.send_json(200, {"steps": steps, "ciphertexts": [first.hex(), second.hex()],
                                 "roundKeys": [key.hex() for key in keys]})
        except ValueError as error:
            self.send_json(400, {"error": str(error)})

    def send_json(self, status, data):
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    handler = partial(LabHandler, directory=str(Path(__file__).resolve().parent / "web"))
    with ThreadingHTTPServer(("127.0.0.1", 8000), handler) as server:
        print("AES Avalanche Lab: http://127.0.0.1:8000", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
