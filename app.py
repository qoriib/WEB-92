import base64
import os
import statistics
import time
from typing import List, Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from flask import Flask, flash, render_template, request

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-key")

BLOCK_SIZE = 16
ITERATIONS = 10


def _ensure_key(key: str) -> bytes:
    key_bytes = key.encode("utf-8")
    if len(key_bytes) != BLOCK_SIZE:
        raise ValueError("Kunci harus 16 byte (128 bit) untuk AES-128.")
    return key_bytes


def _pkcs7_pad(data: bytes) -> bytes:
    pad_len = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([pad_len]) * pad_len


def _pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError("Data kosong tidak bisa dihapus padding-nya.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Padding tidak valid.")
    return data[:-pad_len]


def encrypt_once(message: str, key: str, mode: str) -> Tuple[bytes, Optional[bytes], float]:
    key_bytes = _ensure_key(key)
    plaintext = message.encode("utf-8")
    iv = None
    if mode == "CBC":
        iv = get_random_bytes(BLOCK_SIZE)
        cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    else:
        cipher = AES.new(key_bytes, AES.MODE_ECB)
    padded = _pkcs7_pad(plaintext)
    start = time.perf_counter()
    ciphertext = cipher.encrypt(padded)
    duration_ms = (time.perf_counter() - start) * 1000
    return ciphertext, iv, duration_ms


def decrypt_once(ciphertext: bytes, key: str, mode: str, iv: Optional[bytes]) -> Tuple[str, float]:
    key_bytes = _ensure_key(key)
    if mode == "CBC":
        if not iv:
            raise ValueError("IV diperlukan untuk mode CBC.")
        cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    else:
        cipher = AES.new(key_bytes, AES.MODE_ECB)
    start = time.perf_counter()
    plaintext_padded = cipher.decrypt(ciphertext)
    duration_ms = (time.perf_counter() - start) * 1000
    plaintext = _pkcs7_unpad(plaintext_padded).decode("utf-8", errors="replace")
    return plaintext, duration_ms


def summarize(durations: List[float], sizes: Optional[List[int]] = None) -> dict:
    return {
        "min": round(min(durations), 3),
        "max": round(max(durations), 3),
        "avg": round(statistics.mean(durations), 3),
        "size": statistics.mean(sizes) if sizes else None,
    }


@app.route("/", methods=["GET", "POST"])
def index():
    encryption_result = {}
    decryption_result = {}
    form_data = {
        "message": request.form.get("message", ""),
        "ciphertext": request.form.get("ciphertext", ""),
        "key": request.form.get("key", ""),
        "iv": request.form.get("iv", ""),
        "mode": request.form.get("mode", "ECB"),
    }

    if request.method == "POST":
        action = request.form.get("action")
        mode = request.form.get("mode", "ECB")
        try:
            if action == "encrypt":
                ciphertext, iv, first_duration = encrypt_once(form_data["message"], form_data["key"], mode)
                durations = [first_duration]
                sizes = [len(ciphertext)]
                for _ in range(ITERATIONS - 1):
                    ct, _, dur = encrypt_once(form_data["message"], form_data["key"], mode)
                    durations.append(dur)
                    sizes.append(len(ct))

                encryption_result = {
                    "ciphertext_b64": base64.b64encode(ciphertext).decode(),
                    "iv_b64": base64.b64encode(iv).decode() if iv else None,
                    "stats": summarize(durations, sizes),
                }
                form_data["ciphertext"] = encryption_result["ciphertext_b64"]
                if encryption_result["iv_b64"]:
                    form_data["iv"] = encryption_result["iv_b64"]

            elif action == "decrypt":
                ciphertext_raw = base64.b64decode(form_data["ciphertext"])
                iv_bytes = base64.b64decode(form_data["iv"]) if form_data["iv"] else None
                plaintext, first_duration = decrypt_once(ciphertext_raw, form_data["key"], mode, iv_bytes)
                durations = [first_duration]
                for _ in range(ITERATIONS - 1):
                    _, dur = decrypt_once(ciphertext_raw, form_data["key"], mode, iv_bytes)
                    durations.append(dur)

                decryption_result = {
                    "plaintext": plaintext,
                    "stats": summarize(durations),
                }
            else:
                flash("Aksi tidak dikenal.", "error")
        except (ValueError, base64.binascii.Error) as err:
            flash(str(err), "error")

    return render_template(
        "index.html",
        encryption_result=encryption_result,
        decryption_result=decryption_result,
        form_data=form_data,
        iterations=ITERATIONS,
    )


if __name__ == "__main__":
    app.run(debug=True)
