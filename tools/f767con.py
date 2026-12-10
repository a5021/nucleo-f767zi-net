"""Tiny console helper for the f767 console on COM11.

Used by the bench scripts: sends commands and returns the text between
the prompt and the next prompt.
"""
import re
import sys
import time

import serial

PORT = "COM11"
BAUD = 115200
PROMPT = "f767> "


class Console:
    def __init__(self, port=PORT):
        self.sp = serial.Serial(port, BAUD, timeout=0.05)
        time.sleep(0.2)
        self.sp.reset_input_buffer()

    def close(self):
        self.sp.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def read_for(self, seconds):
        end = time.time() + seconds
        buf = b""
        while time.time() < end:
            buf += self.sp.read(4096)
        return buf.decode("utf-8", "replace")

    def cmd(self, text, wait=0.35):
        self.sp.reset_input_buffer()
        self.sp.write(text.encode() + b"\r")
        raw = self.read_for(wait)
        lines = raw.replace("\r", "").split("\n")
        return "\n".join(l for l in lines if PROMPT not in l)

    def reg(self, name, wait=0.25):
        raw = self.cmd("mii " + name, wait)
        m = re.search(r"\b[0-9a-f]{2} ([0-9a-f]{4})", raw)
        return m.group(1) if m else "????"


if __name__ == "__main__":
    with Console() as c:
        for arg in sys.argv[1:]:
            print(c.cmd(arg))
