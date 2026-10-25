"""Console and file log of what the audit is doing.

Steps always go to stderr; detail (every request, every control) only with --verbose. With
--log everything is also written, with timestamps, to a file readable only by the user.
The log never holds the key, key hashes or response bodies.
"""

import os
import sys
import time


class Log:
    def __init__(self, verbose=False, path=None, stream=None):
        self.verbose = verbose
        self.stream = stream or sys.stderr
        self.file = None
        self.started = time.monotonic()
        if path:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            self.file = os.fdopen(fd, "a", encoding="utf-8")

    def _write_file(self, level, text):
        if self.file:
            self.file.write("%s %-6s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), level, text.strip()))
            self.file.flush()

    def step(self, text):
        print(("  · " + text) if not text.startswith("  ") else text, file=self.stream, flush=True)
        self._write_file("STEP", text)

    def detail(self, text):
        if self.verbose:
            print("      " + text, file=self.stream, flush=True)
        self._write_file("DETAIL", text)

    def request(self, path, page, credentials, response, ms, attempt):
        status = "no answer" if response.status is None else response.status
        size = len(response.text or "")
        text = "GET %s%s [%s] → %s · %d ms · %s%s" % (
            path, " page %s" % page if page else "", credentials, status, ms,
            "%.1f KB" % (size / 1024) if size >= 1024 else "%d bytes" % size,
            " · retry %d" % attempt if attempt else "")
        self.detail(text)

    def control(self, index, total, r):
        sev = "/" + r["severity"] if r["state"] == "fail" else ""
        self.detail("[%2d/%d] %-6s %-26s %s" % (index, total, r["id"], r["state"] + sev, r["title"]))
        if r["state"] in ("fail", "not_verified", "accepted"):
            self.detail("           ↳ %s" % r["detail"][:220])

    def close(self):
        if self.file:
            self._write_file("END", "finished after %.1f s" % (time.monotonic() - self.started))
            self.file.close()
