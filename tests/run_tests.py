"""Run the test suite showing the progress of every test, and optionally keep a log.

    python3 tests/run_tests.py                  # numbered progress on the console
    python3 tests/run_tests.py --log tests.log  # the same, also written to tests.log
    python3 tests/run_tests.py -k collector     # only tests whose name contains «collector»

Warnings about unclosed files or sockets are turned into errors, as in CI.
"""

import argparse
import os
import sys
import time
import unittest
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
SLOW_SECONDS = 1.0


class Tee:
    def __init__(self, *streams):
        self.streams = streams

    def write(self, text):
        for s in self.streams:
            s.write(text)
        return len(text)

    def flush(self):
        for s in self.streams:
            s.flush()


def numbered(total):
    class Result(unittest.TextTestResult):
        done = 0

        def startTest(self, test):
            self.started = time.monotonic()
            Result.done += 1
            super().startTest(test)

        def getDescription(self, test):
            return "[%d/%d] %s" % (Result.done, total, super().getDescription(test))

        def stopTest(self, test):
            took = time.monotonic() - self.started
            if took >= SLOW_SECONDS:
                self.stream.writeln("      (slow: %.1f s)" % took)
            super().stopTest(test)

    return Result


def count(suite):
    return suite.countTestCases()


def select(suite, text):
    picked = unittest.TestSuite()
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            picked.addTests(select(item, text))
        elif text in item.id():
            picked.addTest(item)
    return picked


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", metavar="FILE", help="also write the output to FILE")
    ap.add_argument("-k", metavar="TEXT", help="only run tests whose name contains TEXT")
    a = ap.parse_args(argv)
    warnings.simplefilter("error", ResourceWarning)
    sys.path.insert(0, HERE)
    sys.path.insert(0, os.path.dirname(HERE))
    suite = unittest.defaultTestLoader.discover(HERE, top_level_dir=HERE)
    if a.k:
        suite = select(suite, a.k)
    total = count(suite)
    log = open(a.log, "w", encoding="utf-8") if a.log else None
    stream = Tee(sys.stdout, log) if log else sys.stdout
    stream.write("Running %d tests%s\n" % (total, " (%s)" % a.k if a.k else ""))
    try:
        result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=numbered(total)).run(suite)
    finally:
        if log:
            log.close()
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
