#!/usr/bin/env python3
"""Run the audit from a checkout without installing it: python3 audit.py --url https://litellm.example.com"""

from litellm_audit.cli import run

if __name__ == "__main__":
    run()
