#!/usr/bin/env python3
"""Run Djn Phantom from a source checkout: python3 phantom.py --help"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from djn_phantom.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
