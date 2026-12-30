#!/usr/bin/env python3
"""Check all four published tarballs before writing either tap file."""
from pathlib import Path
import hashlib
import itertools
import re
import subprocess
import sys

def verify(path, tag):
    """Match each hardware branch and digest to an independently fetched archive."""
    if not re.fullmatch(r"v\d+\.\d+\.\d+(?:-beta\.\d+)?", tag):
        raise ValueError("Invalid version")
    formula = path.read_text()
    if not re.search(rf'^  version "{re.escape(tag[1:])}"$', formula, re.M):
        raise ValueError("Formula version differs from release tag")
    pairs = re.findall(r'url "([^"]+)"\s+sha256 "([a-f0-9]{64})"', formula)
    expected = [f"https://github.com/bruj0/keyspout/releases/download/{tag}/ksp-{cpu}-{os}.tar.xz"
                for os, cpu in itertools.product(("apple-darwin","unknown-linux-gnu"), ("aarch64","x86_64"))]
    if [url for url, _ in pairs] != expected:
        raise ValueError("Unexpected Homebrew archives or target order")
    for url, checksum in pairs:
        archive = subprocess.check_output(["curl", "--fail", "--silent", "--show-error", "--location",
                                           "--proto", "=https", "--retry", "3", url])
        if hashlib.sha256(archive).hexdigest() != checksum:
            raise ValueError(f"Incorrect checksum for {url}")


if __name__ == "__main__":
    verify(Path(sys.argv[1]), sys.argv[2])
