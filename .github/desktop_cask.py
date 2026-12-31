#!/usr/bin/env python3
"""Render the desktop cask only from the exact published or rehearsed DMG."""
import argparse
import hashlib
from pathlib import Path
import re


def formula(image):
    """Reject partial downloads, wrong names and non-release versions."""
    match = re.fullmatch(r"Keyspout-(\d+\.\d+\.\d+(?:-beta\.\d+)?)-universal\.dmg", image.name)
    if not match or image.is_symlink() or not image.is_file():
        raise ValueError(f"Expected a Keyspout universal DMG, got {image.name}")
    version = match[1]
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    if Path(str(image) + ".sha256").read_text().split() != [digest, image.name]:
        raise ValueError("Check the signed disk image and its matching SHA-256 file")
    return f'''cask "keyspout" do
  version "{version}"
  sha256 "{digest}"

  url "https://github.com/bruj0/keyspout/releases/download/v#{{version}}/Keyspout-#{{version}}-universal.dmg"
  name "Keyspout"
  desc "Local vault with Operator and Vault apps and the ksp command"
  homepage "https://bruj0.net/keyspout/"

  depends_on macos: :sonoma

  pkg "Keyspout.pkg"

  uninstall script:  {{
              executable: "/Library/KeyspoutSetup/remove.sh",
              sudo:       true,
            }},
            pkgutil: "org.keyspout.desktop.setup"

  caveats <<~EOS
    This build uses ad hoc signatures. Apple has not notarized it.
    Finish setup in Terminal on the Operator desktop:
      /Library/KeyspoutSetup/Setup.command
    Quit both apps before uninstalling. Your CLI, account and vault stay on disk.
    https://bruj0.net/keyspout/docs/#desktop-setup
  EOS
end
'''


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    print(formula(args.image), end="")
