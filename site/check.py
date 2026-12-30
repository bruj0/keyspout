"""Check static Pages paths and guide anchors before uploading the artifact."""
from pathlib import Path
import re

root = Path(__file__).resolve().parent
for page in root.rglob("*.html"):
    for ref in re.findall(r'(?:href|src)="([^"]+)"', page.read_text()):
        if ref.startswith("https://"):
            continue
        path, _, anchor = ref.partition("#")
        destination = (page.parent / path).resolve() if path else page
        if not destination.is_relative_to(root) or not destination.is_file():
            raise SystemExit(f"{page.name} missing {ref}")
        if anchor and f'id="{anchor}"' not in destination.read_text():
            raise SystemExit(f"{page.name} missing anchor {ref}")
