"""Verify the assembled artifact with its project prefix and nested docs links."""
from html.parser import HTMLParser
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1] / "site"


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.links = []
        self.ids = set()
        self.guides = set()
        self.menu = set()
        self.feed(path.read_text())
        self.close()
        if self.guides != self.menu:
            raise ValueError(f"{path} has unmatched guides {self.guides ^ self.menu}")

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if "id" in values:
            key = values["id"]
            if key in self.ids:
                raise ValueError(f"Duplicate ID {key}")
            self.ids.add(key)
            if values.get("class") == "guide":
                self.guides.add(key)
        if "data-mode" in values:
            self.menu.add(values["href"].removeprefix("#"))
        self.links.extend(values[k] for k in ("href", "src") if k in values)


def check(source, link, pages):
    url = urlsplit(link)
    if url.scheme == "https":
        return
    if url.scheme or url.netloc or url.path.startswith("/"):
        raise ValueError(f"Unsupported URL in {source.name} {link}")
    dest = (source.parent / unquote(url.path)).resolve() if url.path else source
    if dest.is_dir():
        dest /= "index.html"
    if not dest.is_relative_to(ROOT) or not dest.is_file():
        raise ValueError(f"Missing file in {source.name} {link}")
    if url.fragment and unquote(url.fragment) not in pages[dest].ids:
        raise ValueError(f"Missing fragment in {source.name} {link}")


if __name__ == "__main__":
    pages = {path: Page(path) for path in ROOT.rglob("*.html")}
    for path in [ROOT / "index.html", ROOT / "docs/index.html", ROOT / "readme.html"]:
        if path not in pages:
            raise ValueError(f"Missing {path}")
    # README links and the tap use permanent deep links on the deployed host.
    docs = pages[ROOT / "docs/index.html"]
    for anchor in ("binary", "start", "protected", "protected-cli", "install"):
        if anchor not in docs.guides:
            raise ValueError(f"Missing public guide #{anchor}")
    for path in (ROOT / "docs/index.html", ROOT / "readme.html", ROOT / "README.md"):
        if "brew install bruj0/tap/ksp" not in path.read_text():
            raise ValueError(f"Missing fully qualified Homebrew command in {path}")
    for path, page in pages.items():
        for link in page.links:
            check(path, link, pages)
    for css in ROOT.rglob("*.css"):
        for ref in re.findall(r"""(?:@import\s+|url\()[ "']*([^"')\s]+)""", css.read_text()):
            check(css, ref, pages)
    print(f"{len(pages)} pages and {sum(len(p.guides) for p in pages.values())} guides checked")
