"""Pack the standard and Retina PNG variants in the macOS icon container."""
import struct
import sys
from pathlib import Path


def chunk(kind, data):
    return struct.pack(">4sI", kind.encode("ascii"), len(data) + 8) + data


def write_icons(folder, output):
    sizes = {16: ("icp4", "ic11"), 32: ("icp5", "ic12"), 128: ("ic07", "ic13"),
             256: ("ic08", "ic14"), 512: ("ic09", "ic10")}
    images = []
    for size, names in sizes.items():
        for suffix, kind in zip(("", "@2x"), names):
            data = (folder / f"icon_{size}x{size}{suffix}.png").read_bytes()
            images.append(chunk(kind, data))
    output.write_bytes(chunk("icns", b"".join(images)))


if __name__ == "__main__":
    write_icons(Path(sys.argv[1]), Path(sys.argv[2]))
