"""Entry program for make.fun: Loaf Achieved: A Flour-Dusted Robot's First Sourdough.

Validates the bundled 1024x1024 artwork using only the Python 3.13 standard library
and writes deterministic bytes to /output/entry.png.
"""

import hashlib
import os
import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

MAX_BYTES = 1_048_576
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024
EXPECTED_SHA256 = "b834cdc50522d3b6ada87033c29cc28829cbbdbea3e348412392fbd604198852"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
SOF_MARKERS = {
    0xC0, 0xC1, 0xC2, 0xC3,
    0xC5, 0xC6, 0xC7,
    0xC9, 0xCA, 0xCB,
    0xCD, 0xCE, 0xCF,
}


def inspect_png(payload: bytes) -> tuple[str, int, int]:
    if len(payload) < 33 or payload[:8] != PNG_SIGNATURE:
        raise ValueError("Invalid PNG header")
    if payload[12:16] != b"IHDR":
        raise ValueError("Missing PNG IHDR chunk")
    width, height = struct.unpack(">II", payload[16:24])
    offset = 8
    saw_iend = False
    while offset + 12 <= len(payload):
        length = struct.unpack(">I", payload[offset : offset + 4])[0]
        chunk_type = payload[offset + 4 : offset + 8]
        data_end = offset + 8 + length
        if data_end + 4 > len(payload):
            raise ValueError(f"Truncated PNG chunk at byte {offset}")
        expected_crc = struct.unpack(">I", payload[data_end : data_end + 4])[0]
        actual_crc = zlib.crc32(payload[offset + 4 : data_end]) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise ValueError(f"PNG CRC mismatch in chunk {chunk_type!r}")
        offset = data_end + 4
        if chunk_type == b"IEND":
            saw_iend = True
            break
    if not saw_iend or offset != len(payload):
        raise ValueError("Incomplete PNG or trailing data after IEND")
    return ("png", width, height)


def inspect_jpeg(payload: bytes) -> tuple[str, int, int]:
    if len(payload) < 4 or payload[:3] != b"\xff\xd8\xff":
        raise ValueError("Invalid JPEG header")
    if payload[-2:] != b"\xff\xd9":
        raise ValueError("Incomplete JPEG: missing EOI marker")
    offset = 2
    while offset + 4 <= len(payload):
        if payload[offset] != 0xFF:
            raise ValueError(f"Unexpected JPEG byte at offset {offset}")
        while offset < len(payload) and payload[offset] == 0xFF:
            offset += 1
        if offset >= len(payload):
            break
        marker = payload[offset]
        offset += 1
        if marker in (0x01, 0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
            if marker == 0xD9:
                break
            continue
        if offset + 2 > len(payload):
            raise ValueError("Truncated JPEG segment length")
        seg_len = struct.unpack(">H", payload[offset : offset + 2])[0]
        if seg_len < 2 or offset + seg_len > len(payload):
            raise ValueError(f"Invalid JPEG segment length {seg_len}")
        if marker in SOF_MARKERS:
            if seg_len < 7:
                raise ValueError("Truncated JPEG SOF frame")
            height, width = struct.unpack(">HH", payload[offset + 3 : offset + 7])
            return ("jpeg", width, height)
        if marker == 0xDA:
            break
        offset += seg_len
    raise ValueError("Malformed JPEG: missing SOF header")


def inspect_image(payload: bytes) -> tuple[str, int, int, str]:
    if payload.startswith(PNG_SIGNATURE):
        fmt, width, height = inspect_png(payload)
    elif payload.startswith(b"\xff\xd8\xff"):
        fmt, width, height = inspect_jpeg(payload)
    else:
        raise ValueError("Unsupported image format: expected PNG or JPEG")
    if len(payload) == 0 or len(payload) > MAX_BYTES:
        raise ValueError(f"Image size {len(payload)} exceeds gate cap {MAX_BYTES}")
    if width != EXPECTED_WIDTH or height != EXPECTED_HEIGHT:
        raise ValueError(
            f"Image dimensions {width}x{height} do not match expected {EXPECTED_WIDTH}x{EXPECTED_HEIGHT}"
        )
    digest = hashlib.sha256(payload).hexdigest()
    if digest != EXPECTED_SHA256:
        raise ValueError(f"Image digest mismatch: expected {EXPECTED_SHA256}, got {digest}")
    return (fmt, width, height, digest)


def main() -> None:
    repo_dir = Path(__file__).resolve().parent
    source_path = repo_dir / "entry.png"
    output_dir = Path(os.environ.get("MAKEFUN_OUTPUT_DIR", "/output"))
    target_path = output_dir / "entry.png"

    payload = source_path.read_bytes()
    fmt, width, height, digest = inspect_image(payload)

    output_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = output_dir / ".entry.png.tmp"
    tmp_path.write_bytes(payload)
    tmp_path.replace(target_path)

    if "--verify" in sys.argv[1:]:
        print(f"ok format={fmt} size={width}x{height} bytes={len(payload)} sha256={digest}")


if __name__ == "__main__":
    main()
