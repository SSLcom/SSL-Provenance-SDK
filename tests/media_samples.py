"""Minimal, valid sample assets for every format family the SDK supports,
built in code so the tests need no media files or encoders."""

import base64
import pathlib
import struct
import zlib

JPEG = (pathlib.Path(__file__).parent.parent / "examples" / "sample.jpg").read_bytes()


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def png() -> bytes:
    width = height = 16
    raw = b"".join(
        b"\x00" + b"".join(bytes([x * 16, y * 16, 128]) for x in range(width))
        for y in range(height)
    )
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + _png_chunk(b"IDAT", zlib.compress(raw))
        + _png_chunk(b"IEND", b"")
    )


def gif() -> bytes:
    # 1x1 GIF89a, two-colour palette.
    return (
        b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff"
        b"!\xf9\x04\x01\x00\x00\x00\x00"
        b",\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
    )


def tiff() -> bytes:
    """8x8 8-bit greyscale baseline TIFF (little-endian)."""
    width = height = 8
    pixels = bytes(range(width * height))
    entries = [
        (256, 3, 1, width),          # ImageWidth
        (257, 3, 1, height),         # ImageLength
        (258, 3, 1, 8),              # BitsPerSample
        (259, 3, 1, 1),              # Compression: none
        (262, 3, 1, 1),              # Photometric: BlackIsZero
        (273, 4, 1, 0),              # StripOffsets (patched below)
        (277, 3, 1, 1),              # SamplesPerPixel
        (278, 3, 1, height),         # RowsPerStrip
        (279, 4, 1, len(pixels)),    # StripByteCounts
    ]
    ifd_offset = 8
    ifd_size = 2 + 12 * len(entries) + 4
    data_offset = ifd_offset + ifd_size
    out = b"II*\x00" + struct.pack("<I", ifd_offset) + struct.pack("<H", len(entries))
    for tag, typ, count, value in entries:
        if tag == 273:
            value = data_offset
        if typ == 3:
            out += struct.pack("<HHIHH", tag, typ, count, value, 0)
        else:
            out += struct.pack("<HHII", tag, typ, count, value)
    return out + struct.pack("<I", 0) + pixels


def webp() -> bytes:
    # 1x1 lossless WebP.
    return base64.b64decode("UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==")


def _riff(form: bytes, chunks: bytes) -> bytes:
    return b"RIFF" + struct.pack("<I", 4 + len(chunks)) + form + chunks


def _chunk(kind: bytes, data: bytes) -> bytes:
    pad = b"\x00" if len(data) % 2 else b""
    return kind + struct.pack("<I", len(data)) + data + pad


def wav() -> bytes:
    rate, samples = 8000, 800
    fmt = struct.pack("<HHIIHH", 1, 1, rate, rate * 2, 2, 16)
    return _riff(b"WAVE", _chunk(b"fmt ", fmt) + _chunk(b"data", b"\x00\x00" * samples))


def avi() -> bytes:
    avih = struct.pack("<14I", 40000, 0, 0, 0x10, 1, 0, 1, 0, 8, 8, 0, 0, 0, 0)
    strh = b"vids" + b"DIB " + struct.pack("<IHHIIIIIIIIhhhh", 0, 0, 0, 0, 1, 25, 0, 1, 192, 0, 0, 0, 0, 8, 8)
    strf = struct.pack("<IiiHHIIiiII", 40, 8, 8, 1, 24, 0, 192, 0, 0, 0, 0)
    strl = _chunk(b"LIST", b"strl" + _chunk(b"strh", strh) + _chunk(b"strf", strf))
    hdrl = _chunk(b"LIST", b"hdrl" + _chunk(b"avih", avih) + strl)
    movi = _chunk(b"LIST", b"movi" + _chunk(b"00db", b"\x80" * 192))
    return _riff(b"AVI ", hdrl + movi)


def mp3() -> bytes:
    # MPEG-1 Layer III, 128 kbit/s, 44.1 kHz: 417-byte frames of silence.
    frame = b"\xff\xfb\x90\x64" + b"\x00" * 413
    return frame * 10


def flac() -> bytes:
    # STREAMINFO (last metadata block), no audio frames.
    info = struct.pack(">HH", 4096, 4096) + b"\x00\x00\x00" * 2
    # 44.1 kHz, 1 channel, 16 bits, 0 samples; MD5 zeros.
    sample_rate, channels, bits = 44100, 1, 16
    packed = (sample_rate << 44) | ((channels - 1) << 41) | ((bits - 1) << 36)
    info += packed.to_bytes(8, "big") + b"\x00" * 16
    return b"fLaC" + bytes([0x80]) + len(info).to_bytes(3, "big") + info


def _box(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + kind + payload


def _full_box(kind: bytes, version: int, flags: int, payload: bytes) -> bytes:
    return _box(kind, bytes([version]) + flags.to_bytes(3, "big") + payload)


def bmff(major: bytes, compatible: tuple) -> bytes:
    """ftyp + moov (mvhd) + mdat: the minimal ISO BMFF layout c2pa signs."""
    ftyp = _box(b"ftyp", major + struct.pack(">I", 0) + b"".join(compatible))
    mvhd = _full_box(
        b"mvhd", 0, 0,
        struct.pack(">IIII", 0, 0, 1000, 0)
        + struct.pack(">IH", 0x00010000, 0x0100) + b"\x00" * 10
        + struct.pack(">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)
        + b"\x00" * 24 + struct.pack(">I", 2),
    )
    return ftyp + _box(b"moov", mvhd) + _box(b"mdat", b"\x00" * 64)


def mp4() -> bytes:
    return bmff(b"isom", (b"isom", b"mp41"))


def mov() -> bytes:
    return bmff(b"qt  ", (b"qt  ",))


def m4a() -> bytes:
    return bmff(b"M4A ", (b"M4A ", b"mp42", b"isom"))


def heic() -> bytes:
    return bmff(b"heic", (b"mif1", b"heic"))


def avif() -> bytes:
    return bmff(b"avif", (b"mif1", b"avif"))


def svg() -> bytes:
    return (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10">'
        b'<rect width="10" height="10" fill="red"/></svg>\n'
    )


def jxl() -> bytes:
    # Bare JPEG XL codestream (the SDK wraps it in a container): 8x8 header,
    # followed by padding.
    return b"\xff\x0a" + b"\x00" * 62


#: One sample per supported content type. PDF is covered separately (sidecar).
SAMPLES = {
    "image/jpeg": lambda: JPEG,
    "image/png": png,
    "image/gif": gif,
    "image/tiff": tiff,
    "image/dng": tiff,
    "image/x-adobe-dng": tiff,
    "image/x-sony-arw": tiff,
    "image/x-nikon-nef": tiff,
    "image/webp": webp,
    "image/heic": heic,
    "image/heif": heic,
    "image/avif": avif,
    "image/svg+xml": svg,
    "application/svg+xml": svg,
    "image/jxl": jxl,
    "video/mp4": mp4,
    "application/mp4": mp4,
    "video/quicktime": mov,
    "video/x-m4v": mp4,
    "audio/mp4": m4a,
    "video/avi": avi,
    "video/msvideo": avi,
    "video/x-msvideo": avi,
    "application/x-troff-msvideo": avi,
    "audio/wav": wav,
    "audio/wave": wav,
    "audio/x-wav": wav,
    "audio/vnd.wave": wav,
    "audio/mpeg": mp3,
    "audio/flac": flac,
}
