#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

LEGACY_XOR_CONST = 0x81A79011
DEFAULT_MAX_PATH_LEN = 4096
TOKEN_MAGIC = bytes((0xB0, 0xD0))
TOKEN_TYPES = {0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0xD1}
SCRIPTISH_EXTS = {
    ".act", ".act(copy)", ".stk", ".equ", ".etc", ".dgn", ".mob", ".obj", ".ai", ".als",
    ".atk", ".key", ".map", ".ptl", ".qst", ".skl", ".til", ".cre", ".cos", ".aic",
}
COMMON_EXTS = {
    b"ani", b"equ", b"act", b"stk", b"obj", b"als", b"atk", b"ai", b"til", b"key",
    b"ptl", b"map", b"qst", b"skl", b"mob", b"nut", b"apd", b"dgn", b"aic", b"etc",
    b"img", b"str", b"lst", b"cre", b"cos", b"lua", b"json", b"dat", b"wrd", b"xui",
}


@dataclass(slots=True)
class PvfHeader:
    checksum_len: int
    checksum: bytes
    version: int
    dir_tree_len: int
    dir_tree_crc: int
    file_count: int
    header_len: int
    file_tree_offset: int
    file_tree_len: int
    pvf_size: int

    def as_dict(self) -> dict:
        return {
            "checksum_len": self.checksum_len,
            "checksum": self.checksum.decode("ascii", errors="replace"),
            "version": self.version,
            "dir_tree_len": self.dir_tree_len,
            "dir_tree_crc": self.dir_tree_crc,
            "file_count": self.file_count,
            "header_len": self.header_len,
            "file_tree_offset": self.file_tree_offset,
            "file_tree_len": self.file_tree_len,
            "pvf_size": self.pvf_size,
            "raw_numeric_header_hex": [
                f"0x{self.version:08x}",
                f"0x{self.dir_tree_len:08x}",
                f"0x{self.dir_tree_crc:08x}",
                f"0x{self.file_count:08x}",
            ],
        }


@dataclass(slots=True)
class CodecCandidate:
    codec: str
    key: Optional[int]
    parsed_entries: int
    first_path: str
    first_file_size: int
    first_crc: int
    first_rel_offset: int
    score: float

    def as_dict(self) -> dict:
        return {
            "codec": self.codec,
            "key": None if self.key is None else f"0x{self.key:08x}",
            "parsed_entries": self.parsed_entries,
            "first_path": self.first_path,
            "first_file_size": self.first_file_size,
            "first_crc": f"0x{self.first_crc:08x}",
            "first_rel_offset": self.first_rel_offset,
            "score": round(self.score, 3),
        }


@dataclass(slots=True)
class PvfEntry:
    index: int
    file_number: int
    path: str
    file_size: int
    crc: int
    rel_offset: int
    aligned_size: int
    dir_entry_offset: int


def configure_stdio() -> None:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def u32(data: bytes | bytearray | memoryview, off: int = 0) -> int:
    return struct.unpack_from("<I", data, off)[0]


def rol32(v: int, r: int) -> int:
    return ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF


def ror32(v: int, r: int) -> int:
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF


def sha256_bytes(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def write_json(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def parse_header(pvf: Path) -> PvfHeader:
    size = pvf.stat().st_size
    with pvf.open("rb") as f:
        b = f.read(4)
        if len(b) != 4:
            raise ValueError("PVF too short")
        checksum_len = struct.unpack("<I", b)[0]
        if checksum_len <= 0 or checksum_len > 4096:
            raise ValueError(f"unsupported/non-classic PVF checksum length={checksum_len}")
        checksum = f.read(checksum_len)
        rest = f.read(16)
    if len(checksum) != checksum_len or len(rest) != 16:
        raise ValueError("truncated PVF header")
    version, dir_tree_len, dir_tree_crc, file_count = struct.unpack("<IIII", rest)
    header_len = 4 + checksum_len + 16
    file_tree_offset = header_len + dir_tree_len
    if file_tree_offset > size:
        raise ValueError(f"invalid dir_tree_len: file_tree_offset={file_tree_offset} > size={size}")
    return PvfHeader(
        checksum_len=checksum_len,
        checksum=checksum,
        version=version,
        dir_tree_len=dir_tree_len,
        dir_tree_crc=dir_tree_crc,
        file_count=file_count,
        header_len=header_len,
        file_tree_offset=file_tree_offset,
        file_tree_len=size - file_tree_offset,
        pvf_size=size,
    )


def rot_xor_block_r(data: bytes | bytearray | memoryview, key: int, rotate: int, *, decrypt: bool) -> bytes:
    src = bytes(data)
    out = bytearray(src)
    n = len(out)
    if n % 4:
        out.extend(b"\0" * (4 - n % 4))
    key &= 0xFFFFFFFF
    rotate &= 31
    if rotate == 0:
        raise ValueError("rotate count must be in 1..31")
    for off in range(0, len(out), 4):
        v = struct.unpack_from("<I", out, off)[0]
        v = ror32(v ^ key, rotate) if decrypt else (rol32(v, rotate) ^ key)
        struct.pack_into("<I", out, off, v)
    return bytes(out[:n])


def rot_xor_block(data: bytes | bytearray | memoryview, key: int, *, decrypt: bool) -> bytes:
    return rot_xor_block_r(data, key, 6, decrypt=decrypt)


def xor32_block(data: bytes | bytearray | memoryview, key: int) -> bytes:
    src = bytes(data)
    out = bytearray(src)
    kb = struct.pack("<I", key & 0xFFFFFFFF)
    dword_len = len(out) & ~3
    if dword_len:
        words = memoryview(out)[:dword_len].cast("I")
        k = key & 0xFFFFFFFF
        for i in range(len(words)):
            words[i] ^= k
        del words
    for i in range(dword_len, len(out)):
        out[i] ^= kb[i & 3]
    return bytes(out)


def payload_crypt_block(data: bytes | bytearray | memoryview, crc_key: int, *, decrypt: bool) -> bytes:
    return rot_xor_block(data, LEGACY_XOR_CONST ^ (crc_key & 0xFFFFFFFF), decrypt=decrypt)


def decode_dir(data: bytes, h: PvfHeader, codec: str, key: Optional[int] = None) -> bytes:
    if codec == "none":
        return data
    if codec == "legacy-rot":
        return rot_xor_block(data, h.dir_tree_crc, decrypt=True)
    if codec == "classic-rot":
        return rot_xor_block(data, LEGACY_XOR_CONST ^ h.dir_tree_crc, decrypt=True)
    if codec == "private-rot3":
        if key is None:
            raise ValueError("private-rot3 codec needs key")
        return rot_xor_block_r(data, key, 3, decrypt=True)
    if codec == "xor32":
        if key is None:
            raise ValueError("xor32 codec needs key")
        return xor32_block(data, key)
    raise ValueError(f"unknown codec {codec}")


def encode_dir(data: bytes, h: PvfHeader, codec: str, key: Optional[int] = None) -> bytes:
    if codec == "none":
        return data
    if codec == "legacy-rot":
        return rot_xor_block(data, h.dir_tree_crc, decrypt=False)
    if codec == "classic-rot":
        return rot_xor_block(data, LEGACY_XOR_CONST ^ h.dir_tree_crc, decrypt=False)
    if codec == "private-rot3":
        if key is None:
            raise ValueError("private-rot3 codec needs key")
        return rot_xor_block_r(data, key, 3, decrypt=False)
    if codec == "xor32":
        if key is None:
            raise ValueError("xor32 codec needs key")
        return xor32_block(data, key)
    raise ValueError(f"unknown codec {codec}")


def path_score(raw_path: bytes) -> float:
    if not raw_path or b"\0" in raw_path:
        return -1000.0
    printable = sum(32 <= c <= 126 for c in raw_path) / len(raw_path)
    alpha = sum((65 <= c <= 90) or (97 <= c <= 122) for c in raw_path) / len(raw_path)
    slash_count = raw_path.count(b"/") + raw_path.count(b"\\")
    dot_count = raw_path.count(b".")
    bad_chars = sum(c in b'<>:"|?*' for c in raw_path)
    tail = raw_path.rsplit(b".", 1)[-1].lower() if b"." in raw_path[-16:] else b""
    ext_bonus = 6.0 if tail in COMMON_EXTS else 0.0
    return printable * 30.0 + alpha * 6.0 + min(slash_count, 8) * 2.5 + min(dot_count, 3) * 1.5 + ext_bonus - bad_chars * 20.0


def score_dir_prefix(plain: bytes, h: PvfHeader, max_entries: int = 16) -> Optional[CodecCandidate]:
    pos = 0
    score = 0.0
    first = None
    count = 0
    for _ in range(max_entries):
        if pos + 8 > len(plain):
            break
        file_number, name_len = struct.unpack_from("<II", plain, pos)
        pos += 8
        if name_len <= 0 or name_len > DEFAULT_MAX_PATH_LEN or pos + name_len + 12 > len(plain):
            break
        raw_path = plain[pos:pos + name_len]
        pos += name_len
        file_size, crc, rel_offset = struct.unpack_from("<III", plain, pos)
        pos += 12
        aligned = (file_size + 3) & ~3
        if file_size > h.file_tree_len or rel_offset + aligned > h.file_tree_len:
            break
        ps = path_score(raw_path)
        if ps < 0:
            break
        score += ps
        if rel_offset % 4 == 0:
            score += 2.0
        if first is None:
            first = (raw_path, file_size, crc, rel_offset)
        count += 1
    if not first or count == 0:
        return None
    raw_path, fs, crc, rel = first
    return CodecCandidate("", None, count, raw_path.decode("latin1", errors="replace").replace("\\", "/"), fs, crc, rel, score)


def detect_dir_codec(raw_dir: bytes, h: PvfHeader, forced_codec: str = "auto", forced_key: Optional[int] = None) -> tuple[str, Optional[int], list[CodecCandidate]]:
    sample = raw_dir[:8192]
    candidates: list[CodecCandidate] = []

    def try_codec(codec: str, key: Optional[int] = None) -> None:
        try:
            plain = decode_dir(sample, h, codec, key)
            cand = score_dir_prefix(plain, h)
            if cand:
                cand.codec = codec
                cand.key = key
                candidates.append(cand)
        except Exception:
            return

    if forced_codec != "auto":
        if forced_codec == "xor32" and forced_key is None:
            enc_name_len = u32(sample, 4) if len(sample) >= 8 else 0
            for possible_len in range(1, min(DEFAULT_MAX_PATH_LEN, len(sample) - 20) + 1):
                try_codec("xor32", enc_name_len ^ possible_len)
        elif forced_codec == "private-rot3" and forced_key is None:
            enc_name_len = u32(sample, 4) if len(sample) >= 8 else 0
            for possible_len in range(1, min(DEFAULT_MAX_PATH_LEN, len(sample) - 20) + 1):
                try_codec("private-rot3", enc_name_len ^ rol32(possible_len, 3))
        else:
            try_codec(forced_codec, forced_key)
        if not candidates:
            raise ValueError(f"forced dir codec {forced_codec} did not parse")
        candidates.sort(key=lambda c: (c.parsed_entries, c.score), reverse=True)
        best = candidates[0]
        return best.codec, best.key, candidates

    for codec in ("none", "legacy-rot", "classic-rot"):
        try_codec(codec)
    if len(sample) >= 8:
        enc_name_len = u32(sample, 4)
        for possible_len in range(1, min(DEFAULT_MAX_PATH_LEN, len(sample) - 20) + 1):
            try_codec("private-rot3", enc_name_len ^ rol32(possible_len, 3))
            try_codec("xor32", enc_name_len ^ possible_len)
    candidates.sort(key=lambda c: (c.parsed_entries, c.score), reverse=True)
    if not candidates:
        first_words = [f"0x{u32(sample, i):08x}" for i in range(0, min(len(sample), 32), 4)]
        raise ValueError(f"unable to detect directory codec; first dwords={first_words}")
    best = candidates[0]
    return best.codec, best.key, candidates


def parse_dir_count(dir_plain: bytes, h: PvfHeader) -> tuple[int, int]:
    pos = 0
    for i in range(h.file_count):
        if pos + 8 > len(dir_plain):
            raise ValueError(f"directory truncated at entry {i} pos={pos}")
        _file_number, name_len = struct.unpack_from("<II", dir_plain, pos)
        pos += 8
        if name_len <= 0 or name_len > DEFAULT_MAX_PATH_LEN or pos + name_len + 12 > len(dir_plain):
            raise ValueError(f"bad path length at entry {i}: {name_len}")
        pos += name_len
        file_size, _crc, rel_offset = struct.unpack_from("<III", dir_plain, pos)
        pos += 12
        aligned = (file_size + 3) & ~3
        if rel_offset + aligned > h.file_tree_len:
            raise ValueError(f"entry {i} outside file tree")
    return h.file_count, pos


def parse_dir_entries(dir_plain: bytes, h: PvfHeader) -> list[PvfEntry]:
    entries: list[PvfEntry] = []
    pos = 0
    for i in range(h.file_count):
        entry_off = pos
        if pos + 8 > len(dir_plain):
            raise ValueError(f"directory truncated at entry {i} pos={pos}")
        file_number, name_len = struct.unpack_from("<II", dir_plain, pos)
        pos += 8
        if name_len <= 0 or name_len > DEFAULT_MAX_PATH_LEN or pos + name_len + 12 > len(dir_plain):
            raise ValueError(f"bad path length at entry {i}: {name_len}")
        raw_path = dir_plain[pos:pos + name_len]
        pos += name_len
        file_size, crc, rel_offset = struct.unpack_from("<III", dir_plain, pos)
        pos += 12
        aligned = (file_size + 3) & ~3
        if rel_offset + aligned > h.file_tree_len:
            raise ValueError(f"entry {i} outside file tree")
        path = raw_path.decode("utf-8", errors="replace").replace("\\", "/")
        entries.append(PvfEntry(i, file_number, path, file_size, crc, rel_offset, aligned, entry_off))
    return entries


def is_bare_token_stream_at_plus2(data: bytes) -> bool:
    if len(data) < 12 or data.startswith(TOKEN_MAGIC):
        return False
    body_len = len(data) - 2
    if body_len <= 0 or body_len % 5 != 0:
        return False
    total = body_len // 5
    if total < 2:
        return False
    good = 0
    stringish = 0
    for pos in range(2, len(data), 5):
        token_type = data[pos]
        value = u32(data, pos + 1)
        if token_type in TOKEN_TYPES:
            good += 1
        if token_type in {0x05, 0x06, 0x07, 0x08} and value < 5_000_000:
            stringish += 1
    return good >= max(2, int(total * 0.80)) and stringish >= 1


def normalize_payload_token_magic(src: Path, out_tmp: Path, h: PvfHeader, entries: list[PvfEntry], *, input_payload_offset: int, output_payload_offset: int, max_examples: int = 20) -> dict:
    changed = 0
    scanned = 0
    examples: list[dict[str, object]] = []
    with src.open("rb") as fsrc, out_tmp.open("r+b") as fdst:
        for e in entries:
            ext = Path(e.path).suffix.lower()
            if ext not in SCRIPTISH_EXTS or e.file_size < 12 or e.aligned_size <= 0:
                continue
            scanned += 1
            fsrc.seek(input_payload_offset + e.rel_offset)
            enc = fsrc.read(e.aligned_size)
            if len(enc) != e.aligned_size:
                raise ValueError(f"truncated payload for {e.path}")
            dec = bytearray(payload_crypt_block(enc, e.crc, decrypt=True))
            file_data = bytes(dec[:e.file_size])
            if not is_bare_token_stream_at_plus2(file_data):
                continue
            old0, old1 = dec[0], dec[1]
            dec[0] = TOKEN_MAGIC[0]
            dec[1] = TOKEN_MAGIC[1]
            new_enc = payload_crypt_block(bytes(dec), e.crc, decrypt=False)
            fdst.seek(output_payload_offset + e.rel_offset)
            fdst.write(new_enc[:e.aligned_size])
            changed += 1
            if len(examples) < max_examples:
                examples.append({
                    "path": e.path,
                    "file_size": e.file_size,
                    "crc": f"0x{e.crc:08x}",
                    "rel_offset": e.rel_offset,
                    "old_magic": f"{old0:02x}{old1:02x}",
                    "new_magic": "b0d0",
                })
    return {"scanned_scriptish_payloads": scanned, "normalized_token_magic_count": changed, "examples": examples}


def convert(src: Path, out: Path, *, input_codec: str = "auto", input_key: Optional[int] = None, output_codec: str = "classic-rot", force: bool = False) -> dict:
    src = src.resolve()
    out = out.resolve()
    if src == out:
        raise ValueError("output path must differ from input path")
    if out.exists() and not force:
        raise FileExistsError(f"output exists: {out} (use --force)")
    out.parent.mkdir(parents=True, exist_ok=True)

    t0 = time.time()
    h = parse_header(src)
    with src.open("rb") as f:
        header = f.read(h.header_len)
        raw_dir = f.read(h.dir_tree_len)
        if len(raw_dir) != h.dir_tree_len:
            raise ValueError("truncated directory tree")

    detected_codec, detected_key, candidates = detect_dir_codec(raw_dir, h, forced_codec=input_codec, forced_key=input_key)
    dir_plain = decode_dir(raw_dir, h, detected_codec, detected_key)
    parsed_count, used_len = parse_dir_count(dir_plain, h)
    entries = parse_dir_entries(dir_plain, h)
    if used_len != h.dir_tree_len:
        padding = dir_plain[used_len:]
        if any(padding):
            raise ValueError(f"non-zero directory padding after parsed entries: used={used_len} len={h.dir_tree_len}")
    out_dir = encode_dir(dir_plain, h, output_codec)
    if len(out_dir) != h.dir_tree_len:
        raise AssertionError("directory size changed")

    tmp = out.with_suffix(out.suffix + ".tmp")
    with src.open("rb") as fsrc, tmp.open("wb") as fdst:
        fdst.write(header)
        fdst.write(out_dir)
        fsrc.seek(h.file_tree_offset)
        shutil.copyfileobj(fsrc, fdst, length=32 * 1024 * 1024)

    output_payload_offset = h.header_len + h.dir_tree_len
    token_magic_summary = normalize_payload_token_magic(
        src,
        tmp,
        h,
        entries,
        input_payload_offset=h.file_tree_offset,
        output_payload_offset=output_payload_offset,
    )
    tmp.replace(out)

    out_h = parse_header(out)
    with out.open("rb") as f:
        f.seek(out_h.header_len)
        verify_raw_dir = f.read(out_h.dir_tree_len)
    verify_codec, verify_key, verify_candidates = detect_dir_codec(verify_raw_dir, out_h)
    verify_plain = decode_dir(verify_raw_dir, out_h, verify_codec, verify_key)
    verify_count, verify_used = parse_dir_count(verify_plain, out_h)

    return {
        "status": "ok",
        "src": str(src),
        "out": str(out),
        "src_size": h.pvf_size,
        "out_size": out.stat().st_size,
        "header": h.as_dict(),
        "input_codec": detected_codec,
        "input_key": None if detected_key is None else f"0x{detected_key:08x}",
        "output_codec": output_codec,
        "parsed_entries": parsed_count,
        "dir_tree_used_len": used_len,
        "dir_tree_sha256_plain": sha256_bytes(dir_plain),
        "payload_policy": "directory tree codec is converted; script-like +2 token streams are normalized to B0D0 for tool-readable text",
        "normalize_token_magic": True,
        "token_magic_normalization": token_magic_summary,
        "verify_output_codec": verify_codec,
        "verify_output_key": None if verify_key is None else f"0x{verify_key:08x}",
        "verify_entries": verify_count,
        "verify_dir_tree_used_len": verify_used,
        "codec_candidates": [c.as_dict() for c in candidates[:5]],
        "verify_codec_candidates": [c.as_dict() for c in verify_candidates[:5]],
        "elapsed_sec": round(time.time() - t0, 3),
    }


def parse_int_auto(text: str | None) -> Optional[int]:
    return None if text is None else int(text, 0)


def main(argv: Optional[list[str]] = None) -> int:
    configure_stdio()
    ap = argparse.ArgumentParser(description="Convert classic-header private-rot3/xor32/classic PVF directory tree to tool-readable classic-rot PVF")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("convert", help="convert PVF directory codec")
    c.add_argument("--src", type=Path, required=True)
    c.add_argument("--out", type=Path, required=True)
    c.add_argument("--input-codec", default="auto", choices=["auto", "none", "legacy-rot", "classic-rot", "xor32", "private-rot3"])
    c.add_argument("--input-key", help="optional input-format parameter (decimal or 0x-prefixed hex)")
    c.add_argument("--output-codec", default="classic-rot", choices=["classic-rot", "legacy-rot", "none"])
    c.add_argument("--force", action="store_true")
    c.add_argument("--summary", type=Path, help="optional summary JSON path")

    p = ap.parse_args(argv)
    if p.cmd == "convert":
        if p.summary and p.summary.resolve() in (p.src.resolve(), p.out.resolve()):
            ap.error("input, output, and summary require different paths")
        summary = convert(
            p.src,
            p.out,
            input_codec=p.input_codec,
            input_key=parse_int_auto(p.input_key),
            output_codec=p.output_codec,
            force=p.force,
        )
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        if p.summary:
            write_json(p.summary, summary)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
