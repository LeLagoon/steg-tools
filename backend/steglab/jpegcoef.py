"""Minimal baseline/extended-sequential JPEG entropy decoder that returns quantized DCT coefficients.

Only what steganalysis needs: Huffman decoding of SOF0/SOF1 images (any sampling, restart
intervals, interleaved or per-component scans). Progressive and arithmetic JPEGs are rejected.
"""
from __future__ import annotations

import re
import struct
import time
from dataclasses import dataclass

import numpy as np


class JpegUnsupported(Exception):
    pass


@dataclass
class Component:
    cid: int
    h: int
    v: int
    tq: int
    blocks: np.ndarray | None = None   # (rows, cols, 64) int16, zig-zag order
    dc_t: int = 0
    ac_t: int = 0


@dataclass
class Decoded:
    width: int
    height: int
    comps: list
    qtables: dict
    hmax: int
    vmax: int
    mcux: int
    mcuy: int

    def mcu_ordered(self) -> np.ndarray:
        """All blocks as (n_blocks, 64) in the order a JPEG encoder writes them (MCU interleaved)."""
        parts = []
        for c in self.comps:
            b = c.blocks.reshape(self.mcuy, c.v, self.mcux, c.h, 64).transpose(0, 2, 1, 3, 4)
            parts.append(b.reshape(self.mcuy, self.mcux, c.v * c.h, 64))
        return np.concatenate(parts, axis=2).reshape(-1, 64)


def _build_lut(counts: list[int], symbols: list[int]) -> list:
    """16-bit peek table -> (code_length << 8) | symbol (0 means invalid)."""
    lut = [0] * 65536
    code, k = 0, 0
    for length in range(1, 17):
        for _ in range(counts[length - 1]):
            start = code << (16 - length)
            span = 1 << (16 - length)
            if start + span > 65536:
                raise JpegUnsupported("corrupt Huffman table")
            lut[start:start + span] = [(length << 8) | symbols[k]] * span
            code += 1
            k += 1
        code <<= 1
    return lut


class _Bits:
    __slots__ = ("b", "pos", "buf", "cnt")

    def __init__(self, b: bytes):
        self.b, self.pos, self.buf, self.cnt = b, 0, 0, 0

    def peek16(self) -> int:
        while self.cnt < 16:
            byte = self.b[self.pos] if self.pos < len(self.b) else 0
            self.pos += 1
            self.buf = (self.buf << 8) | byte
            self.cnt += 8
        return (self.buf >> (self.cnt - 16)) & 0xFFFF

    def skip(self, n: int) -> None:
        self.cnt -= n
        self.buf &= (1 << self.cnt) - 1

    def get(self, n: int) -> int:
        if n == 0:
            return 0
        while self.cnt < n:
            byte = self.b[self.pos] if self.pos < len(self.b) else 0
            self.pos += 1
            self.buf = (self.buf << 8) | byte
            self.cnt += 8
        v = (self.buf >> (self.cnt - n)) & ((1 << n) - 1)
        self.cnt -= n
        self.buf &= (1 << self.cnt) - 1
        return v


_END = re.compile(rb"\xff[\x01-\xcf\xd8-\xfe]")
_RST = re.compile(rb"\xff[\xd0-\xd7]")


def decode(data: bytes, deadline: float | None = None, max_pixels: int = 16_000_000) -> Decoded:
    if data[:2] != b"\xff\xd8":
        raise JpegUnsupported("not a JPEG")
    qt: dict[int, np.ndarray] = {}
    dc_luts: dict[int, list] = {}
    ac_luts: dict[int, list] = {}
    comps: list[Component] = []
    frame = None
    restart = 0
    p, n = 2, len(data)
    while p + 4 <= n:
        if data[p] != 0xFF:
            p += 1
            continue
        m = data[p + 1]
        if m == 0xFF:
            p += 1
            continue
        if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7:
            p += 2
            continue
        if m == 0xD9:
            break
        seglen = struct.unpack(">H", data[p + 2:p + 4])[0]
        seg = data[p + 4:p + 2 + seglen]
        p += 2 + seglen
        if m == 0xDB:
            i = 0
            while i < len(seg):
                pq, tq = seg[i] >> 4, seg[i] & 15
                i += 1
                size = 128 if pq else 64
                dt = ">u2" if pq else "u1"
                qt[tq] = np.frombuffer(seg[i:i + size], dtype=dt).astype(np.int32)
                i += size
        elif m == 0xC4:
            i = 0
            while i + 17 <= len(seg):
                tc, th = seg[i] >> 4, seg[i] & 15
                counts = list(seg[i + 1:i + 17])
                total = sum(counts)
                symbols = list(seg[i + 17:i + 17 + total])
                (ac_luts if tc else dc_luts)[th] = _build_lut(counts, symbols)
                i += 17 + total
        elif m in (0xC0, 0xC1):
            prec, h, w, nc = struct.unpack(">BHHB", seg[:6])
            if prec != 8:
                raise JpegUnsupported(f"{prec}-bit samples are not supported")
            comps = [Component(seg[6 + 3 * i], seg[7 + 3 * i] >> 4, seg[7 + 3 * i] & 15, seg[8 + 3 * i]) for i in range(nc)]
            frame = (w, h)
        elif m in (0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            raise JpegUnsupported("progressive/arithmetic/lossless JPEG is not supported")
        elif m == 0xDD:
            restart = struct.unpack(">H", seg[:2])[0]
        elif m == 0xDA:
            if frame is None:
                raise JpegUnsupported("SOS before SOF")
            w, h = frame
            if w * h > max_pixels:
                raise JpegUnsupported(f"image too large for coefficient analysis ({w}x{h})")
            hmax = max(c.h for c in comps)
            vmax = max(c.v for c in comps)
            mcux, mcuy = -(-w // (8 * hmax)), -(-h // (8 * vmax))
            for c in comps:
                if c.blocks is None:
                    c.blocks = np.zeros((mcuy * c.v, mcux * c.h, 64), dtype=np.int16)
            ns = seg[0]
            scan = []
            for i in range(ns):
                cid, tbl = seg[1 + 2 * i], seg[2 + 2 * i]
                comp = next((c for c in comps if c.cid == cid), None)
                if comp is None:
                    raise JpegUnsupported("scan references unknown component")
                comp.dc_t, comp.ac_t = tbl >> 4, tbl & 15
                scan.append(comp)
            end = _END.search(data, p)
            raw = data[p:end.start() if end else n]
            p = end.start() if end else n
            _decode_scan(raw, scan, dc_luts, ac_luts, restart, mcux, mcuy, w, h, hmax, vmax, deadline)
    if frame is None or not comps or comps[0].blocks is None:
        raise JpegUnsupported("no decodable scan found")
    return Decoded(frame[0], frame[1], comps, qt, max(c.h for c in comps), max(c.v for c in comps),
                   -(-frame[0] // (8 * max(c.h for c in comps))), -(-frame[1] // (8 * max(c.v for c in comps))))


def _decode_scan(raw, scan, dc_luts, ac_luts, restart, mcux, mcuy, w, h, hmax, vmax, deadline) -> None:
    segments = _RST.split(raw) if restart else [raw]
    segments = [s.replace(b"\xff\x00", b"\xff") for s in segments]
    if len(scan) > 1:
        units = [(my, mx) for my in range(mcuy) for mx in range(mcux)]
        per_unit = [[(c, v, hh) for v in range(c.v) for hh in range(c.h)] for c in scan]
    else:
        c = scan[0]
        comp_w = -(-(w * c.h) // hmax)
        comp_h = -(-(h * c.v) // vmax)
        bw, bh = -(-comp_w // 8), -(-comp_h // 8)
        units = [(by, bx) for by in range(bh) for bx in range(bw)]
        per_unit = None
    interval = restart or len(units)
    ui = 0
    for seg in segments:
        if ui >= len(units):
            break
        br = _Bits(seg)
        pred = [0] * len(scan)
        for _ in range(interval):
            if ui >= len(units):
                break
            if deadline and (ui & 0xFF) == 0 and time.monotonic() > deadline:
                raise TimeoutError("JPEG decode time budget exceeded")
            a, b = units[ui]
            ui += 1
            if per_unit:
                for si, blocks in enumerate(per_unit):
                    for c, v, hh in blocks:
                        pred[si] = _block(br, c, dc_luts[c.dc_t], ac_luts[c.ac_t], pred[si], c.blocks[a * c.v + v, b * c.h + hh])
            else:
                c = scan[0]
                pred[0] = _block(br, c, dc_luts[c.dc_t], ac_luts[c.ac_t], pred[0], c.blocks[a, b])


def _extend(v: int, s: int) -> int:
    return v if v >= (1 << (s - 1)) else v - (1 << s) + 1


def _block(br: _Bits, c: Component, dct: list, act: list, pred: int, out: np.ndarray) -> int:
    e = dct[br.peek16()]
    if not e:
        raise JpegUnsupported("invalid DC Huffman code")
    br.skip(e >> 8)
    s = e & 0xFF
    if s:
        pred += _extend(br.get(s), s)
    out[0] = pred
    k = 1
    buf = {}
    while k < 64:
        e = act[br.peek16()]
        if not e:
            raise JpegUnsupported("invalid AC Huffman code")
        br.skip(e >> 8)
        rs = e & 0xFF
        r, s = rs >> 4, rs & 15
        if s == 0:
            if r == 15:
                k += 16
                continue
            break
        k += r
        if k > 63:
            break
        buf[k] = _extend(br.get(s), s)
        k += 1
    for idx, val in buf.items():
        out[idx] = val
    return pred
