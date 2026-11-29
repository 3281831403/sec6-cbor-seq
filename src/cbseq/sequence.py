"""Parsing of CBOR sequences (RFC 8742) with strict item rules."""

from __future__ import annotations

_MAX_DEPTH = 32
_MAX_ITEMS = 1000


def _check_minimal(value, floor):
    if value < floor:
        raise ValueError("non-minimal CBOR encoding")


def _identity(key):
    if isinstance(key, bool):
        return ("bool", key)
    if isinstance(key, int):
        return ("int", key)
    if isinstance(key, str):
        return ("str", key)
    if isinstance(key, (bytes, bytearray)):
        return ("bytes", bytes(key))
    raise ValueError("unsupported map key")


class _Decoder:
    def __init__(self, data):
        self.data = bytes(data)
        self.pos = 0

    def read(self, count):
        end = self.pos + count
        if end > len(self.data):
            raise ValueError("truncated CBOR")
        chunk = self.data[self.pos:end]
        self.pos = end
        return chunk

    def byte(self):
        if self.pos >= len(self.data):
            raise ValueError("truncated CBOR")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def argument(self, info):
        if info < 24:
            return info
        if info == 24:
            value = self.byte()
            _check_minimal(value, 24)
            return value
        if info == 25:
            value = int.from_bytes(self.read(2), "big")
            _check_minimal(value, 0x100)
            return value
        if info == 26:
            value = int.from_bytes(self.read(4), "big")
            _check_minimal(value, 0x10000)
            return value
        if info == 27:
            value = int.from_bytes(self.read(8), "big")
            _check_minimal(value, 0x100000000)
            return value
        if info == 31:
            raise ValueError("indefinite length is not supported")
        raise ValueError("unsupported additional info")

    def item(self, depth):
        if depth > _MAX_DEPTH:
            raise ValueError("nesting depth exceeded")
        initial = self.byte()
        major = initial >> 5
        info = initial & 0x1F
        if major == 0:
            return self.argument(info)
        if major == 1:
            return -1 - self.argument(info)
        if major == 2:
            return self.read(self.argument(info))
        if major == 3:
            raw = self.read(self.argument(info))
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError("invalid UTF-8 text string") from None
        if major == 4:
            length = self.argument(info)
            return [self.item(depth + 1) for _ in range(length)]
        if major == 5:
            length = self.argument(info)
            result = {}
            seen = set()
            for _ in range(length):
                key = self.item(depth + 1)
                identity = _identity(key)
                if identity in seen:
                    raise ValueError("duplicate map key")
                seen.add(identity)
                result[key] = self.item(depth + 1)
            return result
        if major == 6:
            raise ValueError("tags are not supported")
        if major == 7:
            if info == 20:
                return False
            if info == 21:
                return True
            if info == 22:
                return None
            raise ValueError("unsupported simple or floating-point value")
        raise ValueError("unsupported CBOR major type")


def _decode_all(data):
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("invalid CBOR sequence")
    decoder = _Decoder(data)
    items = []
    while decoder.pos < len(decoder.data):
        if len(items) >= _MAX_ITEMS:
            raise ValueError("too many items in sequence")
        start = decoder.pos
        value = decoder.item(0)
        items.append((value, decoder.data[start:decoder.pos]))
    return items


def parse_sequence(data):
    """Decode a CBOR sequence into a list of values."""
    return [value for value, _ in _decode_all(data)]


def split_sequence(data):
    """Split a CBOR sequence into the encoded bytes of each item."""
    return [raw for _, raw in _decode_all(data)]
