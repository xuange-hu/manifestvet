"""Typed values the decoder used to drop as raw integers.

TYPE_DIMENSION and TYPE_FRACTION are the shapes a layout attribute actually
uses; returning the packed u32 turned `16dip` into 16908288 in every report
and MCP response. Colors are the same story with a hex prefix.

AOSP packs a complex value as mantissa<<0 with radix in bits 4-7 of the top
byte and the unit in bits 0-3. radix 3 means "no fractional bits", i.e.
value == mantissa, which is how these fixtures are built.
"""
from manifestvet.axml import (
    TYPE_DIMENSION,
    TYPE_FRACTION,
    TYPE_INT_COLOR_ARGB8,
    _decode_value,
)


class _Pool:
    def get(self, index):
        return ""


def _complex(mantissa: int, unit: int, radix: int = 3) -> int:
    return (radix << 28) | (unit << 24) | (mantissa & 0xFFFFFF)


def test_dimension_decodes_to_points():
    assert _decode_value(b"", TYPE_DIMENSION, _complex(16, 1), _Pool()) == "16dip"


def test_sp_unit():
    assert _decode_value(b"", TYPE_DIMENSION, _complex(14, 2), _Pool()) == "14sp"


def test_negative_dimension_keeps_its_sign():
    assert _decode_value(b"", TYPE_DIMENSION, _complex(-8, 1), _Pool()) == "-8dip"


def test_fraction_decodes_to_percent():
    assert _decode_value(b"", TYPE_FRACTION, _complex(50, 0), _Pool()) == "50%"


def test_fraction_relative_to_parent():
    assert _decode_value(b"", TYPE_FRACTION, _complex(25, 1), _Pool()) == "25%p"


def test_color_is_hex():
    assert _decode_value(b"", TYPE_INT_COLOR_ARGB8, 0xFF3366CC, _Pool()) == "#ff3366cc"


def test_unknown_type_still_falls_back_to_the_raw_integer():
    assert _decode_value(b"", 0x7F, 1234, _Pool()) == 1234