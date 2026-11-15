"""resources.arsc reader tests.

The table is *built* at runtime (like the AXML writer does for manifests), so
the repo stays free of binary fixtures and the tests can carve shapes no real
APK on hand provides: reference cycles, dangling references, locale variants
and both string-pool encodings.
"""

from __future__ import annotations

import struct
import zipfile

import _helpers  # noqa: F401
import pytest

from manifestvet import apk, arsc, axmlwrite, model
from manifestvet.cli import main

# -- builder ----------------------------------------------------------------

CHUNK_STRING_POOL = 0x0001
CHUNK_TABLE = 0x0002
CHUNK_PACKAGE = 0x0100
CHUNK_TYPE_SPEC = 0x0202
CHUNK_TYPE = 0x0201

PKG_ID = 0x7F


def _encode_pool(strings: list[str], utf8: bool) -> bytes:
    blobs = bytearray()
    offsets: list[int] = []
    for text in strings:
        offsets.append(len(blobs))
        if utf8:
            raw = text.encode("utf-8")
            blobs += struct.pack("<H", len(text.encode("utf-16-le")) // 2)
            blobs += struct.pack("<B", len(raw)) + raw + b"\x00"
        else:
            raw = text.encode("utf-16-le")
            blobs += struct.pack("<H", len(raw) // 2) + raw + b"\x00\x00"
    while len(blobs) % 4:
        blobs += b"\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    size = strings_start + len(blobs)
    out = bytearray()
    out += struct.pack("<HHIIIIII", CHUNK_STRING_POOL, header_size, size, len(strings), 0,
                       0x0100 if utf8 else 0, strings_start, 0)
    for offset in offsets:
        out += struct.pack("<I", offset)
    out += blobs
    return bytes(out)


def _type_chunk(type_id: int, entry_count: int, entries: dict[int, bytes],
                config_size: int = 12, locale: bytes = b"\x00\x00\x00\x00") -> bytes:
    """One ResTable_type chunk; ``entries`` maps entry_id -> entry bytes."""
    header_size = 20 + config_size
    offsets = []
    body = bytearray()
    for index in range(entry_count):
        if index not in entries:
            offsets.append(0xFFFFFFFF)
            continue
        offsets.append(len(body))
        body += entries[index]
    while len(body) % 4:
        body += b"\x00"
    entries_start = header_size + 4 * entry_count
    size = entries_start + len(body)
    config = struct.pack("<IHH", config_size, 0, 0) + locale
    config += b"\x00" * (config_size - len(config))
    out = bytearray()
    out += struct.pack("<HHIBBHII", CHUNK_TYPE, header_size, size, type_id, 0, 0,
                       entry_count, entries_start)
    out += config
    for offset in offsets:
        out += struct.pack("<I", offset)
    out += body
    return bytes(out)


def _simple_entry(key_index: int, value_type: int, value_data: int) -> bytes:
    return struct.pack("<HHI", 8, 0, key_index) + struct.pack("<HBBI", 8, 0, value_type, value_data)


def _complex_entry(key_index: int) -> bytes:
    # FLAG_COMPLEX entry with one map: enough for "present but bag" semantics.
    return struct.pack("<HHI", 16, 0x0001, key_index) + struct.pack("<II", 0, 1) + \
        struct.pack("<IHBBI", 0x7F010000, 8, 0, 0x03, 0)


def _type_spec(type_id: int, entry_count: int) -> bytes:
    out = bytearray(struct.pack("<HHIBBHI", CHUNK_TYPE_SPEC, 16, 16 + 4 * entry_count,
                                type_id, 0, 0, entry_count))
    out += b"\x00" * (4 * entry_count)
    return bytes(out)


def build_arsc(*, utf8: bool = True, config_size: int = 12) -> bytes:
    """A small but representative table (see module docstring for the shapes)."""
    type_pool = _encode_pool(["string", "bool", "integer", "style"], utf8)
    key_pool = _encode_pool(["app_name", "alias_name", "loop_a", "loop_b", "dangling",
                             "enabled", "answer", "fancy"], utf8)
    value_pool = _encode_pool(["Demo App", "Demo App FR"], utf8)

    # type 1 "string": 0=app_name, 1=alias->app_name, 2<->3 cycle, 4=dangling
    string_entries = {
        0: _simple_entry(0, 0x03, 0),
        1: _simple_entry(1, 0x01, (PKG_ID << 24) | (1 << 16) | 0),
        2: _simple_entry(2, 0x01, (PKG_ID << 24) | (1 << 16) | 3),
        3: _simple_entry(3, 0x01, (PKG_ID << 24) | (1 << 16) | 2),
        4: _simple_entry(4, 0x01, (PKG_ID << 24) | (1 << 16) | 0x99),
    }
    # fr-FR locale variant of entry 0; the default variant must win.
    # ResTable_config locale bytes: one char per byte, 'a' is stored as 1.
    fr = bytes([ord("f") - ord("a") + 1, ord("r") - ord("a") + 1,
                ord("F") - ord("A") + 1, ord("R") - ord("A") + 1])
    string_fr = _type_chunk(1, 5, {0: _simple_entry(0, 0x03, 1)},
                            config_size=config_size, locale=fr)

    bool_entries = {0: _simple_entry(5, 0x12, 1)}
    int_entries = {0: _simple_entry(6, 0x10, 42)}
    style_entries = {0: _complex_entry(7)}

    package_body = bytearray()
    package_body += type_pool
    package_body += key_pool
    package_body += _type_spec(1, 5)
    package_body += _type_chunk(1, 5, string_entries, config_size=config_size)
    package_body += string_fr
    package_body += _type_spec(2, 1)
    package_body += _type_chunk(2, 1, bool_entries, config_size=config_size)
    package_body += _type_spec(3, 1)
    package_body += _type_chunk(3, 1, int_entries, config_size=config_size)
    package_body += _type_spec(4, 1)
    package_body += _type_chunk(4, 1, style_entries, config_size=config_size)

    header_size = 288
    package_size = header_size + len(package_body)
    name = "app".encode("utf-16-le") + b"\x00" * (256 - 6)
    package = bytearray()
    package += struct.pack("<HHI", CHUNK_PACKAGE, header_size, package_size)
    package += struct.pack("<I", PKG_ID)
    package += name
    package += struct.pack("<II", header_size, 4)              # typeStrings, lastPublicType
    package += struct.pack("<II", header_size + len(type_pool), 8)  # keyStrings, lastPublicKey
    package += struct.pack("<I", 0)                            # typeIdOffset
    package += package_body

    total = 12 + len(value_pool) + len(package)
    out = bytearray()
    out += struct.pack("<HHII", CHUNK_TABLE, 12, total, 1)
    out += value_pool
    out += package
    return bytes(out)


RES_APP_NAME = (PKG_ID << 24) | (1 << 16) | 0
RES_ALIAS = (PKG_ID << 24) | (1 << 16) | 1
RES_ENABLED = (PKG_ID << 24) | (2 << 16) | 0
RES_ANSWER = (PKG_ID << 24) | (3 << 16) | 0
RES_FANCY = (PKG_ID << 24) | (4 << 16) | 0


@pytest.fixture(scope="module")
def table() -> arsc.ResourceTable:
    return arsc.parse(build_arsc())


# -- structure --------------------------------------------------------------


def test_looks_like_arsc():
    assert arsc.looks_like_arsc(build_arsc())
    assert not arsc.looks_like_arsc(b"\x03\x00garbage")


def test_package_identity(table):
    assert len(table.packages) == 1
    pkg = table.packages[0]
    assert pkg.id == PKG_ID
    assert pkg.name == "app"
    assert pkg.type_names == ["string", "bool", "integer", "style"]
    assert pkg.key_names[0] == "app_name"


def test_entry_counts(table):
    assert table.entry_count == 5 + 1 + 1 + 1  # string + bool + integer + style


def test_parse_ref_and_format_id():
    assert arsc.parse_ref("@0x7f010000") == RES_APP_NAME
    assert arsc.parse_ref("@null") is None
    assert arsc.parse_ref("plain") is None
    assert arsc.parse_ref(123) is None
    assert arsc.format_id(RES_APP_NAME) == "@0x7f010000"


# -- resolution -------------------------------------------------------------


def test_resolve_string_value(table):
    got = table.resolve(RES_APP_NAME)
    assert got is not None
    assert got.value == "Demo App"
    assert got.ref == "@string/app_name"
    assert got.key == "app_name"
    assert got.type_name == "string"
    assert got.via == []


def test_resolve_follows_reference_chain(table):
    got = table.resolve(RES_ALIAS)
    assert got is not None
    assert got.value == "Demo App"
    assert got.via == [RES_ALIAS]
    assert got.ref == "@string/app_name"


def test_resolve_int_and_bool(table):
    assert table.resolve(RES_ENABLED).value is True
    assert table.resolve(RES_ANSWER).value == 42


def test_resolve_zero_and_unknown_return_none(table):
    assert table.resolve(0) is None
    assert table.resolve(0x7F010099) is None  # dangling target has no entry
    assert table.resolve(0x01020304) is None  # unknown package


def test_resolve_cycle_is_none(table):
    assert table.resolve((PKG_ID << 24) | (1 << 16) | 2) is None
    assert table.resolve((PKG_ID << 24) | (1 << 16) | 3) is None


def test_complex_entry_is_recorded_not_decoded(table):
    got = table.resolve(RES_FANCY)
    assert got is not None
    assert got.value is None
    entry = table.lookup(RES_FANCY)[3]
    assert entry.complex is True
    assert entry.key == "fancy"


def test_locale_default_variant_wins(table):
    assert table.resolve(RES_APP_NAME).value == "Demo App"


def test_entry_offsets_are_stable_evidence(table):
    first = table.lookup(RES_APP_NAME)[3].offset
    again = arsc.parse(build_arsc()).lookup(RES_APP_NAME)[3].offset
    assert first == again
    assert 0 < first < len(table.data)


def test_describe_falls_back_to_hex(table):
    assert table.describe(0x7F010099) == "@0x7f010099"


# -- encodings and layouts --------------------------------------------------


def test_utf16_pool_variant_resolves():
    got = arsc.parse(build_arsc(utf8=False)).resolve(RES_APP_NAME)
    assert got.value == "Demo App"


def test_modern_config_size_offset_array_still_found():
    # aapt2 writes ResTable_config of 52..64 bytes; offsets follow headerSize.
    got = arsc.parse(build_arsc(config_size=52)).resolve(RES_ALIAS)
    assert got.value == "Demo App"


# -- error paths ------------------------------------------------------------


@pytest.mark.parametrize(
    "blob",
    [
        b"",
        b"\x02\x00\x0c\x00",  # truncated table header
        struct.pack("<HHII", CHUNK_TABLE, 12, 400, 1) + b"\x00" * 8,  # size overruns data
    ],
)
def test_garbage_raises(blob):
    with pytest.raises(arsc.ArscError):
        arsc.parse(blob)


# -- apk + model integration ------------------------------------------------


def _zip_with(*names: bytes) -> bytes:
    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("AndroidManifest.xml", names[0])
        if len(names) > 1:
            archive.writestr("resources.arsc", names[1])
    return buf.getvalue()


def test_resources_from_apk(tmp_path):
    arsc_blob = build_arsc()
    manifest = axmlwrite.compile_text(_helpers.manifest("<application android:label=\"hi\"/>"))
    with_arsc = tmp_path / "with.apk"
    with_arsc.write_bytes(_zip_with(manifest, arsc_blob))
    without = tmp_path / "without.apk"
    without.write_bytes(_zip_with(manifest))
    assert apk.resources_from_apk(with_arsc) == arsc_blob
    assert apk.resources_from_apk(without) is None
    assert apk.resources_from_apk(tmp_path / "nope.xml") is None


def test_model_load_resolves_reference_values():
    xml = _helpers.manifest('<application android:label="@0x7f010001"/>')
    data = axmlwrite.compile_text(xml)
    table = arsc.parse(build_arsc())

    app_unresolved = model.load(data)
    assert app_unresolved.app_attrs.get("label") == "@0x7f010001"

    app = model.load(data, resources=table)
    assert app.app_attrs.get("label") == "Demo App"


def test_model_load_without_table_keeps_id():
    xml = _helpers.manifest('<application android:label="@0x7f010001"/>')
    app = model.load(axmlwrite.compile_text(xml))
    assert app.app_attrs.get("label") == "@0x7f010001"


def test_apply_resources_keeps_raw_attribute():
    from manifestvet.model import _apply_resources

    xml = _helpers.manifest('<application android:label="@0x7f010001"/>')
    from manifestvet import axml

    doc = axml.parse(axmlwrite.compile_text(xml))
    target = doc.root.find("application").get_attr("label")
    raw_before = target.raw
    _apply_resources(doc, arsc.parse(build_arsc()))
    resolved_attr = doc.root.find("application").get_attr("label")
    assert resolved_attr.value == "Demo App"
    assert resolved_attr.raw == raw_before


# -- CLI --------------------------------------------------------------------


def _write_inputs(tmp_path):
    arsc_file = tmp_path / "resources.arsc"
    arsc_file.write_bytes(build_arsc())
    return arsc_file


def test_cli_arsc_summary(tmp_path, capsys):
    arsc_file = _write_inputs(tmp_path)
    assert main(["arsc", str(arsc_file)]) == 0
    out = capsys.readouterr().out
    assert "1 package(s)" in out
    assert "package 0x7f app" in out
    assert "string (type id 1): 5 entries" in out


def test_cli_arsc_summary_json(tmp_path, capsys):
    import json

    arsc_file = _write_inputs(tmp_path)
    assert main(["arsc", str(arsc_file), "-f", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["entry_count"] == 8
    assert payload["packages"][0]["id"] == "0x7f"


def test_cli_arsc_resolve_text(tmp_path, capsys):
    arsc_file = _write_inputs(tmp_path)
    assert main(["arsc", str(arsc_file), "--id", "0x7f010001"]) == 0
    out = capsys.readouterr().out
    assert "'Demo App'" in out
    assert "@string/app_name" in out
    assert "offset 0x" in out


def test_cli_arsc_resolve_chain_json(tmp_path, capsys):
    import json

    arsc_file = _write_inputs(tmp_path)
    assert main(["arsc", str(arsc_file), "--id", hex(RES_ALIAS), "-f", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["resolved"] is True
    assert payload["value"] == "Demo App"
    assert payload["via"] == ["@0x7f010001"]


def test_cli_arsc_unresolved_id(tmp_path, capsys):
    arsc_file = _write_inputs(tmp_path)
    assert main(["arsc", str(arsc_file), "--id", "0x7f010099"]) == 0
    assert "no entry" in capsys.readouterr().out


def test_cli_arsc_bad_id_and_missing_file(tmp_path, capsys):
    arsc_file = _write_inputs(tmp_path)
    assert main(["arsc", str(arsc_file), "--id", "zz"]) == 2
    assert main(["arsc", str(tmp_path / "missing.arsc")]) == 2


def test_cli_arsc_apk_and_no_table(tmp_path, capsys):
    manifest = axmlwrite.compile_text(_helpers.manifest("<application/>"))
    with_arsc = tmp_path / "with.apk"
    with_arsc.write_bytes(_zip_with(manifest, build_arsc()))
    without = tmp_path / "without.apk"
    without.write_bytes(_zip_with(manifest))
    assert main(["arsc", str(with_arsc)]) == 0
    assert "1 package(s)" in capsys.readouterr().out
    assert main(["arsc", str(without)]) == 2
    assert "no resources.arsc" in capsys.readouterr().err


def test_cli_scan_on_apk_with_table_smoke(tmp_path, capsys):
    xml = _helpers.manifest('<application android:label="@0x7f010001" android:allowBackup="false"/>')
    manifest = axmlwrite.compile_text(xml)
    blob = tmp_path / "app.apk"
    blob.write_bytes(_zip_with(manifest, build_arsc()))
    code = main(["scan", str(blob), "--fail-on", "none", "-f", "json"])
    assert code in (0, 1)
    assert "com.example.app" in capsys.readouterr().out
