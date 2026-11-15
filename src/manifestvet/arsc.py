"""``resources.arsc`` reader -- read-only, minimal, evidence-carrying.

The manifest stores attribute values that point into the resource table
(``android:label="@string/app_name"`` compiles to a ``TYPE_REFERENCE`` whose
data is ``0x7f010001``).  Without the table those attributes decode to opaque
``@0x...`` strings and every rule that reasons about labels, permission names
or provider authorities is blind to the real value.

Scope is deliberately narrow:

* read the global string pool, packages, type specs and type chunks;
* resolve ``0xPPTTEEEE`` ids through reference chains to a literal value;
* keep the byte offset of the entry that produced the answer, so findings can
  cite the evidence like everything else in manifestvet.

Not in scope (yet): writing, config matching (locale/density qualifiers only
pick a winner, they are not ranked), and bag (complex) values -- a style or
array entry is recorded as present-but-complex instead of decoding its maps.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

from .axml import StringPool, _u16, _u32

RES_TABLE_TYPE = 0x0002
RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_PACKAGE_TYPE = 0x0100
RES_TABLE_TYPE_SPEC_TYPE = 0x0202
RES_TABLE_TYPE_TYPE = 0x0201

FLAG_COMPLEX = 0x0001
NO_ENTRY = 0xFFFFFFFF

# Res_value data types (same numbering as axml.TYPE_*).
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DYNAMIC_REFERENCE = 0x07
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

# "0x7f010001" -- the string form axml._decode_value produces for references.
_REF_RE = re.compile(r"^@0x([0-9a-fA-F]{8})$")

_MAX_CHAIN = 8


class ArscError(ValueError):
    """The bytes are not a readable resource table."""


@dataclass
class Entry:
    """One resource entry (``ResTable_entry`` + its ``Res_value``)."""

    key: str
    offset: int
    value: object  # decoded literal, or the target id (int) for references
    value_type: int
    complex: bool = False
    locale: str = ""


@dataclass
class Resolved:
    """The answer plus the path taken to get there (evidence)."""

    res_id: int
    value: object
    ref: str  # "@string/app_name" when names are known, else "@0x7f010001"
    type_name: str
    key: str
    offset: int  # byte offset of the entry inside the .arsc
    via: list[int] = field(default_factory=list)  # reference chain followed


@dataclass
class Package:
    id: int
    name: str
    offset: int
    type_names: list[str] = field(default_factory=list)
    key_names: list[str] = field(default_factory=list)
    entries: dict[int, dict[int, Entry]] = field(default_factory=dict)

    def add_entry(self, type_id: int, entry_id: int, entry: Entry) -> None:
        """Insert, preferring the default-locale variant when both exist."""
        bucket = self.entries.setdefault(type_id, {})
        existing = bucket.get(entry_id)
        if existing is not None and existing.locale == "" and entry.locale != "":
            return
        bucket[entry_id] = entry

    def describe(self, type_id: int, entry_id: int) -> str:
        type_name = self.type_names[type_id - 1] if 0 < type_id <= len(self.type_names) else "unknown"
        entry = self.entries.get(type_id, {}).get(entry_id)
        key = entry.key if entry is not None else f"entry{entry_id}"
        return f"@{type_name}/{key}"

    @property
    def entry_count(self) -> int:
        return sum(len(bucket) for bucket in self.entries.values())


class ResourceTable:
    """A parsed ``resources.arsc``."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.global_pool: StringPool | None = None
        self.packages: list[Package] = []
        self._by_id: dict[int, Package] = {}

    def package(self, package_id: int) -> Package | None:
        return self._by_id.get(package_id)

    def lookup(self, res_id: int) -> tuple[Package, int, int, Entry] | None:
        """``0xPPTTEEEE`` -> (package, type_id, entry_id, entry) or None."""
        pkg = self._by_id.get((res_id >> 24) & 0xFF)
        if pkg is None:
            return None
        type_id = (res_id >> 16) & 0xFF
        entry_id = res_id & 0xFFFF
        entry = pkg.entries.get(type_id, {}).get(entry_id)
        if entry is None:
            return None
        return pkg, type_id, entry_id, entry

    def describe(self, res_id: int) -> str:
        found = self.lookup(res_id)
        if found is None:
            return format_id(res_id)
        pkg, type_id, entry_id, _ = found
        return pkg.describe(type_id, entry_id)

    def resolve(self, res_id: int) -> Resolved | None:
        """Follow reference chains to a literal value.

        Returns ``None`` for id 0, unknown ids, dangling references and
        reference cycles (the chain is capped at :data:`_MAX_CHAIN` hops).
        """
        if not res_id:
            return None
        chain: list[int] = []
        seen: set[int] = set()
        current = res_id
        for _ in range(_MAX_CHAIN):
            if current in seen:
                return None
            seen.add(current)
            found = self.lookup(current)
            if found is None:
                return None
            pkg, type_id, entry_id, entry = found
            if entry.value_type in (TYPE_REFERENCE, TYPE_DYNAMIC_REFERENCE) and isinstance(entry.value, int):
                if not entry.value:
                    return None
                chain.append(current)
                current = entry.value
                continue
            value = entry.value
            if entry.value_type == TYPE_ATTRIBUTE:
                value = f"?{format_id(current)}"
            return Resolved(
                res_id=res_id,
                value=value,
                ref=pkg.describe(type_id, entry_id),
                type_name=pkg.type_names[type_id - 1] if 0 < type_id <= len(pkg.type_names) else "unknown",
                key=entry.key,
                offset=entry.offset,
                via=chain,
            )
        return None

    @property
    def entry_count(self) -> int:
        return sum(pkg.entry_count for pkg in self.packages)


def format_id(res_id: int) -> str:
    return f"@0x{res_id:08x}"


def parse_ref(value: str) -> int | None:
    """``"@0x7f010001"`` -> ``0x7f010001``; anything else -> None."""
    if not isinstance(value, str):
        return None
    match = _REF_RE.match(value)
    return int(match.group(1), 16) if match else None


def looks_like_arsc(data: bytes) -> bool:
    return len(data) >= 12 and _u16(data, 0) == RES_TABLE_TYPE


def parse(data: bytes) -> ResourceTable:
    """Parse a ``resources.arsc`` blob.  Raises :class:`ArscError` on garbage."""
    if not looks_like_arsc(data):
        raise ArscError("not a resource table: RES_TABLE_TYPE chunk header missing")
    table = ResourceTable(data)
    file_size = _u32(data, 4)
    header_size = _u16(data, 2)
    if file_size > len(data):
        raise ArscError(f"resource table claims {file_size} bytes, only {len(data)} present")
    pos = header_size
    end = file_size
    while pos + 8 <= end:
        chunk_type = _u16(data, pos)
        chunk_header = _u16(data, pos + 2)
        chunk_size = _u32(data, pos + 4)
        if chunk_size < 8 or pos + chunk_size > end:
            raise ArscError(f"bad chunk size {chunk_size} at {pos:#x}")
        if chunk_type == RES_STRING_POOL_TYPE and table.global_pool is None:
            table.global_pool = StringPool(data, pos, chunk_size)
        elif chunk_type == RES_TABLE_PACKAGE_TYPE:
            package = _parse_package(data, pos, chunk_header, chunk_size, table.global_pool)
            table.packages.append(package)
            table._by_id[package.id] = package
        pos += chunk_size
    return table


def _parse_package(
    data: bytes, pos: int, header_size: int, size: int, global_pool: StringPool | None
) -> Package:
    if header_size < 284 or pos + size > len(data):
        raise ArscError(f"package chunk too small at {pos:#x}")
    package_id = _u32(data, pos + 8)
    raw_name = data[pos + 12 : pos + 12 + 256]
    name = raw_name.decode("utf-16-le", "replace").split("\x00", 1)[0]
    type_strings_off = _u32(data, pos + 268)
    key_strings_off = _u32(data, pos + 276)
    package = Package(id=package_id, name=name, offset=pos)

    type_pool = StringPool(data, pos + type_strings_off, _u32(data, pos + type_strings_off + 4))
    key_pool = StringPool(data, pos + key_strings_off, _u32(data, pos + key_strings_off + 4))
    package.type_names = list(type_pool.strings)
    package.key_names = list(key_pool.strings)

    cursor = pos + header_size
    package_end = pos + size
    while cursor + 8 <= package_end:
        chunk_type = _u16(data, cursor)
        chunk_header = _u16(data, cursor + 2)
        chunk_size = _u32(data, cursor + 4)
        if chunk_size < 8 or cursor + chunk_size > package_end:
            raise ArscError(f"bad chunk size {chunk_size} at {cursor:#x}")
        if chunk_type == RES_TABLE_TYPE_TYPE:
            _parse_type(data, cursor, chunk_header, chunk_size, package, global_pool)
        # RES_TABLE_TYPE_SPEC_TYPE carries only per-entry flags; the entries
        # themselves live in the type chunks, so specs are skipped on purpose.
        cursor += chunk_size
    return package


def _parse_type(
    data: bytes,
    pos: int,
    header_size: int,
    size: int,
    package: Package,
    global_pool: StringPool | None,
) -> None:
    type_id = data[pos + 8]
    entry_count = _u32(data, pos + 12)
    entries_start = _u32(data, pos + 16)
    locale = _config_locale(data, pos + 20)

    offsets_at = pos + header_size
    entries_at = pos + entries_start
    for index in range(entry_count):
        slot = offsets_at + 4 * index
        if slot + 4 > pos + size:
            raise ArscError(f"offset array overruns chunk at {pos:#x}")
        entry_off = _u32(data, slot)
        if entry_off == NO_ENTRY:
            continue
        entry_at = entries_at + entry_off
        if entry_at + 8 > pos + size:
            raise ArscError(f"entry overruns chunk at {entry_at:#x}")
        entry_size = _u16(data, entry_at)
        if entry_size < 8:
            raise ArscError(f"entry size {entry_size} too small at {entry_at:#x}")
        flags = _u16(data, entry_at + 2)
        key_index = _u32(data, entry_at + 4)
        key = package.key_names[key_index] if key_index < len(package.key_names) else f"key{key_index}"
        if flags & FLAG_COMPLEX:
            package.add_entry(type_id, index, Entry(key=key, offset=entry_at, value=None,
                                                    value_type=0, complex=True, locale=locale))
            continue
        value_at = entry_at + 8
        if value_at + 8 > pos + size:
            raise ArscError(f"value overruns chunk at {value_at:#x}")
        value_type = data[value_at + 3]
        value_data = _u32(data, value_at + 4)
        value = _decode(value_type, value_data, global_pool)
        package.add_entry(
            type_id,
            index,
            Entry(key=key, offset=entry_at, value=value, value_type=value_type, locale=locale),
        )


def _decode(value_type: int, value_data: int, global_pool: StringPool | None) -> object:
    if value_type == TYPE_STRING:
        return global_pool.get(value_data) if global_pool is not None else None
    if value_type == TYPE_INT_BOOLEAN:
        return value_data != 0
    if value_type == TYPE_INT_DEC:
        return struct.unpack("<i", struct.pack("<I", value_data))[0]
    if value_type == TYPE_INT_HEX:
        return value_data
    if value_type == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", value_data))[0]
    if value_type in (TYPE_REFERENCE, TYPE_DYNAMIC_REFERENCE, TYPE_ATTRIBUTE):
        return value_data  # resolved through the chain, not flattened here
    return value_data


def _config_locale(data: bytes, pos: int) -> str:
    """Best-effort locale string (``""`` for the default config).

    ``ResTable_config`` stores ``language[2]``/``country[2]`` as one character
    per byte (``'a'`` is stored as 1); the BCP-47 packed form (high bit of the
    first byte) is treated as "not a simple locale" and ignored.
    """
    if pos + 12 > len(data):
        return ""
    config_size = _u32(data, pos)
    if config_size < 12 or pos + config_size > len(data):
        return ""
    lang0, lang1, c0, c1 = data[pos + 8 : pos + 12]
    if lang0 & 0x80 or not lang0:
        return ""
    language = "".join(chr(ord("a") + b - 1) for b in (lang0, lang1) if b)
    country = "".join(chr(ord("A") + b - 1) for b in (c0, c1) if b)
    return language + (f"-r{country}" if country else "")
