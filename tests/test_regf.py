from __future__ import annotations

import io
import logging
import struct
from typing import BinaryIO

import pytest

from dissect.regf import regf
from dissect.regf.exceptions import RegistryKeyNotFoundError


def test_regf(system_hive: BinaryIO) -> None:
    hive = regf.RegistryHive(system_hive)

    root = hive.root()

    assert len(list(root.subkeys())) == 17
    assert root.name == "ROOT"
    assert root.path == ""
    assert hive.open("Software") is root.subkey("Software") is root.subkey("software")

    key_path = "ControlSet001\\Control\\Lsa"
    lsa = hive.open(key_path)

    assert lsa.name == "Lsa"
    assert lsa.path == key_path
    assert lsa.subkey("JD").class_name == "cdebfed5"
    assert lsa.subkey("Skew1").class_name == "7db4e11c"
    assert lsa.subkey("GBG").class_name == "b185f3f2"
    assert lsa.subkey("Data").class_name == "a282942c"

    assert hive.open("ControlSet001\\Services\\Tcpip\\Parameters\\DNSRegisteredAdapters").class_name == "DynDRootClass"

    assert list(hive.walk())


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (
            b"",
            "",
        ),
        (
            b"The Quick Brown Fox\x00Jumped Over The Lazy Dog",
            "The Quick Brown Fox",
        ),
        (
            b"The Quick Brown Fox\x00Jumped Over The Lazy Dog\x00",
            "The Quick Brown Fox",
        ),
        (
            b"The Quick Brown Fox",
            "The Quick Brown Fox",
        ),
        (
            "The Quick Brown Fox\x00Jumped Over The Lazy Dog".encode("utf-16-le"),
            "The Quick Brown Fox",
        ),
        (
            "The Quick Brown Fox\x00Jumped Over The Lazy Dog\x00".encode("utf-16-le"),
            "The Quick Brown Fox",
        ),
        (
            "The Quick Brown Fox\x00Jumped Over The Lazy Dog".encode("utf-16-le") + b"\x00",
            "The Quick Brown Fox",
        ),
        (
            "The Quick Brown Fox".encode("utf-16-le"),
            "The Quick Brown Fox",
        ),
        (
            b"\xe4bcd\x00",  # interpreted as latin1
            "äbcd",
        ),
        (
            b"\xe4bcd",  # interpreted as utf-16-le
            "拤摣",
        ),
        (
            b"\x41\x00\x00\x01\x42\x00",
            "AĀB",
        ),
    ],
)
def test_try_decode_sz(data: bytes, expected: str) -> None:
    assert regf.try_decode_sz(data) == expected


def test_bad_keyvalue_cell_entry(bad_key_value_cell_hive: BinaryIO, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, regf.log.name):
        hive = regf.RegistryHive(bad_key_value_cell_hive)
        root = hive.root()

        assert len(list(root.subkeys())) == 1
        svc = root.subkey("Service")

        values = list(svc.values())

        assert len(values) == 2
        value_dict = {v.name: v for v in values}

        assert "Type" in value_dict
        assert value_dict["Type"].type == 4  # REG_DWORD
        assert value_dict["Type"].value == 224

        assert "Start" in value_dict
        assert value_dict["Start"].type == 4  # REG_DWORD
        assert value_dict["Start"].value == 3

    assert "Invalid cell signature b'6\\x00' at offset 0x130" in caplog.text


def test_fastleaf_non_ascii_subkey(fastleaf_hive: BinaryIO) -> None:
    hive = regf.RegistryHive(fastleaf_hive)
    root = hive.root()

    assert isinstance(root._subkey_list, regf.FastLeaf)

    key = root.subkey("Администратор")
    assert key.name == "Администратор"

    key = root.subkey("Гость")
    assert key.name == "Гость"

    with pytest.raises(RegistryKeyNotFoundError):
        root.subkey("Missing")


def _cyclic_index_root_hive() -> bytes:
    """Build a minimal hive whose root points at two index-root cells that reference each other."""
    hbin = bytearray(4096)
    struct.pack_into("<III", hbin, 0, 0x6E696268, 0, 4096)

    nk = bytearray(76)
    nk[0:2] = b"nk"
    struct.pack_into("<H", nk, 2, 0x0004 | 0x0020)  # HIVE_ENTRY | COMP_NAME
    struct.pack_into("<I", nk, 16, 0xFFFFFFFF)  # Parent
    struct.pack_into("<II", nk, 20, 1, 0)  # SubKeyCounts
    struct.pack_into("<I", nk, 48, 0xFFFFFFFF)  # Class
    struct.pack_into("<HH", nk, 72, 4, 0)  # NameLength, ClassLength

    root_offset = 0x20
    root_size = (4 + len(nk) + 4 + 7) & ~7
    a_offset = root_offset + root_size
    b_offset = a_offset + 16
    struct.pack_into("<II", nk, 28, a_offset, 0)  # SubKeyLists

    data = bytes(nk) + b"ROOT"
    struct.pack_into("<i", hbin, root_offset, root_size)
    hbin[root_offset + 4 : root_offset + 4 + len(data)] = data

    for offset, other in ((a_offset, b_offset), (b_offset, a_offset)):
        index = b"ri" + struct.pack("<H", 1) + struct.pack("<i", other)
        struct.pack_into("<i", hbin, offset, 16)
        hbin[offset + 4 : offset + 4 + len(index)] = index

    hbase = bytearray(4096)
    struct.pack_into("<I", hbase, 0, 0x66676572)
    struct.pack_into("<II", hbase, 4, 1, 1)
    struct.pack_into("<II", hbase, 20, 1, 5)
    struct.pack_into("<I", hbase, 36, root_offset)
    struct.pack_into("<I", hbase, 40, 4096)
    return bytes(hbase) + bytes(hbin)


def test_index_root_cycle() -> None:
    hive = regf.RegistryHive(io.BytesIO(_cyclic_index_root_hive()))
    root = hive.root()

    assert isinstance(root._subkey_list, regf.IndexRoot)
    assert list(root.subkeys()) == []

    with pytest.raises(RegistryKeyNotFoundError):
        root.subkey("Missing")
