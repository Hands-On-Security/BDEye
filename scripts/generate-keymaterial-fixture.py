#!/usr/bin/env python3
# Copyright (C) 2026 Pascal Gujer, Hands-On Security.
# SPDX-License-Identifier: GPL-3.0-only
# Additional author-attribution term: see LICENSE-NOTICE.md.
"""Generate disposable BitLocker metadata with independently encrypted test keys.

Development-only dependency: pycryptodome. Never use case evidence here.
"""
import hashlib
import json
import struct
import uuid
import zlib
from pathlib import Path

from Crypto.Cipher import AES

ROOT = Path(__file__).resolve().parent.parent / "testdata" / "synthetic"
VMK = bytes(range(32))
FVEK = bytes(range(32, 96))
FVEK_SECOND_COPY = bytes(range(96, 160))
RECOVERY = bytes(range(16))
SALT = bytes(range(0xa0, 0xb0))
CLEAR_KEY = bytes(range(0xc0, 0xe0))
CLEAR_KEY_128 = bytes(range(0xe0, 0xf0))


def datum(kind, payload, role=0):
    return struct.pack("<HHHH", len(payload) + 8, role, kind, 0) + payload


def key(algorithm, payload):
    return datum(1, struct.pack("<HH", algorithm, 0) + payload)


def encrypted(role, nonce, key_bytes, payload):
    cipher = AES.new(key_bytes, AES.MODE_CCM, nonce=nonce, mac_len=16)
    ciphertext, tag = cipher.encrypt_and_digest(payload)
    return datum(5, nonce + tag + ciphertext, role)


def stretched_password():
    state = bytearray(88)
    state[32:64] = hashlib.sha256(RECOVERY).digest()
    state[64:80] = SALT
    for count in range(0x100000):
        state[80:88] = struct.pack("<Q", count)
        state[:32] = hashlib.sha256(state).digest()
    return bytes(state[:32])


def main():
    password = "-".join(f"{int.from_bytes(RECOVERY[i:i+2], 'little') * 11:06d}"
                        for i in range(0, 16, 2))
    protector_id = uuid.UUID("12345678-1234-5678-9abc-def012345678")
    recovery_record = encrypted(18, bytes(range(0x10, 0x1c)), VMK, key(0x2000, RECOVERY))
    stretch = datum(3, struct.pack("<HH", 0x1000, 0) + SALT + recovery_record)
    vmk_record = encrypted(0, bytes(range(0x20, 0x2c)), stretched_password(), key(0x2003, VMK))
    protector = datum(8, protector_id.bytes_le + struct.pack("<QHH", 0, 0, 0x800)
                      + stretch + vmk_record, 2)
    clear_id = uuid.UUID("abcdef01-2345-6789-abcd-ef0123456789")
    def clear_protector_for(clear_bytes):
        nonce = bytes(range(0x50, 0x5c)) if len(clear_bytes) == 32 else bytes(range(0x60, 0x6c))
        return datum(8, clear_id.bytes_le + struct.pack("<QHH", 0, 0, 0)
                     + key(0x2000, clear_bytes)
                     + encrypted(0, nonce, clear_bytes, key(0x2003, VMK)), 2)
    def dataset_for(fvek_bytes, nonce, clear_bytes):
        entries = protector + (clear_protector_for(clear_bytes) if clear_bytes else b"") + encrypted(3, nonce, VMK, key(0x8005, fvek_bytes))
        return (struct.pack("<IIII", 48 + len(entries), 1, 48, 48 + len(entries))
                + uuid.UUID("11111111-2222-3333-4444-555555555555").bytes_le
                + struct.pack("<IHHQ", 1, 0x8005, 0, 0) + entries)
    def partition_for(clear_bytes):
        offsets = (4096, 12288, 20480)
        partition = bytearray(28672)
        partition[:3] = b"\xeb\x58\x90"
        partition[3:11] = b"-FVE-FS-"
        struct.pack_into("<H", partition, 11, 512)
        partition[13] = 8
        partition[160:176] = uuid.UUID("4967d63b-2e29-4ad8-8399-f6a339e3d001").bytes_le
        for index, offset in enumerate(offsets):
            struct.pack_into("<Q", partition, 176 + index * 8, offset)
        partition[510:512] = b"\x55\xaa"
        for copy_number, offset in enumerate(offsets):
            dataset = dataset_for(FVEK_SECOND_COPY, bytes(range(0x40, 0x4c)), clear_bytes) if copy_number == 1 else dataset_for(FVEK, bytes(range(0x30, 0x3c)), clear_bytes)
            block = bytearray(4096)
            block[:8] = b"-FVE-FS-"
            struct.pack_into("<HHHHQIIQQQQ", block, 8, 256, 2, 4, 4, len(partition), 0, 16,
                             *offsets, 0)
            block[64:64 + len(dataset)] = dataset
            trailer = struct.pack("<HHI", 8, 1, zlib.crc32(block))
            partition[offset:offset + len(block) + len(trailer)] = block + trailer
        return partition
    partition = partition_for(None)
    clear_partition = partition_for(CLEAR_KEY)
    clear_128_partition = partition_for(CLEAR_KEY_128)
    ROOT.mkdir(parents=True, exist_ok=True)
    (ROOT / "keymaterial.raw").write_bytes(partition)
    (ROOT / "clear-key.raw").write_bytes(clear_partition)
    (ROOT / "clear-key-128.raw").write_bytes(clear_128_partition)
    (ROOT / "keymaterial-expected.json").write_text(json.dumps({
        "recovery_password": password, "vmk_hex": VMK.hex(), "fvek_hex": FVEK.hex(),
        "fvek_hex_copy2": FVEK_SECOND_COPY.hex(),
        "protector_id": str(protector_id), "sha256": hashlib.sha256(partition).hexdigest(),
        "clear_key_hex": CLEAR_KEY.hex(), "clear_protector_id": str(clear_id),
        "clear_key_sha256": hashlib.sha256(clear_partition).hexdigest(),
        "clear_key_hex_128": CLEAR_KEY_128.hex(),
        "clear_key_128_sha256": hashlib.sha256(clear_128_partition).hexdigest(),
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
