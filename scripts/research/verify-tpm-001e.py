#!/usr/bin/env python3
# Copyright (C) 2026 Pascal Gujer, Hands-On Security.
# SPDX-License-Identifier: GPL-3.0-only
# Additional author-attribution term: see LICENSE-NOTICE.md.
"""Read and replay a v1 TPM binding's PCR metadata at explicit image offsets.

Research utility, not an image scanner. Supports the observed zero-initialized
PCR 0..15, SHA-1/SHA-256, and PCR-event digest-array layout. Opens input read-only.
Offsets within a metadata block must be supplied from a separate inspection.
"""

import argparse
import datetime
import hashlib
import json
import struct
import sys
import uuid


def require(condition, message):
    if not condition:
        raise ValueError(message)


def header(data):
    require(len(data) >= 8, "truncated datum header")
    size, role, kind, flags = struct.unpack_from("<4H", data)
    require(size == len(data), "datum size does not match buffer")
    return role, kind, flags


def children(data, start):
    result = []
    while start < len(data):
        require(start + 8 <= len(data), "truncated nested datum header")
        size = struct.unpack_from("<H", data, start)[0]
        require(size >= 8 and start + size <= len(data), "invalid nested datum size")
        child = data[start:start + size]
        header(child)
        result.append(child)
        start += size
    return result


def only(items, role, kind):
    found = [d for d in items if header(d)[:2] == (role, kind)]
    require(len(found) == 1, f"expected one role {role:#x}, type {kind:#x} datum")
    return found[0]


def read_datum(stream, offset):
    stream.seek(offset)
    prefix = stream.read(8)
    require(len(prefix) == 8, "datum offset is outside the image")
    size = struct.unpack_from("<H", prefix)[0]
    require(size >= 8, "invalid datum size")
    data = prefix + stream.read(size - 8)
    header(data)
    return data


def guid(data):
    return str(uuid.UUID(bytes_le=data))


def verify(tpm, extension, pcr_info):
    require(header(tpm)[1] == 0x0006 and len(tpm) >= 12, "expected TPM blob 0x0006")
    require(header(extension)[1] == 0x001e and len(extension) >= 0x38,
            "expected TPM blob extension 0x001e")
    require(header(pcr_info)[:2] == (0x001e, 0x001d) and len(pcr_info) >= 0x34,
            "expected PCR-info type 0x001d, role 0x001e")
    require(struct.unpack_from("<H", extension, 8)[0] == 1,
            "unsupported TPM blob extension version")
    require(struct.unpack_from("<H", pcr_info, 8)[0] == 1,
            "unsupported PCR-info version")
    require(extension[0x28:0x38] == pcr_info[0x12:0x22], "PCR-info GUID mismatch")
    require(extension[0x0a:0x1a] == pcr_info[0x22:0x32], "binding GUID mismatch")
    require((header(extension)[2] & 4) == (header(pcr_info)[2] & 4),
            "extension and PCR-info flag 0x0004 differ")

    bitmap = struct.unpack_from("<I", tpm, 8)[0]
    require(bitmap >> 24 == 0, "unsupported PCR bitmap")
    selected = [pcr for pcr in range(24) if bitmap & (1 << pcr)]
    algorithm = struct.unpack_from("<H", extension, 0x26)[0]
    require(algorithm in (4, 11), "replay supports SHA-1 and SHA-256 only")
    hash_name = {4: "sha1", 11: "sha256"}[algorithm]
    digest_size = hashlib.new(hash_name).digest_size
    array = only(children(extension, 0x38), 0x1f, 0x1a)
    saved = array[8:]
    require(len(saved) == digest_size * len(selected), "final-PCR array length mismatch")

    pcr_records = children(pcr_info, 0x34)
    count = struct.unpack_from("<H", pcr_info, 0x32)[0]
    require(count == len(pcr_records) == len(selected), "PCR-info count mismatch")
    result = []
    for position, record in enumerate(pcr_records):
        require(header(record)[1] == 0x1c and len(record) >= 14, "expected PCR-data 0x001c")
        version, pcr, event_count = struct.unpack_from("<3H", record, 8)
        require(version == 1, "unsupported PCR-data version")
        require(pcr == selected[position], "PCR-data order differs from bitmap order")
        require(pcr <= 15, "replay only supports zero-initialized PCR 0..15")
        events = children(record, 14)
        require(len(events) == event_count, "PCR-event count mismatch")
        digest = bytes(digest_size)
        measurements = []
        for index, event in enumerate(events):
            require(header(event)[1] == 0x1b and len(event) >= 14,
                    "expected PCR-event-data 0x001b")
            event_index, event_type = struct.unpack_from("<HI", event, 8)
            require(event_index == index, "unsupported nonsequential event indices")
            fields = children(event, 14)
            measurement = only(fields, 0x1c, 0x1a)[8:]
            require(len(measurement) == digest_size, "measurement digest length mismatch")
            labels = [d[8:].decode("utf-16le").rstrip("\0")
                      for d in fields if header(d)[:2] == (0x1d, 2)]
            require(len(labels) <= 1, "multiple event labels")
            digest = hashlib.new(hash_name, digest + measurement).digest()
            measurements.append({"index": index, "type": f"0x{event_type:08x}",
                                 "label": labels[0] if labels else None,
                                 "measurement_digest": measurement.hex()})
        expected = saved[position * digest_size:(position + 1) * digest_size]
        result.append({"pcr_index": pcr, "stored_digest": expected.hex(),
                       "replayed_digest": digest.hex(), "matches": digest == expected,
                       "events": measurements})

    filetime = struct.unpack_from("<Q", extension, 0x1a)[0]
    timestamp = (datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
                 + datetime.timedelta(microseconds=filetime // 10))
    return {"extension_sha256": hashlib.sha256(extension).hexdigest(),
            "extension_size": len(extension), "extension_version": 1,
            "extension_flags": f"0x{header(extension)[2]:04x}",
            "binding_id": guid(extension[10:26]),
            "seal_filetime": filetime, "seal_time_utc": timestamp.isoformat(),
            "creation_scenario": struct.unpack_from("<I", extension, 0x22)[0],
            "hash_algorithm_id": f"0x{algorithm:04x}", "hash_algorithm": hash_name,
            "pcr_info_id": guid(extension[0x28:0x38]), "pcr_indices": selected,
            "pcr_values": result, "all_match": all(p["matches"] for p in result)}


def number(value):
    return int(value, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--metadata-offset", type=number, action="append", required=True,
                        help="absolute image offset; repeat for metadata replicas")
    parser.add_argument("--tpm-relative-offset", type=number, required=True)
    parser.add_argument("--extension-relative-offset", type=number, required=True)
    parser.add_argument("--pcr-info-relative-offset", type=number, required=True)
    args = parser.parse_args()
    try:
        reports = []
        with open(args.image, "rb") as stream:
            for base in args.metadata_offset:
                offsets = [base + args.tpm_relative_offset,
                           base + args.extension_relative_offset,
                           base + args.pcr_info_relative_offset]
                require(base >= 0 and all(o >= base for o in offsets), "negative offset")
                report = verify(*(read_datum(stream, offset) for offset in offsets))
                reports.append({"metadata_offset": base, **report})
        print(json.dumps(reports, indent=2))
        return 0 if all(r["all_match"] for r in reports) else 1
    except (OSError, ValueError, struct.error, OverflowError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
