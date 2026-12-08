#!/usr/bin/env python3
# Copyright (C) 2026 Pascal Gujer, Hands-On Security.
# SPDX-License-Identifier: GPL-3.0-only
# Additional author-attribution term: see LICENSE-NOTICE.md.
"""Development-only synthetic PE signature fixture. Never executes a PE.
Requires cryptography, asn1crypto and signify. Generates fresh disposable RSA keys;
only public certificates and signatures are saved. Existing committed fixture is
stable; regeneration intentionally produces a different signature/key pair.
"""
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import struct
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from asn1crypto import cms, x509 as ax509
from signify.asn1.spc import SpcIndirectDataContent

out = Path(__file__).resolve().parents[1] / 'testdata/synthetic/signed-pe.bin'
rootkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
rootname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'BDEye synthetic test root')])
# Deliberately impersonates a name, not an identity: must never classify as Microsoft.
leafname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Windows UEFI CA 2023')])
def cert(name, issuer, pub, serial, ca):
    return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
        .public_key(pub).serial_number(serial)
        .not_valid_before(datetime(2020,1,1,tzinfo=timezone.utc))
        .not_valid_after(datetime(2040,1,1,tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=ca,path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]),critical=False)
        .sign(rootkey, hashes.SHA256()))
root = ax509.Certificate.load(cert(rootname,rootname,rootkey.public_key(),1,True).public_bytes(serialization.Encoding.DER))
leaf = ax509.Certificate.load(cert(leafname,rootname,key.public_key(),2,False).public_bytes(serialization.Encoding.DER))
image=bytearray(1024)
image[:2]=b'MZ'
struct.pack_into('<I',image,60,128)
image[128:132]=b'PE\0\0'
struct.pack_into('<HH',image,132,0x8664,1)
struct.pack_into('<HH',image,148,240,0x0022)
o=152
struct.pack_into('<H',image,o,0x20b)
struct.pack_into('<II',image,o+32,4096,512)
struct.pack_into('<II',image,o+56,8192,512)
struct.pack_into('<I',image,o+108,16)
section=o+240
image[section:section+8]=b'.fixture'
struct.pack_into('<IIII',image,section+8,512,4096,512,512)
image[512:]=bytes(i%251 for i in range(512))
# Authenticode excludes CheckSum (216:220), security directory (296:304).
pehash=hashlib.sha256(image[:216]+image[220:296]+image[304:]).digest()
indirect=SpcIndirectDataContent({'data':{'type':'microsoft_spc_pe_image_data'},
    'message_digest':{'digest_algorithm':{'algorithm':'sha256'},'digest':pehash}})
attrs=cms.CMSAttributes([
 {'type':'content_type','values':['microsoft_spc_indirect_data_content']},
 {'type':'message_digest','values':[hashlib.sha256(indirect.contents).digest()]},
])
signature=key.sign(attrs.dump(),padding.PKCS1v15(),hashes.SHA256())
si=cms.SignerInfo({'version':'v1','sid':{'issuer_and_serial_number':{'issuer':leaf.issuer,'serial_number':2}},
 'digest_algorithm':{'algorithm':'sha256'},'signed_attrs':attrs,
 'signature_algorithm':{'algorithm':'rsassa_pkcs1v15'},'signature':signature})
sd=cms.SignedData({'version':'v1','digest_algorithms':[{'algorithm':'sha256'}],
 'encap_content_info':{'content_type':'microsoft_spc_indirect_data_content','content':indirect},
 'certificates':[leaf,root],'signer_infos':[si]})
blob=cms.ContentInfo({'content_type':'signed_data','content':sd}).dump()
record=struct.pack('<IHH',len(blob)+8,0x200,2)+blob
record+=b'\0'*((-len(record))%8)
struct.pack_into('<II',image,296,1024,len(record))
image+=record
out.write_bytes(image)
print(out, len(image), hashlib.sha256(image).hexdigest(), 'PE digest',pehash.hex())
