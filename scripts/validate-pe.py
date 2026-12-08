#!/usr/bin/env python3
# Copyright (C) 2026 Pascal Gujer, Hands-On Security.
# SPDX-License-Identifier: GPL-3.0-only
# Additional author-attribution term: see LICENSE-NOTICE.md.
"""Optional independent PE digest and RSA verification; development-only oracle.
Usage: python validate-pe.py target/debug/bdeye FILE [...]
Dependencies: signify, cryptography, asn1crypto. Does not execute evidence files,
fetch certificates, or make trust/revocation claims. JSON is written to stdout.
"""
import hashlib, json, subprocess, sys, struct
from pathlib import Path
from asn1crypto import cms
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from signify.authenticode.signed_file.pe import SignedPEFile
import signify.asn1.spc  # registers Authenticode ASN.1 content types
results=[]
for name in sys.argv[2:]:
    data=Path(name).read_bytes()
    report=json.loads(subprocess.check_output([sys.argv[1],'boot',name,'--file','--json']))['pe']
    with open(name,'rb') as f:
        digest=SignedPEFile(f).get_fingerprint(hashlib.sha256)
    offset=report['certificate_table_offset']
    n=struct.unpack_from('<I',data,offset)[0]
    signed=cms.ContentInfo.load(data[offset+8:offset+n])['content']
    content=signed['encap_content_info']['content']
    signer=signed['signer_infos'][0]
    expected=content['message_digest']['digest'].native
    attrs=signer['signed_attrs']
    stored=next(a['values'][0].native for a in attrs if a['type'].native=='message_digest')
    assert digest==expected
    assert hashlib.sha256(content.contents).digest()==stored
    certificates=[c.chosen for c in signed['certificates'] if c.name=='certificate']
    sid=signer['sid'].chosen
    leaf=next(c for c in certificates if c.serial_number==sid['serial_number'].native and c.issuer==sid['issuer'])
    cert=x509.load_der_x509_certificate(leaf.dump())
    # SignedAttributes' implicit context tag is replaced by the DER SET tag.
    cert.public_key().verify(signer['signature'].native,b'\x31'+attrs.dump()[1:],padding.PKCS1v15(),hashes.SHA256())
    issuer=next(c for c in certificates if c.subject==leaf.issuer)
    x509.load_der_x509_certificate(issuer.dump()).public_key().verify(cert.signature,cert.tbs_certificate_bytes,padding.PKCS1v15(),cert.signature_hash_algorithm)
    v=report['signatures'][0]['signers'][0]['verification']
    assert v['computed_pe_digest_hex']==digest.hex()
    assert report['cryptographic_validation']=='verified'
    assert hashlib.sha256(Path(name).read_bytes()).digest()==hashlib.sha256(data).digest()
    results.append({'file':Path(name).name,'sha256':hashlib.sha256(data).hexdigest(),'pe_sha256':digest.hex(),'independent_pe_digest':'valid (Signify)','independent_content_digest':'valid (hashlib)','independent_rsa_signature':'valid (cryptography)','independent_leaf_certificate_signature':'valid (cryptography)','bdeye_validation':report['cryptographic_validation'],'signing_generation':report['signing_generation'],'trust':'not evaluated','evidence_unchanged':True})
print(json.dumps({'oracles':{'signify':'0.9.2','cryptography':'50.0.2','asn1crypto':'1.5.1'},'results':results},indent=2))
