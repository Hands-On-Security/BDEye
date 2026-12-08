#!/usr/bin/env python3
# Copyright (C) 2026 Pascal Gujer, Hands-On Security.
# SPDX-License-Identifier: GPL-3.0-only
# Additional author-attribution term: see LICENSE-NOTICE.md.
"""Optional development-only Dissect/libbde comparison of exported carriers.
Usage: python validate-export.py target/debug/bdeye SOURCE NEW_DIRECTORY
Never executes evidence or invokes an external decrypt/unlock workflow.
"""
import hashlib, json, subprocess, sys
from pathlib import Path
from dissect.fve.bde import BDE
import pybde
source=Path(sys.argv[2]); directory=Path(sys.argv[3])
before=hashlib.sha256(source.read_bytes()).hexdigest()
subprocess.run([sys.argv[1],'dump-metadata',str(source),'--out',str(directory)],check=True,stdout=subprocess.DEVNULL)
results=[]
for path in sorted(directory.glob('metadata-copy-*.raw')):
    with path.open('rb') as f:
        b=BDE(f)
        valid=b.information.is_valid()
        protectors=list(b.information.dataset.find_vmk())
    v=pybde.volume();v.open(str(path));method=v.encryption_method;v.close()
    assert valid and method==32773
    results.append({'artifact':path.name,'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'dissect_crc_valid':valid,'dissect_protectors':len(protectors),'libbde_encryption_method':method})
assert before==hashlib.sha256(source.read_bytes()).hexdigest()
print(json.dumps({'dissect_fve':'4.6','libbde':pybde.get_version(),'source':str(source),'source_sha256':before,'evidence_unchanged':True,'results':results},indent=2))
