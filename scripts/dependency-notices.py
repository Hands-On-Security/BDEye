#!/usr/bin/env python3
# Copyright (C) 2026 Pascal Gujer, Hands-On Security.
# SPDX-License-Identifier: GPL-3.0-only
# Additional author-attribution term: see LICENSE-NOTICE.md.
"""Generate notices from `cargo metadata --locked --all-features --format-version 1`.
Usage: python3 scripts/dependency-notices.py path/to/metadata.json
"""
from pathlib import Path
import sys,json,shutil
root=Path(__file__).resolve().parents[1]
metadata=json.load(open(sys.argv[1]))
records=[]
out=root/'docs/third-party-licenses';out.mkdir(parents=True,exist_ok=True)
for p in sorted(metadata['packages'],key=lambda p:(p['name'],p['version'])):
 if p['source'] is None:continue
 origin=Path(p['manifest_path']).parent
 dest=out/f"{p['name']}-{p['version']}";dest.mkdir(exist_ok=True)
 copied=[]
 for pattern in ['LICENSE*','COPYING*','NOTICE*','license*']:
  for f in origin.glob(pattern):
   if f.is_file():shutil.copyfile(f,dest/f.name);copied.append(f.name)
 records.append({'name':p['name'],'version':p['version'],'license':p['license'],'repository':p['repository'],'notices':sorted(f.name for f in dest.iterdir() if f.is_file())})
(root/'docs/dependencies.json').write_text(json.dumps(records,indent=2)+'\n')
(root/'docs/DEPENDENCIES.md').write_text('# Pinned dependency inventory\n\nGenerated from Cargo.lock resolution, including optional/target-specific packages.\nNot every package is linked into every release. License files are bundled under\nthird-party-licenses/.\n\n| Package | Version | Declared license |\n|---|---|---|\n'+''.join(f"| {r['name']} | {r['version']} | {r['license']} |\n" for r in records))
print('Packages:',len(records),'Missing notices:',[(r['name'],r['license']) for r in records if not r['notices']])
