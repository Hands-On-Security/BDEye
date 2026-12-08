#!/usr/bin/env python3
# Copyright (C) 2026 Pascal Gujer, Hands-On Security.
# SPDX-License-Identifier: GPL-3.0-only
# Additional author-attribution term: see LICENSE-NOTICE.md.
"""Deterministic synthetic evidence only. No secrets and no acquired disk data.
Run once to reproduce committed fixtures; Python is not a BDEye dependency.
"""
from pathlib import Path
import struct, uuid, zlib, hashlib, json
ROOT=Path(__file__).resolve().parents[1]/'testdata'/'synthetic'
ROOT.mkdir(parents=True,exist_ok=True)
FT=0x01dd53f7e1b8e000
GUID=uuid.UUID('4967d63b-2e29-4ad8-8399-f6a339e3d001').bytes_le

def datum(t,payload,role=0):return struct.pack('<HHHH',8+len(payload),role,t,0)+payload

def backup(category,status=2):return datum(0x15,struct.pack('<QQHH',FT,FT if status&2 else 0,category,status))

def hint(s):return datum(0x18,struct.pack('<H',2)+s.encode('utf-16le')+b'\0\0')

def protector(n,kind,children):return datum(8,uuid.UUID(int=n).bytes_le+struct.pack('<QHH',FT,0,kind)+children,2)

def partition(entries=None):
 d=bytearray(32768);d[:3]=b'\xeb\x58\x90';d[3:11]=b'-FVE-FS-';struct.pack_into('<H',d,11,512);d[13]=8;d[160:176]=GUID;d[510:512]=b'\x55\xaa'
 offsets=(4096,12288,20480)
 for i,o in enumerate(offsets):struct.pack_into('<Q',d,176+i*8,o)
 if entries is None:entries=protector(1,0x100,datum(0x99,b'research-unknown'))+protector(2,0x800,backup(2)+hint('a****e@e****e.com')+backup(8))+protector(3,0x800,backup(16))
 ds=struct.pack('<IIII',48+len(entries),1,48,48+len(entries))+uuid.UUID('aabbccdd-1122-3344-5566-778899aabbcc').bytes_le+struct.pack('<IHHQ',7,0x8005,0,FT)+entries
 n=(64+len(ds)+15)//16*16
 block=bytearray(n);block[:8]=b'-FVE-FS-';struct.pack_into('<HHHHQIIQQQQ',block,8,n//16,2,4,4,len(d),0,16,*offsets,28672);block[64:64+len(ds)]=ds
 block+=struct.pack('<HHI',8,1,zlib.crc32(block))
 for o in offsets:d[o:o+len(block)]=block
 return d

def tpm_entries(algorithm):
 # Synthetic measurement digests and inert sealed bytes; no acquired evidence.
 name={4:'sha1',11:'sha256'}[algorithm];width=hashlib.new(name).digest_size
 binding=uuid.UUID('e0f3b476-a73e-4425-805b-0c939f260e04').bytes_le
 info_id=uuid.UUID(int=0x1234+algorithm).bytes_le
 labels=['SecureBoot','PK','KEK','db','dbx','Separator','OSLoaderAuthoritySignature']
 events=b'';value=bytes(width)
 for i,label in enumerate(labels):
  measurement=hashlib.new(name,('BDEye synthetic '+label).encode()).digest()
  value=hashlib.new(name,value+measurement).digest()
  fields=datum(2,label.encode('utf-16le')+b'\0\0',0x1d)+datum(0x1a,measurement,0x1c)
  event_type=4 if label=='Separator' else 0x800000e0 if i==6 else 0x80000001
  events+=datum(0x1b,struct.pack('<HI',i,event_type)+fields)
 pcrs=datum(0x1c,struct.pack('<HHH',1,7,len(labels))+events)+datum(0x1c,struct.pack('<HHH',1,11,0))
 info=datum(0x1d,struct.pack('<HQ',1,FT)+info_id+binding+struct.pack('<H',2)+pcrs,0x1e)
 extension=datum(0x1e,struct.pack('<H',1)+binding+struct.pack('<QIH',FT,1,algorithm)+info_id+datum(0x1a,value+bytes(width),0x1f))
 blob=datum(6,struct.pack('<I',0x880)+b'INERT-SYNTHETIC-SEALED-BLOB')
 return info+protector(4,0x100,blob+extension)

def tpm_multiple_bindings():
 # The first binding uses 0x0006 + 0x001e; the additional binding uses 0x0022.
 # All sealed payload bytes are inert synthetic markers.
 first=tpm_entries(11)
 first_info_size=struct.unpack_from('<H',first)[0]
 binding_id=uuid.UUID(int=0x5678).bytes_le
 info_id=uuid.UUID(int=0x9abc).bytes_le
 pcr_info=datum(0x1d,struct.pack('<HQ',1,FT)+info_id+binding_id+struct.pack('<H',1)
                +datum(0x1c,struct.pack('<HHH',1,11,0)),0x1e)
 final_values=datum(0x1a,bytes(32),0x1f)
 sealed=datum(0x1a,b'INERT-ADDITIONAL-SEALED-BLOB',0x29)
 additional=datum(0x22,struct.pack('<H',1)+binding_id+struct.pack('<QIH',FT,2,11)
                  +info_id+struct.pack('<I',1<<11)+final_values+sealed)
 parent=bytearray(first[first_info_size:]+additional)
 struct.pack_into('<H',parent,0,len(parent))
 return first[:first_info_size]+pcr_info+parent

def gpt(part,sector=512):
 start=16;count=(len(part)+sector-1)//sector;sectors=start+count+16;d=bytearray(sectors*sector)
 d[510:512]=b'\x55\xaa';d[450]=0xee;struct.pack_into('<II',d,454,1,sectors-1)
 table=bytearray(4*128);table[:16]=uuid.UUID('ebd0a0a2-b9e5-4433-87c0-68b6b72699c7').bytes_le;table[16:32]=uuid.UUID(int=123).bytes_le;struct.pack_into('<QQQ',table,32,start,start+count-1,0);name='Synthetic BitLocker'.encode('utf-16le');table[56:56+len(name)]=name
 d[sector*2:sector*2+len(table)]=table;backup_lba=sectors-2;d[backup_lba*sector:backup_lba*sector+len(table)]=table
 for here,other,array in [(1,sectors-1,2),(sectors-1,1,backup_lba)]:
  h=bytearray(sector);h[:8]=b'EFI PART';struct.pack_into('<IIIIQQQQ',h,8,0x10000,92,0,0,here,other,4,sectors-3);h[56:72]=uuid.UUID(int=999).bytes_le;struct.pack_into('<QIII',h,72,array,4,128,zlib.crc32(table));struct.pack_into('<I',h,16,zlib.crc32(h[:92]));d[here*sector:(here+1)*sector]=h
 d[start*sector:start*sector+len(part)]=part
 return d
p=partition();files={'partition.raw':p,'disk-gpt512.dd':gpt(p),'disk-gpt4096.dd':gpt(p,4096)}
files['tpm-binding.raw']=partition(tpm_entries(11))
files['tpm-sha1.raw']=partition(tpm_entries(4))
files['tpm-multiple-bindings.raw']=partition(tpm_multiple_bindings())
bad=bytearray(p);bad[12288+120]^=1;files['divergent.raw']=bad
malformed=bytearray(p);malformed[12288:12296]=bytes(8);files['malformed-copy.raw']=malformed
for name,data in files.items():(ROOT/name).write_bytes(data)
(ROOT/'manifest.json').write_text(json.dumps({'provenance':'Synthetic generated fixtures; report pp. 3 and 5 vectors; no acquired evidence','sha256':{n:hashlib.sha256(d).hexdigest() for n,d in files.items()}},indent=2)+'\n')
