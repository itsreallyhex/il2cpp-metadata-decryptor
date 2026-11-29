import struct
from proto import *
D={0x4:0xf20,0x1c:-0x1304,0x34:-0x1b50,0x40:-0x1bbc,0x4c:0x19c8,0x7c:0xe38,0x88:-0x1934,0x13c:0x1680,0x190:-0x170c,0x19c:0x1fb0,0x1a8:0x4fc,0x1cc:-0x1efc,0x220:-0xf34,0x238:-0x1190,0x244:0x1c14,0x268:0xb8,0x280:-0x1c54,0x2bc:-0x518,0x2ec:-0x127c,0x328:-0x1bb0,0x334:0x128c,0x340:-0xe18,0x34c:-0x1f50,0x358:-0x6dc,0x3b8:-0xb48}
SEC={po:(dl,seed) for po,so,dl,seed in secs}
w=struct.unpack('<264i',h)
rows=[]
for f,dl in list(D.items())+[(po,SEC[po][0]) for po in SEC]:
    k=(f-4)//12 if f not in SEC else None
    if f in SEC:
        k=(f-4)//12
    c,o,s=w[3*k:3*k+3]; rows.append((o+dl,s,c,f))
rows.sort(key=lambda r:(r[0],r[1]))
out=bytearray(8+12*32)
cur=len(out)
trip=[]
for (o,s,c,f) in rows:
    cur=(cur+3)&~3
    out.extend(b'\0'*(cur-len(out)))
    if f in SEC: data=dec(d[o:o+s],SEC[f][1])
    else: data=d[o:o+s]
    trip.append((cur,s,c)); out+=data; cur+=s
out[0:8]=struct.pack('<Ii',0xFAB11BAF,107)
for i,(o,s,c) in enumerate(trip): out[8+12*i:20+12*i]=struct.pack('<III',o,s,c)
open('work/global-metadata.dat','wb').write(out)
print(len(out),trip[:4])
