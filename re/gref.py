import numpy as np,collections,pickle
from lib import fn
d=np.fromfile('work/libil2cpp.so',dtype='<u4')
lo=0x28c1170//4;hi=0x617e690//4
t=d[lo:hi]
PAGE=0x6961000
# adrp xN where page==PAGE
adrp=np.nonzero(((t&0x9F000000)==0x90000000))[0]
refs=collections.defaultdict(list)
for i in adrp:
    x=int(t[i]); rd=x&31
    immlo=(x>>29)&3; immhi=(x>>5)&0x7FFFF; imm=(immhi<<2)|immlo
    if imm&0x100000: imm-=0x200000
    pc=(lo+i)*4+0x4000
    if (pc&~0xFFF)+(imm<<12)!=PAGE: continue
    for k in range(1,9):
        j=i+k
        y=int(t[j])
        # ldr x/w imm unsigned offset: size bits 31:30, 0x39400000
        if (y&0x3F400000)==0x39400000 and ((y>>5)&31)==rd:
            sz=(y>>30)&3; off=((y>>10)&0xFFF)<<sz
            refs[off].append(pc)
        elif (y&0xFFC00000)==0x91000000 and ((y>>5)&31)==rd:  # add
            off=(y>>10)&0xFFF
            refs[off].append(pc)
        elif (y&31)==rd and not ((y&0xFFC00000)==0x91000000): 
            pass
pickle.dump(dict(refs),open('gref.pkl','wb'))
for off in [0xe00,0xe10,0xe18,0xe20,0xe28,0xe30,0xe38,0xe40,0xe48,0xe50,0xe58,0xe60,0xe64,0xe98,0xea0,0xea8,0xdf8]:
    fs=sorted(set(fn(p)[0] for p in refs.get(off,[])))
    print(hex(off),len(refs.get(off,[])),[hex(f) for f in fs][:12])
