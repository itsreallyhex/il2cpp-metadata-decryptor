import numpy as np,sys
from lib import fn
d=np.fromfile('work/libil2cpp.so',dtype='<u4')
lo=0x28c1170//4;hi=0x617e690//4
t=d[lo:hi]
def find(target):
    pg=target&~0xFFF; lo12=target&0xFFF
    # add x, x, #lo12 (64-bit imm no shift): 0x91000000 | lo12<<10
    idx=np.nonzero(((t&0xFFC00000)==0x91000000)&(((t>>10)&0xFFF)==lo12))[0]
    res=[]
    for i in idx:
        pc=(lo+i)*4+0x4000
        rn=(int(t[i])>>5)&31
        # look back up to 6 instrs for adrp rn
        for k in range(1,7):
            j=i-k
            if j<0: break
            x=int(t[j])
            if (x&0x9F000000)==0x90000000 and (x&31)==rn:
                immlo=(x>>29)&3; immhi=(x>>5)&0x7FFFF
                imm=(immhi<<2)|immlo
                if imm&0x100000: imm-=0x200000
                p=((lo+j)*4+0x4000)
                base=(p&~0xFFF)+(imm<<12)
                if base==pg: res.append(pc)
                break
    return res
if __name__=='__main__':
    for a in sys.argv[1:]:
        r=find(int(a,16)); print(a,[(hex(x),hex(fn(x)[0])) for x in r])
