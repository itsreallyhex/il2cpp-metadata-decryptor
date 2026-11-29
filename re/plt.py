import struct,sys,numpy as np,capstone
sys.argv=[sys.argv[0],'work/libil2cpp.so']
d=open(sys.argv[1],'rb').read()
def off(a): return a-0x4000 if a>=0x28c5170 else a
dynsym=0x330;dynstr=0x146f4
def sym(i):
    nm,=struct.unpack('<I',d[dynsym+i*24:dynsym+i*24+4]);return d[dynstr+nm:d.index(b'\0',dynstr+nm)].decode('latin1')
got={}
ro=0x1087358
for k in range(0x37e0//24):
    o,info,add=struct.unpack('<QQq',d[ro+k*24:ro+k*24+24]); got[o]=sym(info>>32)
# plt stubs
md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
stubs={}
a=0x61826b0
end=0x617e690+0x4000+0x2560
for p in range(a,end,16):
    ins=list(md.disasm(d[off(p):off(p)+16],p))
    if len(ins)>=2 and ins[0].mnemonic=='adrp':
        pg=int(ins[0].op_str.split('#')[1],16)
        # ldr x17,[x16,#imm]
        imm=int(ins[1].op_str.split('#')[-1].rstrip(']'),16) if '#' in ins[1].op_str else 0
        stubs[p]=got.get(pg+imm,'?')
import pickle;pickle.dump(stubs,open('plt.pkl','wb'))
print(len(stubs)); print({hex(k):v for k,v in list(stubs.items())[:5]})
want={'mmap','open','read','pread','fopen','lseek','fstat','AAssetManager_open','AAsset_read','AAsset_getBuffer','munmap','mprotect','memcpy'}
print({hex(k):v for k,v in stubs.items() if v in want or 'Asset' in v or 'mmap' in v})
