import numpy as np,pickle,sys
stubs=pickle.load(open('plt.pkl','rb'))
d=np.fromfile('work/libil2cpp.so',dtype='<u4')
lo=0x28c1170//4;hi=0x617e690//4
t=d[lo:hi]
idx=np.nonzero((t&0xFC000000)==0x94000000)[0]
res={}
for i in idx:
    x=int(t[i]);imm=x&0x3FFFFFF
    if imm&0x2000000: imm-=0x4000000
    pc=(lo+i)*4+0x4000
    tgt=pc+imm*4
    if tgt in stubs: res.setdefault(stubs[tgt],[]).append(pc)
for n in sys.argv[1:]:
    print(n,[hex(x) for x in res.get(n,[])])
pickle.dump(res,open('calls.pkl','wb'))
