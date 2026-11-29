import numpy as np,pickle,bisect,collections
d=np.fromfile('work/libil2cpp.so',dtype='<u4')
lo=0x28c1170//4;hi=0x617e690//4
t=d[lo:hi]
idx=np.nonzero(((t&0x7C000000)==0x14000000))[0]
x=t[idx].astype(np.int64)
imm=x&0x3FFFFFF; imm=np.where(imm&0x2000000,imm-0x4000000,imm)
pc=(lo+idx)*4+0x4000
tgt=pc+imm*4
isbl=(x&0x80000000)!=0
callers=collections.defaultdict(list)
for p,tg,b in zip(pc.tolist(),tgt.tolist(),isbl.tolist()): callers[tg].append((p,b))
pickle.dump(dict(callers),open('xref.pkl','wb'))
print(len(callers))
