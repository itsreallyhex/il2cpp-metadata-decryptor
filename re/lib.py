import pickle,bisect,capstone
d=open('work/libil2cpp.so','rb').read()
starts=pickle.load(open('funcs.pkl','rb'))
callers=pickle.load(open('xref.pkl','rb'))
stubs=pickle.load(open('plt.pkl','rb'))
md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
def off(a): return a-0x4000 if a>=0x28c5170 else a
def fn(a):
    i=bisect.bisect_right(starts,a)-1
    return starts[i], starts[i+1] if i+1<len(starts) else starts[i]+4
def dis(a,b=None,names=True):
    if b is None: a,b=fn(a)
    out=[]
    for i in md.disasm(d[off(a):off(b)],a):
        s=f"{i.mnemonic} {i.op_str}"
        if i.mnemonic in('bl','b'):
            t=int(i.op_str.strip('#'),16)
            if t in stubs: s+='   ; '+stubs[t]
            else:
                s+='   ; fn %x'%fn(t)[0]
        out.append(f"{i.address:x}: {s}")
    return out
def callers_of(a): return [(hex(fn(p)[0]),hex(p),b) for p,b in callers.get(a,[])]
