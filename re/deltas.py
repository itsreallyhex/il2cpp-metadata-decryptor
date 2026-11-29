import re,pickle,collections
from lib import *
refs=pickle.load(open('gref.pkl','rb'))
fset=sorted(set(fn(p)[0] for p in refs.get(0xe20,[])))
def ev(imm):
    return int(imm,16) if '0x' in imm else int(imm)
found=collections.defaultdict(set)   # field -> {delta}
uses=collections.defaultdict(set)
def run(f):
    lines=dis(f)
    R={}  # reg name -> tuple
    for ln in lines:
        addr,rest=ln.split(': ',1)
        sp=rest.split(' ',1);mn=sp[0];ops=sp[1] if len(sp)>1 else ''
        ops=ops.split('   ;')[0]
        def key(r): return r[1:] if r[0] in 'xw' else r
        o=[x.strip() for x in re.split(r',\s*(?![^\[]*\])',ops)]
        try:
            if mn=='adrp': R[key(o[0])]=('page',int(o[1].strip('#'),16))
            elif mn=='ldr' and o[0][0] in 'xw':
                m=re.match(r'\[(x\d+|sp)(?:, #(-?0x[0-9a-f]+|-?\d+))?\]$',o[1])
                if m:
                    b=R.get(key(m.group(1))); imm=ev(m.group(2)) if m.group(2) else 0
                    if b and b[0]=='page' and b[1]==0x6961000: R[key(o[0])]=({0xe20:'HDR',0xe10:'RAW'}.get(imm,('g',imm)),) if imm in(0xe20,0xe10) else ('g',imm)
                    elif b and b[0]=='HDR': R[key(o[0])]=('fld',imm,0)
                    else: R.pop(key(o[0]),None)
                else: R.pop(key(o[0]),None)
            elif mn=='ldp' and o[0][0] in 'xw':
                m=re.match(r'\[(x\d+|sp)(?:, #(-?0x[0-9a-f]+|-?\d+))?\]$',o[2])
                b=R.get(key(m.group(1))) if m else None
                if b and b[0]=='HDR':
                    imm=ev(m.group(2)) if m.group(2) else 0
                    sz=4 if o[0][0]=='w' else 8
                    R[key(o[0])]=('fld',imm,0);R[key(o[1])]=('fld',imm+sz,0)
                else:
                    R.pop(key(o[0]),None);R.pop(key(o[1]),None)
            elif mn in('mov','movz','movn') and o[0][0] in 'xw' and o[1].startswith('#'):
                v=ev(o[1][1:]); 
                R[key(o[0])]=('c',v)
            elif mn in('add','sub'):
                a=R.get(key(o[1])) if len(o)>1 and o[1][0] in 'xw' else None
                bv=None
                if len(o)>2:
                    if o[2].startswith('#'): bv=('c',ev(o[2][1:]))
                    else: bv=R.get(key(o[2].split()[0]))
                if a and bv and a[0]=='fld' and bv[0]=='c':
                    d=bv[1] if mn=='add' else -bv[1]
                    R[key(o[0])]=('fld',a[1],a[2]+d)
                elif a and bv and bv[0]=='fld' and a[0]=='c' and mn=='add':
                    R[key(o[0])]=('fld',bv[1],bv[2]+a[1])
                elif a and a[0]=='RAW' and bv and bv[0]=='fld':
                    found[bv[1]].add(bv[2]); uses[bv[1]].add(hex(f))
                    R.pop(key(o[0]),None)
                elif a and a[0]=='RAW' and bv and bv[0]=='c': R.pop(key(o[0]),None)
                else: R.pop(key(o[0]),None)
            else:
                if o and o[0] and o[0][0] in 'xw' and mn not in ('cmp','tst','cmn','str','strb','strh','stp','b','bl','cbz','cbnz','tbz','tbnz'): R.pop(key(o[0]),None)
        except Exception as e:
            pass
for f in fset: run(f)
for k in sorted(found): print(hex(k),[hex(x) if x>=0 else '-'+hex(-x) for x in sorted(found[k])],sorted(uses[k])[:3])
