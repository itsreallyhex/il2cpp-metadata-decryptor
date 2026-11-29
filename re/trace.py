import re,sys
from lib import *
G={0xe10:'RAW',0xe20:'HDR',0xe28:'B1',0xe30:'B2',0xe38:'B3',0xe40:'B4',0xe48:'B5',0xe50:'B6',0xe58:'B7',0xe60:'VER',0xe64:'IDX'}
def trace(a):
    lines=dis(a)
    reg={}
    out=[]
    for ln in lines:
        addr,rest=ln.split(': ',1)
        m=rest.split(' ',1); mn=m[0]; ops=m[1] if len(m)>1 else ''
        note=''
        mm=re.match(r'(x\d+), #0x6961000',ops)
        if mn=='adrp' and '#0x6961000' in ops:
            reg[ops.split(',')[0]]=('PAGE',0); 
        elif mn=='ldr' or mn=='ldrsw':
            r=re.match(r'([xw]\d+), \[(x\d+)(?:, #(0x[0-9a-f]+))?\]',ops)
            if r:
                rd,rn,imm=r.group(1),r.group(2),int(r.group(3) or '0',16)
                src=reg.get(rn)
                if src and src[0]=='PAGE':
                    nm=G.get(imm,hex(imm)); reg['x'+rd[1:]]=(nm,0); note=f'<- {nm}'
                elif src and src[0] in('HDR',):
                    note=f'HDR[{hex(imm)}]'; reg.pop('x'+rd[1:],None)
                    reg['x'+rd[1:]]=('FLD',imm)
                elif src and src[0].startswith('B') or src and src[0]=='RAW':
                    note=f'{src[0]}[{hex(imm)}]'
                else: reg.pop('x'+rd[1:],None)
        else:
            m2=re.match(r'([xw]\d+),',ops)
            if m2: 
                r0='x'+m2.group(1)[1:]
                if mn in('mov',) and False: pass
                if r0 in reg and mn not in('cmp','tst','cmn','str','strb','strh','stp'): 
                    # derived value
                    pass
        out.append(f"{addr}: {rest}   {note}")
    return out
if __name__=='__main__':
    for a in sys.argv[1:]:
        print('=====',a); print('\n'.join(trace(int(a,16))))
