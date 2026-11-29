import struct,pickle
d=open('work/libil2cpp.so','rb').read()
hdr=0x18d83b4
ver,enc_ptr,enc_cnt,enc_tab=d[hdr:hdr+4]
print(ver,hex(enc_ptr),hex(enc_cnt),hex(enc_tab))
p=hdr+4
# eh_frame_ptr (pcrel sdata4)
p+=4
cnt,=struct.unpack('<I',d[p:p+4]);p+=4
starts=[]
for i in range(cnt):
    a,b=struct.unpack('<ii',d[p+i*8:p+i*8+8])
    starts.append(hdr+a)  # vaddr == file offset in this region (hdr addr 0x18d83b4 both)
starts.sort()
print(cnt,hex(starts[0]),hex(starts[-1]))
pickle.dump(starts,open('funcs.pkl','wb'))
