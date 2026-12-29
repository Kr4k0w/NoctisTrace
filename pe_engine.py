"""NoctisTrace: bounded, offline, read-only PE/COFF inspection."""
from __future__ import annotations
import datetime as dt
import hashlib, math, re, struct, os
from collections import Counter
from pathlib import Path
import pefile  # bundled reference implementation, MIT licensed
from dotnet_engine import inspect_dotnet, normalize_pinvoke_pair
from triage_engine import enrich_triage, scan_local_yara, imphash_context, fuzzy_fingerprints
from ordlookup import ordLookup
from imphash_audit import inspect_native, cross_validate
from advanced_engine import inspect_advanced

CLR_COMPAT_LABEL = "PEStudio-compatible CLR Hash (validated scope)"
CLR_COMPAT_SCOPE = "Empirical PEStudio 9.61 reference matches: 4 synthetic cases and 1 real-world sample; not validated on every assembly."

MAX_FILE = 256 * 1024 * 1024
MAX_STRINGS = 40000
MAX_IMPORTS = 30000
DIRS = ["Exports","Imports","Resources","Exception","Security (file offset)","Relocations","Debug","Architecture","Global pointer","TLS","Load configuration","Bound imports","IAT","Delay imports","CLR","Reserved"]
MACHINES = {0x14c:"x86",0x8664:"x86-64",0x1c0:"ARM",0x1c4:"ARM Thumb-2",0xaa64:"ARM64",0x200:"IA-64",0x5064:"RISC-V 64"}
SUBSYSTEMS = {1:"Native",2:"Windows GUI",3:"Windows console",5:"OS/2 console",7:"POSIX console",9:"Windows CE GUI",10:"EFI application",11:"EFI boot service driver",12:"EFI runtime driver",13:"EFI ROM",14:"Xbox",16:"Windows boot application"}
RES_TYPES = {1:"Cursor",2:"Bitmap",3:"Icon",4:"Menu",5:"Dialog",6:"String table",7:"Font directory",8:"Font",9:"Accelerator",10:"RCDATA",11:"Message table",12:"Group cursor",14:"Group icon",16:"Version",17:"Dialog include",19:"Plug and play",20:"VXD",21:"Animated cursor",22:"Animated icon",23:"HTML",24:"Manifest"}
# Independently authored behavior hints. Not signatures or proof of malicious use.
API_RULES = [
 ("Process / memory manipulation","T1055 (context dependent)",r"^(virtualallocex|virtualprotectex|writeprocessmemory|readprocessmemory|createremotethread(ex)?|ntmapviewofsection|ntunmapviewofsection|ntwritevirtualmemory|ntallocatevirtualmemory|ntcreatethreadex|queueuserapc|setthreadcontext|openprocess)$"),
 ("Runtime resolution","T1027 (possible)",r"^(getprocaddress|loadlibrary(ex)?[aw]?|ldrloaddll|ldrgetprocedureaddress)$"),
 ("Process execution","T1059 (possible)",r"^(createprocess(asuser|withlogon|withtoken)?[aw]?|shellexecute(ex)?[aw]?|winexec|system|_wsystem)$"),
 ("Network / HTTP","",r"^(internet(open|connect|readfile|openurl)[aw]?|http(openrequest|sendrequest|queryinfo)[aw]?|winhttp\w+|wsastartup|connect|send|recv|socket|url(downloadtofile|downloadtocachefile)[aw]?)$"),
 ("Registry modification","T1112 (possible)",r"^(reg(createkey(ex)?|setvalue(ex)?|deletekey(ex)?|deletevalue)[aw]?)$"),
 ("Service management","T1543.003 (possible)",r"^(createservice[aw]?|startservice[aw]?|openservice[aw]?|changeserviceconfig(2)?[aw]?|deleteservice)$"),
 ("Anti-debug check","T1622 (possible)",r"^(isdebuggerpresent|checkremotedebuggerpresent|ntqueryinformationprocess|outputdebugstring[aw]?)$"),
 ("Credential / security access","",r"^(cryptunprotectdata|logonuser[aw]?|credread[aw]?|credenumerate[aw]?|adjusttokenprivileges|openthreadtoken|openprocesstoken)$"),
 ("Input / screen capture","",r"^(getasynckeystate|getkeystate|setwindowshookex[aw]?|bitblt|printwindow)$"),
 ("Cryptography","",r"^(crypt(encrypt|decrypt|acquirecontext[aw]?|hashdata)|bcrypt\w+|ncrypt\w+)$"),
 ("Filesystem activity","",r"^(deletefile[aw]?|movefile(ex)?[aw]?|copyfile(ex)?[aw]?|createfile[aw]?|writefile|setfileattributes[aw]?)$"),
]
RULES = [(a,b,re.compile(c,re.I)) for a,b,c in API_RULES]

class PEError(ValueError): pass

def entropy(data):
    n=len(data)
    return round(-sum((v/n)*math.log2(v/n) for v in Counter(data).values()),3) if n else 0.0

def timestamp(v):
    try: return dt.datetime.fromtimestamp(v,dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if v else "Not set"
    except (OverflowError,ValueError,OSError): return "Invalid timestamp"

def hx(v): return f"0x{v:X}"

def clean(s):
    return ''.join(c if c.isprintable() else '�' for c in s)

def rule(name):
    for cat,tech,pattern in RULES:
        if pattern.match(name): return cat,tech
    return "",""

class PE:
    def __init__(self, data):
        self.data=data; self.n=len(data); self.sections=[]; self.dirs=[]; self.warnings=[]; self.version_info=[]
    def need(self,o,n):
        if o<0 or n<0 or o+n>self.n: raise PEError(f"Truncated or invalid structure at {hx(max(0,o))}")
    def u(self,o,fmt):
        fmt='<'+fmt; self.need(o,struct.calcsize(fmt)); out=struct.unpack_from(fmt,self.data,o)
        return out[0] if len(out)==1 else out
    def cstr(self,o,limit=4096):
        self.need(o,1); end=self.data.find(b'\0',o,min(self.n,o+limit))
        return clean(self.data[o:end if end>=0 else min(self.n,o+limit)].decode('ascii','replace'))
    def rva(self,r,n=1):
        if r<self.header_size and r+n<=self.header_size and r+n<=self.n: return r
        for s in self.sections:
            d=r-s["rva"]
            if 0<=d and d+n<=s["raw_size"] and d<max(s["virtual_size"],s["raw_size"]):
                o=s["raw_offset"]+d
                if o+n<=self.n: return o
        raise PEError(f"Unmapped RVA {hx(r)}")
    def at(self,r,fmt): return self.u(self.rva(r,struct.calcsize('<'+fmt)),fmt)
    def rs(self,r): return self.cstr(self.rva(r))
    def directory(self,i): return self.dirs[i] if i<len(self.dirs) else (0,0)
    def parse(self):
        self.need(0,64)
        if self.data[:2]!=b'MZ': raise PEError("Not a Windows PE file (missing MZ signature).")
        p=self.u(0x3c,'I'); self.need(p,24)
        if self.data[p:p+4]!=b'PE\0\0': raise PEError("Invalid PE signature.")
        machine,ns,ts,psym,nsym,osize,chars=self.u(p+4,'HHIIIHH')
        if ns>96: self.warnings.append("Unusually large section count")
        if ns>512: raise PEError("Section count exceeds inspection limit.")
        op=p+24; self.need(op,osize)
        if osize<2: raise PEError("Missing optional header.")
        magic=self.u(op,'H')
        if magic not in (0x10b,0x20b): raise PEError(f"Unsupported optional header magic: {hx(magic)}")
        self.is64=magic==0x20b; dstart=112 if self.is64 else 96
        if osize<dstart: raise PEError("Incomplete optional header.")
        self.base=self.u(op+(24 if self.is64 else 28),'Q' if self.is64 else 'I')
        self.header_size=self.u(op+60,'I'); self.entry=self.u(op+16,'I')
        dllflags=self.u(op+70,'H'); subsys=self.u(op+68,'H')
        nd=min(self.u(op+dstart-4,'I'),(osize-dstart)//8,16)
        self.dirs=[self.u(op+dstart+i*8,'II') for i in range(nd)]
        inspection_budget=MAX_FILE*2
        for i in range(ns):
            x=op+osize+i*40; self.need(x,40)
            name=clean(self.data[x:x+8].split(b'\0',1)[0].decode('ascii','replace')) or "(unnamed)"
            vs,va,rs,ro=self.u(x+8,'IIII'); flags=self.u(x+36,'I')
            actual=max(0,min(rs,self.n-ro)) if ro<self.n else 0
            examined=min(actual,inspection_budget);inspection_budget-=examined
            raw=self.data[ro:ro+examined] if examined else b''
            if examined<actual:self.warnings.append(f"Section byte budget exceeded: {name} (hash and entropy unavailable).")
            if ro+rs>self.n and rs: self.warnings.append(f"Section {name} extends beyond EOF.")
            self.sections.append(dict(name=name,rva=va,virtual_size=vs,raw_offset=ro,raw_size=rs,entropy=entropy(raw) if examined==actual else None,permissions=''.join(a if flags&b else '-' for a,b in [('R',0x40000000),('W',0x80000000),('X',0x20000000)]),characteristics=hx(flags),md5=hashlib.md5(raw).hexdigest() if raw and examined==actual else "",sha256=hashlib.sha256(raw).hexdigest() if raw and examined==actual else "",hash_scope="Complete" if examined==actual==rs and rs else "Partial" if examined else "Unavailable",entry_point=va<=self.entry<va+max(vs,rs)))
        protections={name:bool(dllflags&bit) for name,bit in [("ASLR (dynamic base)",0x40),("DEP / NX",0x100),("High entropy VA",0x20),("Control Flow Guard",0x4000),("No SEH",0x400)]}
        self.header=dict(machine=MACHINES.get(machine,hx(machine)),format="PE32+" if self.is64 else "PE32",type="DLL" if chars&0x2000 else "Executable",timestamp=timestamp(ts),timestamp_raw=ts,entry_point_rva=hx(self.entry),image_base=hx(self.base),subsystem=SUBSYSTEMS.get(subsys,hx(subsys)),sections=ns,characteristics=hx(chars),dll_characteristics=hx(dllflags),size_of_image=self.u(op+56,'I'),size_of_headers=self.header_size,section_alignment=self.u(op+32,'I'),file_alignment=self.u(op+36,'I'),checksum=hx(self.u(op+64,'I')),linker_version=f"{self.u(op+2,'B')}.{self.u(op+3,'B')}",protections=protections,rich_header_marker=b'Rich' in self.data[64:min(p,1024*1024)])
        return self.header
    def import_name(self, r):
        """Require a terminated ASCII name within a single mapped raw region."""
        o=self.rva(r);limit=min(self.n-o,4096)
        if r<self.header_size and o==r:limit=min(limit,self.header_size-r)
        else:
            for sec in self.sections:
                d=r-sec["rva"]
                if 0<=d<sec["raw_size"] and o==sec["raw_offset"]+d:
                    limit=min(limit,sec["raw_size"]-d);break
        end=self.data.find(b"\0",o,o+limit)
        if end<0:raise PEError("Unterminated import name")
        if end==o:raise PEError("Empty import name")
        try:return self.data[o:end].decode("ascii")
        except UnicodeDecodeError:raise PEError("Non-ASCII import name")
    def imports(self,delay=False):
        r,size=self.directory(13 if delay else 1);result=[]
        label="Delay imports" if delay else "Normal imports"
        def warn(message):self.warnings.append(label+": "+message)
        if not r and not size:return result
        if not r or not size:warn("Inconsistent directory RVA or size");return result
        step=32 if delay else 20;width=8 if self.is64 else 4
        terminated=False
        for i in range(min(size//step,2048)):
            try:
                fields=self.at(r+i*step,'IIIIIIII' if delay else 'IIIII')
                if not any(fields):terminated=True;break
                if delay:
                    attr,name,h,iat,lookup,*_=fields
                    if not attr&1:
                        name-=self.base;lookup=(lookup or iat)-self.base
                    else:lookup=lookup or iat
                else:lookup,ts,fw,name,iat=fields;lookup=lookup or iat
                if not name or not lookup:raise PEError("Missing import descriptor name or thunk")
                dll=self.import_name(name)
            except PEError as exc:warn(str(exc));break
            thunk_terminated=False
            for j in range(min(10000,MAX_IMPORTS-len(result))):
                try:v=self.at(lookup+j*width,'Q' if self.is64 else 'I')
                except PEError:warn(f"Truncated thunk table: {dll}");break
                if not v:thunk_terminated=True;break
                ordinal="";hint="";resolved=""
                if v & (1<<(width*8-1)):
                    ordinal=v&0xffff;sym=f"Ordinal #{ordinal}"
                    if v & ~((1<<(width*8-1))|0xffff):
                        warn(f"Nonzero reserved ordinal bits: {dll}")
                    try:
                        known=ordLookup(dll.encode("ascii"),ordinal,make_name=False)
                        if known and known!=f"ord{ordinal}".encode():resolved=clean(known.decode("ascii","replace"))
                    except Exception:pass
                else:
                    try:hint=self.at(v,'H');sym=self.import_name(v+2)
                    except PEError as exc:warn(f"Invalid import name in {dll}: {exc}");break
                category,tech=rule(resolved or sym)
                result.append(dict(dll=dll,function=sym,resolved_name=resolved,ordinal=ordinal,hint=hint,thunk_rva=hx(lookup+j*width),kind="Delay" if delay else "Normal",category=category,technique=tech))
            if not thunk_terminated:warn(f"Thunk terminator not observed: {dll} (truncated or bounded walk)")
            if len(result)>=MAX_IMPORTS:warn("Import results capped");break
        if not terminated:warn("Descriptor terminator not observed within declared directory and inspection limit")
        return result
    def exports(self):
        r,size=self.directory(0)
        if not r or size<40:return []
        _,ts,maj,minor,name,base,nf,nn,funcs,names,ords=self.at(r,'IIHHIIIIIII')
        nf=min(nf,30000); nn=min(nn,30000); named={}
        for i in range(nn):
            try: named[self.at(ords+2*i,'H')]=self.rs(self.at(names+4*i,'I'))
            except PEError: break
        out=[]
        for i in range(nf):
            try: a=self.at(funcs+i*4,'I')
            except PEError:break
            if a:
                forward=""
                if r<=a<r+size:
                    try:forward=self.rs(a)
                    except PEError:pass
                out.append(dict(ordinal=base+i,name=named.get(i,"(unnamed)"),rva=hx(a),forwarder=forward))
        return out
    def resources(self):
        base,size=self.directory(2)
        if not base or size<16:return []
        out=[]; seen=set(); budget=20000; byte_budget=MAX_FILE*2
        def at(off,fmt):
            n=struct.calcsize('<'+fmt)
            if off<0 or off+n>size: raise PEError("Resource directory outside declared bounds")
            return self.at(base+off,fmt)
        def label(v,depth):
            if v&0x80000000:
                off=v&0x7fffffff; n=min(at(off,'H'),256)
                if off+2+n*2>size: raise PEError("Invalid resource name")
                o=self.rva(base+off+2,n*2)
                return clean(self.data[o:o+n*2].decode('utf-16le','replace'))
            return RES_TYPES.get(v,str(v)) if depth==0 else str(v)
        def walk(off,path,depth):
            nonlocal budget,byte_budget
            if depth>5 or off in seen or budget<=0:return
            seen.add(off); _,ts,maj,minor,nn,ni=at(off,'IIHHHH')
            for i in range(min(nn+ni,4096)):
                if budget<=0:return
                budget-=1
                try:
                    name,v=at(off+16+8*i,'II'); route=path+[label(name,depth)]
                    if v&0x80000000:walk(v&0x7fffffff,route,depth+1)
                    else:
                        rva,n,cp,_=at(v,'IIII'); valid=False; content=''; raw=b''; pos=None
                        try:
                            pos=self.rva(rva,n) if n else self.rva(rva)
                            if n<=byte_budget:
                                raw=self.data[pos:pos+n]; valid=True;byte_budget-=n
                                if route[0]=="Manifest":content=raw[:65536].decode('utf-16' if raw.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8','replace').replace('\x00','')
                                if route[0]=="Version":self.version_info.extend(version_details(raw[:1024*1024],"/".join(route)))
                            else:self.warnings.append("Resource byte budget exceeded.")
                        except PEError:pass
                        out.append(dict(type=route[0],name=route[1] if len(route)>1 else '',language=route[2] if len(route)>2 else '',rva=hx(rva),size=n,file_offset=hx(pos) if pos is not None else '',codepage=cp,entropy=entropy(raw) if valid else '',sha256=hashlib.sha256(raw).hexdigest() if valid else '',content=content))
                except PEError as e:self.warnings.append(str(e));break
        walk(0,[],0);return out
    def debug(self):
        r,n=self.directory(6);out=[]
        for i in range(min(n//28,256)) if r else []:
            c,ts,maj,minor,t,sz,addr,ptr=self.at(r+i*28,'IIHHIIII')
            detail=''
            if t==2 and sz>=24 and ptr+sz<=self.n and self.data[ptr:ptr+4]==b'RSDS': 
                import uuid
                detail=f"{uuid.UUID(bytes_le=self.data[ptr+4:ptr+20])} age={self.u(ptr+20,'I')} | {self.cstr(ptr+24,min(4096,sz-24)) if sz>24 else ''}"
            out.append(dict(type={1:"COFF",2:"CodeView",4:"Misc",12:"VC feature",13:"POGO",16:"Repro",20:"Extended DLL characteristics"}.get(t,str(t)),timestamp=timestamp(ts),size=sz,file_offset=hx(ptr),detail=detail))
        return out
    def certificates(self):
        off,size=self.directory(4);out=[]
        if not off or not size:return out
        end=min(off+size,self.n)
        for _ in range(128):
            if off+8>end:break
            length,rev,t=self.u(off,'IHH')
            if length<8 or off+length>end:self.warnings.append("Invalid certificate table entry.");break
            out.append(dict(offset=hx(off),length=length,revision=hx(rev),type={1:"X.509",2:"PKCS#7 signed data",3:"Reserved",4:"TS stack signed"}.get(t,hx(t)),sha256=hashlib.sha256(self.data[off+8:off+length]).hexdigest(),verification="Not verified"))
            off+=(length+7)&~7
        return out
    def tls(self):
        r,n=self.directory(9)
        if not r:return []
        fields=self.at(r,'QQQQII' if self.is64 else 'IIIIII')
        start,end,index,callbacks,zero,flags=fields
        out=[dict(field=a,value=hx(b)) for a,b in zip(["Raw data start VA","Raw data end VA","Index VA","Callbacks VA","Zero fill","Characteristics"],fields)]
        if callbacks>=self.base and callbacks:
            width=8 if self.is64 else 4
            for i in range(64):
                try:v=self.at(callbacks-self.base+i*width,'Q' if self.is64 else 'I')
                except PEError:break
                if not v:break
                out.append(dict(field=f"Callback {i+1} VA",value=hx(v)))
        return out

def version_details(data,source):
    """Read bounded VS_VERSIONINFO blocks, including fixed file and product versions."""
    out=[]; nodes=0
    align=lambda n:(n+3)&~3
    def walk(start,end,depth):
        nonlocal nodes
        if depth>7 or nodes>=1000 or start+6>end:return start
        nodes+=1
        length,vlen,typ=struct.unpack_from('<HHH',data,start)
        stop=start+length
        if length<6 or stop>end:return start
        k=start+6
        while k+2<=stop and data[k:k+2]!=b'\0\0':k+=2
        if k+2>stop:return start
        key=data[start+6:k].decode('utf-16le','replace')
        val=align(k+2); n=vlen*2 if typ==1 else vlen
        if val+n>stop:return stop
        if key=="VS_VERSION_INFO" and n>=52 and struct.unpack_from('<I',data,val)[0]==0xFEEF04BD:
            a,b,c,d=struct.unpack_from('<IIII',data,val+8)
            for name,x,y in [("File version",a,b),("Product version",c,d)]:out.append(dict(field=name,value=f"{x>>16}.{x&65535}.{y>>16}.{y&65535}",source=source))
        elif typ==1 and n:
            value=data[val:val+n].decode('utf-16le','replace').rstrip('\0')
            if value:out.append(dict(field=clean(key),value=clean(value),source=source))
        child=align(val+n)
        while child+6<=stop:
            nxt=walk(child,stop,depth+1)
            if nxt<=child:break
            child=align(nxt)
        return stop
    walk(0,len(data),0)
    return out

def embedded_pe(data):
    out=[]; offset=2; tries=0
    while len(out)<128 and tries<1000000:
        i=data.find(b'MZ',offset)
        if i<0:break
        offset=i+2; tries+=1
        if i+64>len(data):break
        rel=struct.unpack_from('<I',data,i+0x3c)[0]; p=i+rel
        if rel<64 or p+26>len(data) or data[p:p+4]!=b'PE\0\0':continue
        machine,ns=struct.unpack_from('<HH',data,p+4); size,magic=struct.unpack_from('<HxxH',data,p+20)
        if not 1<=ns<=96 or magic not in (0x10b,0x20b) or p+24+size+ns*40>len(data):continue
        out.append(dict(offset=hx(i),machine=MACHINES.get(machine,hx(machine)),format="PE32+" if magic==0x20b else "PE32",sections=ns))
    return out

ASCII=re.compile(rb'[ -~]{5,}')
WIDE=re.compile(rb'(?:[ -~]\x00){5,}')
IOC_PATTERNS=[('URL',re.compile(r'https?://[^\s<>"\x27]+',re.I)),('IPv4',re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')),('Email',re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+')),('Domain',re.compile(r'(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|biz|info|xyz|gov|edu|co|dev|onion)(?![\w.-])',re.I)),('Windows path',re.compile(r'[A-Za-z]:\\[^\r\n<>"|?*]+')),('Registry path',re.compile(r'(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR)\\[^\r\n<>"|?*]+',re.I))]
def strings(data,minimum=5,extract=True):
    import itertools
    patterns=[(re.compile(rb'[ -~]{'+str(minimum).encode()+rb',}'),"ASCII"),(re.compile(rb'(?:[ -~]\x00){'+str(minimum).encode()+rb',}'),"UTF-16LE")]
    out=[]; cap=False
    for pat,enc in patterns:
        for i,m in enumerate(itertools.islice(pat.finditer(data),MAX_STRINGS//2+1)):
            if i>=MAX_STRINGS//2:cap=True;break
            raw=data[m.start():min(m.end(),m.start()+8192)]
            out.append(dict(offset=m.start(),encoding=enc,length=(m.end()-m.start())//(2 if enc=="UTF-16LE" else 1),text=raw.decode('ascii' if enc=="ASCII" else 'utf-16le','replace')))
    out.sort(key=lambda x:x["offset"])
    iocs=[]; seen=set()
    if not extract:return out,iocs,cap
    import ipaddress
    for s in out:
        for kind,p in IOC_PATTERNS:
            for m in p.finditer(s["text"]):
                val=m.group().rstrip('.,;)]}')
                if kind=="IPv4":
                    try:ipaddress.ip_address(val)
                    except ValueError:continue
                k=(kind,val.casefold())
                if k not in seen and len(iocs)<10000: 
                    seen.add(k);iocs.append(dict(type=kind,value=val,offset=hx(s["offset"]+m.start()*(2 if s["encoding"]=="UTF-16LE" else 1))))
    return out,iocs,cap

def read_sample(path):
    path=Path(path)
    if not path.is_file():raise PEError("Select a regular file.")
    if path.stat().st_size>MAX_FILE:raise PEError("File exceeds 256 MiB inspection limit.")
    with path.open('rb') as f:data=f.read(MAX_FILE+1)
    if len(data)>MAX_FILE:raise PEError("File exceeds 256 MiB inspection limit.")
    return data

def calculate_imphash(data):
    """Strict pinned pefile native fingerprint; no CLR or alternate fallback."""
    native=inspect_native(data)
    return native["value"],native["status"]

def imphash_file(path):
    return calculate_imphash(read_sample(path))

def audit_imphash_file(path):
    data=read_sample(path)
    pe=PE(data);pe.parse()
    imports=pe.imports()
    native=inspect_native(data)
    audit=cross_validate(data,native,imports,pe.warnings)
    return audit

def pestudio_clr_candidate(pe, managed):
    """Empirical PEStudio 9.61 compatibility: first ImplMap mapping for a single-library,
    import-table-free CLR assembly. Reference matches documented in docs/clr-validation.md.
    No sample-specific digest is stored, and native IMPHASH is kept separate.
    """
    if any(pe.directory(i)!=(0,0) for i in (1,12,13)):
        return "", "Not applicable: native import, IAT or delay directory present", ""
    rows=managed["dotnet_pinvoke"]
    if not managed["dotnet"]["pinvoke_hash"] or not rows:
        return "", "Not applicable: no complete CLR P/Invoke mapping", ""
    if len({r["dll"].lower() for r in rows})!=1:
        return "", "Not verified for assemblies with multiple P/Invoke libraries", ""
    first=rows[0]
    if first.get("row")!=1:
        return "", "Not applicable: first CLR mapping missing", ""
    canonical=normalize_pinvoke_pair(first["dll"], first["function"])
    value=hashlib.md5(canonical.encode("utf-8")).hexdigest()
    return value, CLR_COMPAT_LABEL + " — " + CLR_COMPAT_SCOPE, canonical

def compatible_imphash_file(path):
    data=read_sample(path)
    value,status=calculate_imphash(data)
    if value:return value,status,"native"
    if status!="No normal import table":return "",status,"unavailable"
    pe=PE(data);pe.parse()
    compat,why,_=pestudio_clr_candidate(pe,inspect_dotnet(pe))
    return (compat,why,"pestudio_clr_candidate") if compat else ("",status+"; "+why,"unavailable")

def clr_candidate_file(path):
    pe=PE(read_sample(path));pe.parse()
    value,status,_=pestudio_clr_candidate(pe,inspect_dotnet(pe))
    return value,status

def pinvoke_hash_file(path):
    pe=PE(read_sample(path));pe.parse()
    managed=inspect_dotnet(pe)["dotnet"]
    return managed["pinvoke_hash"],managed["pinvoke_hash_status"]

def reference_checks(data,result):
    """Independently parse table counts with the bundled pefile implementation."""
    ref=None;checks=[];exphash=""
    try:
        ref=pefile.PE(data=data,fast_load=True)
        ref.parse_data_directories(directories=[0,1,13])
        comparisons=[
            ("Normal import count",sum(x["kind"]=="Normal" for x in result["imports"]),sum(len(z.imports) for z in getattr(ref,"DIRECTORY_ENTRY_IMPORT",[]))),
            ("Delay import count",sum(x["kind"]=="Delay" for x in result["imports"]),sum(len(z.imports) for z in getattr(ref,"DIRECTORY_ENTRY_DELAY_IMPORT",[]))),
            ("Export symbol count",len(result["exports"]),len(getattr(getattr(ref,"DIRECTORY_ENTRY_EXPORT",None),"symbols",[])))
        ]
        checks=[dict(check=k,internal=a,pefile=b,status="Match" if a==b else "Difference — review tables") for k,a,b in comparisons]
        try:exphash=ref.get_exphash()
        except (UnicodeError,pefile.PEFormatError):pass
    except Exception:
        checks.append(dict(check="Reference PE parsing",internal="",pefile="",status="Unavailable — malformed or unsupported metadata"))
    finally:
        if ref is not None:ref.close()
    return checks,exphash

def analyze(path,minimum=5,yara_rules=None):
    path=Path(path)
    if not 4<=minimum<=32:raise PEError("Minimum string length must be between 4 and 32.")
    data=read_sample(path)
    pe=PE(data);header=pe.parse()
    result=dict(schema="noctistrace.analysis.v1",file=dict(name=path.name,path=str(path.resolve()),size=len(data),md5=hashlib.md5(data).hexdigest(),sha1=hashlib.sha1(data).hexdigest(),sha256=hashlib.sha256(data).hexdigest(),entropy=entropy(data)),header=header,sections=pe.sections,directories=[dict(name=DIRS[i],address=hx(r),size=n,present=bool(r and n)) for i,(r,n) in enumerate(pe.dirs)])
    def safe(label,fn):
        try:return fn()
        except (PEError,struct.error,OverflowError) as e:pe.warnings.append(f"{label}: {e}");return []
    result["imports"]=safe("Imports",pe.imports)+safe("Delay imports",lambda:pe.imports(True))
    result["exports"]=safe("Exports",pe.exports)
    result["resources"]=safe("Resources",pe.resources)
    result["version_info"]=pe.version_info
    result["embedded_pe"]=embedded_pe(data)
    result["debug"]=safe("Debug",pe.debug)
    result["certificates"]=safe("Certificates",pe.certificates)
    result["tls"]=safe("TLS",pe.tls)
    result["strings"],result["iocs"],capped=strings(data,minimum,extract=False)
    if capped:pe.warnings.append("String extraction capped at 20,000 results per encoding (text truncated to 8 KiB per result).")
    native=inspect_native(data)
    imp_hash,imp_status=native["value"],native["status"]
    result["file"]["imphash"]=imp_hash
    result["file"]["imphash_status"]=imp_status
    if not imp_hash and pe.directory(1)[0]:pe.warnings.append("IMPHASH: "+imp_status)
    result.update(inspect_dotnet(pe))
    managed=result["dotnet"]
    result["file"]["pinvoke_hash"]=managed["pinvoke_hash"]
    result["file"]["pinvoke_hash_status"]=managed["pinvoke_hash_status"]
    compat,compat_status,compat_input=pestudio_clr_candidate(pe,result)
    result["file"]["pestudio_imphash_candidate"]=compat
    result["file"]["pestudio_imphash_status"]=compat_status
    result["file"]["pestudio_imphash_input"]=compat_input
    result["file"]["imphash_display"]=imp_hash or compat
    result["file"]["imphash_display_kind"]="native" if imp_hash else "pestudio_clr_candidate" if compat else "unavailable"
    if compat:
        result["dotnet_header"].extend([
            dict(field=CLR_COMPAT_LABEL,value=compat),
            dict(field="CLR compatibility input (MD5)",value=compat_input),
            dict(field="CLR compatibility status",value=compat_status)
        ])
    if managed["present"]:
        result["header"]["managed_metadata_status"]=managed["status"]
        if managed["status"]!="Parsed CLR metadata":pe.warnings.append(managed["status"])
        for row in result["dotnet_pinvoke"]:
            row["category"],row["technique"]=rule(row["function"])
        if not imp_hash and not pe.directory(1)[0]:
            result["file"]["imphash_status"]="no native import table"
    repro=any(x["type"]=="Repro" for x in result["debug"])
    if repro:
        header["timestamp"]=f"Reproducible-build marker ({hx(header['timestamp_raw'])}); not interpreted as a build date"
        header["timestamp_kind"]="Reproducible-build marker"
    else:header["timestamp_kind"]="COFF timestamp"
    raw_end=max([min(pe.header_size,pe.n)]+[s["raw_offset"]+s["raw_size"] for s in pe.sections if s["raw_size"] and s["raw_offset"]<pe.n]); raw_end=min(raw_end,pe.n)
    cert_off,cert_size=pe.directory(4)
    overlay=data[raw_end:]
    # Certificate data may legally reside after sections. Distinguish it from other trailing bytes.
    overlap=max(0,min(pe.n,cert_off+cert_size)-max(raw_end,cert_off)) if cert_off and cert_size else 0
    result["overlay"]=dict(offset=hx(raw_end),size=len(overlay),entropy=entropy(overlay),certificate_bytes=overlap,non_certificate_bytes=len(overlay)-overlap,sha256=hashlib.sha256(overlay).hexdigest() if overlay else '')
    enrich_triage(pe,result)
    checks,exphash=reference_checks(data,result)
    result["reference_checks"]=checks
    result["file"]["exphash"]=exphash
    result["file"]["exphash_algorithm"]="pefile 2024.8.26 (MD5 of named exports in parser order)"
    result["fuzzy_hashes"]=fuzzy_fingerprints(data)
    result["imphash_validation"]=cross_validate(data,native,result["imports"],pe.warnings)
    result["imphash_context"]=imphash_context(result,pe.warnings)
    result["yara_rule_sha256"]=""
    if yara_rules:
        try:
            result["yara_matches"],result["yara_rule_sha256"]=scan_local_yara(yara_rules,data,return_digest=True)
            result["yara_status"]=f"Completed: {len(result['yara_matches'])} rule match(es) — review rule intent"
        except Exception as exc:
            result["yara_status"]="Scan unavailable: "+clean(str(exc))[:400]
            pe.warnings.append("YARA: "+result["yara_status"])
    ind=[]
    def add(level,title,evidence,meaning):ind.append(dict(level=level,title=title,evidence=evidence,meaning=meaning))
    for s in pe.sections:
        if 'W' in s["permissions"] and 'X' in s["permissions"]:add("High","Writable + executable section",s["name"],"May permit runtime code modification; inspect in context.")
        if s["entropy"] is not None and s["entropy"]>=7.2 and s["raw_size"]>=1024:add("Medium","High entropy section",f'{s["name"]}: {s["entropy"]}',"Possibly compressed or encrypted; not proof of packing.")
        if s["raw_size"] and s["raw_offset"]+s["raw_size"]>pe.n:add("Medium","Section extends past EOF",s["name"],"Malformed or truncated file.")
        if s["entry_point"] and 'X' not in s["permissions"]:add("Medium","Entry point in non-executable section",s["name"],"Unusual header configuration.")
    if pe.entry and not any(s["entry_point"] for s in pe.sections):add("Medium","Entry point outside section ranges",hx(pe.entry),"Inspect manually; may indicate malformed layout.")
    if any(s["name"].upper().startswith(("UPX","ASPACK","MPRESS")) for s in pe.sections):add("Medium","Packer-like section name",", ".join(s["name"] for s in pe.sections if s["name"].upper().startswith(("UPX","ASPACK","MPRESS"))),"Section names are mutable and do not prove packing.")
    if result["embedded_pe"]:add("Medium","Embedded PE header(s)",f'{len(result["embedded_pe"])} validated secondary header(s)',"May be an embedded executable, library, or benign installer payload.")
    if not result["certificates"]:add("Info","No parsed certificate", "Security directory empty or unreadable","Unsigned or malformed; absence alone is not suspicious.")
    else:add("Info","Certificate table present",f'{len(result["certificates"])} record(s)',"Presence does not establish trust. Signature was not verified.")
    if len(overlay)-overlap>0:add("Info","Trailing bytes beyond sections",f"{len(overlay)-overlap:,} non-certificate bytes","May be installer data, configuration, or embedded payload.")
    if not result["imports"]:add("Info","No native imports","Normal and delay imports empty","Managed assemblies may declare P/Invoke APIs in CLR metadata.")
    if result["dotnet_pinvoke"]:
        add("Info","Managed P/Invoke declarations",f'{len(result["dotnet_pinvoke"])} ImplMap rows',"Static declarations, not proof of invocation; distinct from native import table.")
        managed_categories=Counter(x["category"] for x in result["dotnet_pinvoke"] if x["category"])
        for c,n in managed_categories.most_common():
            names=', '.join(dict.fromkeys(x["function"] for x in result["dotnet_pinvoke"] if x["category"]==c))
            add("Medium" if c=="Process / memory manipulation" else "Info","P/Invoke: "+c,f'{n} declaration(s): {names[:350]}',"P/Invoke API declaration suggests capability, not executed behavior.")
    categories=Counter(x["category"] for x in result["imports"] if x["category"])
    for c,n in categories.most_common():
        names=', '.join(dict.fromkeys(x["function"] for x in result["imports"] if x["category"]==c))
        add("Medium" if c in ("Process / memory manipulation","Anti-debug check") else "Info",c,f'{n} import(s): {names[:350]}',"Imported APIs suggest capability, not executed behavior.")
    if any(x["field"].startswith("Callback ") for x in result["tls"]):add("Info","TLS callbacks",str(len(result["tls"])-6),"May run before the normal entry point; legitimate uses exist.")
    if pe.directory(14)[0]:add("Info","CLR metadata directory","Nonzero CLR RVA","Likely managed or mixed-mode executable.")
    if not repro and (header["timestamp_raw"]==0 or header["timestamp_raw"]>int(dt.datetime.now(dt.timezone.utc).timestamp())+86400):add("Info","Unusual compilation timestamp",header["timestamp"],"Timestamp may be zero, reproducible, or forged.")
    for name,enabled in header["protections"].items():
        if name in ("ASLR (dynamic base)","DEP / NX") and not enabled:add("Info",f"{name} not flagged",name,"Header mitigation flag absent; not an indicator of malware.")
    validation=result["imphash_validation"]
    if validation["status"]=="MISMATCH":
        add("Medium","Native IMPHASH engine discrepancy","Disagreement: "+", ".join(validation["disagreeing_engines"]),"Review each result; the primary digest is preserved. This is not a malware verdict.")
    elif validation["coverage"]=="Incomplete or uncertain" and native["import_directory_present"]:
        add("Info","Native IMPHASH coverage limitation","; ".join(validation["limitations"])[:500] or "Incomplete import coverage","Inspect parser limitations before correlating the hash.")
    ctx=result["imphash_context"]
    if ctx["level"] in ("low","caution"):
        add("Info","IMPHASH correlation caution",ctx["label"]+": "+"; ".join(x["detail"] for x in ctx["reasons"] if x["code"]!="interpretation")[:600],"Do not infer common malware family from import hashes; compare SHA-256 and other static evidence.")
    if result["packing_evidence"]:
        add("Medium" if result["packing"]["status"]=="Elevated packing evidence" else "Info","Packing triage",result["packing"]["status"]+"; "+(result["packing"]["packer_hints"] or "No known marker names"),"Heuristic evidence; consult the Packing view.")
    for x in result["capabilities"]:
        if x["confidence"]=="Correlated static evidence":add("Medium",x["capability"],x["evidence"][:350],x["interpretation"])
    if result["layout_checks"]:add("Info","PE layout checks",f'{len(result["layout_checks"])} structural observations',"Inspect file layout; not proof of tampering.")
    if result["yara_matches"]:add("Info","YARA rule matches",f'{len(result["yara_matches"])} local rule(s)',"A match depends on the rule logic, not a malware verdict.")
    for msg in dict.fromkeys(pe.warnings):add("Info","Analysis limitation",msg,"Some structures may be incomplete or malformed.")
    inspect_advanced(pe,result)
    result["indicators"]=sorted(ind,key=lambda x:{"High":0,"Medium":1,"Info":2}[x["level"]])
    result["warnings"]=list(dict.fromkeys(pe.warnings))
    return result
