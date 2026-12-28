"""Bounded read-only CLR metadata inspection; no IL execution or resource deserialization."""
from __future__ import annotations
import hashlib, struct
import dnfile

MAX_CLR_METADATA=32*1024*1024
MAX_CLR_ROWS=100_000
P_HASH_ALGORITHM="MD5 of comma-separated lowercase module.symbol (DLL/OCX/SYS suffix stripped), ImplMap row order, UTF-8"
TABLE_KEYS=("dotnet_header","dotnet_streams","dotnet_assemblies","dotnet_modules","dotnet_pinvoke","dotnet_types","dotnet_methods","dotnet_tables","dotnet_user_strings")

def empty_dotnet(present=False):
    return dict(dotnet=dict(present=present,status="Not managed" if not present else "CLR metadata unavailable",pinvoke_hash="",pinvoke_hash_algorithm=P_HASH_ALGORITHM,pinvoke_hash_status="Not managed" if not present else "Metadata unavailable"),**{k:[] for k in TABLE_KEYS})

def safe_text(value):
    if value is None:return ""
    if isinstance(value,bytes):return value.decode("utf-8","replace").rstrip("\x00")
    return str(value)

def hx(v):return f"0x{v:X}"

def preflight(pe):
    """Verify stream boundaries and bound row counts before dnfile allocates tables."""
    rva,declared_size=pe.directory(14)
    if declared_size<72 or declared_size>4096:raise ValueError("Invalid CLR header size")
    o=pe.rva(rva,72)
    size,major,minor,mdrva,mdsize,flags,entry=struct.unpack_from("<IHHIIII",pe.data,o)
    if size<72 or size>declared_size:raise ValueError("Invalid CLR runtime header")
    if mdsize<24 or mdsize>MAX_CLR_METADATA:raise ValueError("CLR metadata size outside inspection limit")
    off=pe.rva(mdrva,mdsize)
    md=memoryview(pe.data)[off:off+mdsize]
    if bytes(md[:4])!=b"BSJB":raise ValueError("Missing CLR metadata signature")
    verlen=struct.unpack_from("<I",md,12)[0]
    cursor=(16+verlen+3)&~3
    if verlen>4096 or cursor+4>len(md):raise ValueError("Invalid CLR metadata version")
    count=struct.unpack_from("<H",md,cursor+2)[0];cursor+=4
    if count>64:raise ValueError("Too many metadata streams")
    streams=[]; row_budget=0; table_streams=0
    for _ in range(count):
        if cursor+8>len(md):raise ValueError("Truncated CLR stream header")
        start,length=struct.unpack_from("<II",md,cursor)
        n0=cursor+8
        rawname=bytes(md[n0:min(n0+32,len(md))])
        end=rawname.find(b"\x00")
        if end<0:raise ValueError("Invalid CLR stream name")
        name=rawname[:end].decode("ascii","replace")
        cursor=(n0+end+1+3)&~3
        if cursor>len(md) or start+length>len(md):raise ValueError("CLR stream outside metadata bounds")
        streams.append(dict(name=name,offset=hx(start),size=length))
        if name in ("#~","#-"):
            table_streams+=1
            if length<24:raise ValueError("Truncated CLR table stream")
            valid=struct.unpack_from("<Q",md,start+8)[0]
            rowcounts=valid.bit_count()
            if 24+4*rowcounts>length:raise ValueError("Truncated CLR row counts")
            counts=struct.unpack_from("<"+"I"*rowcounts,md,start+24)
            row_budget+=sum(counts)
            if row_budget>MAX_CLR_ROWS:raise ValueError("CLR metadata table row limit exceeded")
    if table_streams!=1:raise ValueError("Missing or duplicate CLR metadata table stream")
    return dict(major=major,minor=minor,mdrva=mdrva,mdsize=mdsize,flags=flags,entry=entry,streams=streams,version=bytes(md[16:16+verlen]).decode("utf-8","replace").rstrip("\x00"))

def normalize_pinvoke_pair(dll,function):
    lib=dll.lower()
    stem,sep,ext=lib.rpartition(".")
    if sep and ext in ("dll","ocx","sys"):lib=stem
    return lib+"."+function.lower()

def pinvoke_hash(rows):
    """Independent CLR fingerprint. It is deliberately NOT the native IMPHASH."""
    if not rows:return ""
    if any(not r.get("dll") or not r.get("function") for r in rows):return ""
    return hashlib.md5(",".join(normalize_pinvoke_pair(r["dll"],r["function"]) for r in rows).encode("utf-8")).hexdigest()

def decode_user_strings(pe,pre):
    """Decode #US heap records, not IL code. Bounds and entry counts are limited."""
    streams=[x for x in pre["streams"] if x["name"]=="#US"]
    if len(streams)!=1:return []
    s=streams[0];start=pe.rva(pre["mdrva"],pre["mdsize"])+int(s["offset"],16)
    heap=memoryview(pe.data)[start:start+s["size"]];i=1;out=[]
    while i<len(heap) and len(out)<10000:
        first=heap[i]
        if first==0:i+=1;continue
        if first&0x80==0:n=first;width=1
        elif first&0xc0==0x80 and i+2<=len(heap):n=((first&0x3f)<<8)|heap[i+1];width=2
        elif first&0xe0==0xc0 and i+4<=len(heap):n=((first&0x1f)<<24)|(heap[i+1]<<16)|(heap[i+2]<<8)|heap[i+3];width=4
        else:break
        if not n or n%2==0 or i+width+n>len(heap):break
        payload=i+width;txt=bytes(heap[payload:payload+min(n-1,8192)]).decode("utf-16le","replace")
        if txt:out.append(dict(token=hx(0x70000000|i) if i<=0xffffff else "",offset=hx(start+payload),length=(n-1)//2,text=txt))
        i+=width+n
    return out

def inspect_dotnet(pe):
    rva,_=pe.directory(14)
    out=empty_dotnet(bool(rva))
    if not rva:return out
    info=out["dotnet"]
    ref=None
    try:
        pre=preflight(pe)
        ref=dnfile.dnPE(data=pe.data,fast_load=True,clr_lazy_load=True)
        ref.parse_data_directories(directories=[14])
        net=getattr(ref,"net",None)
        if not net or not net.metadata or not net.mdtables:raise ValueError("Unable to parse metadata tables")
        tables=net.mdtables
        def rows(name):
            t=getattr(tables,name,None)
            return t.rows if t is not None else ()
        def version(r):
            return f"{r.MajorVersion}.{r.MinorVersion}.{r.BuildNumber}.{r.RevisionNumber}"
        def qualified(r):
            ns=safe_text(getattr(r,"TypeNamespace",""))
            name=safe_text(getattr(r,"TypeName",""))
            return (ns+"." if ns else "")+name
        info.update(status="Parsed CLR metadata",runtime_version=f"{pre['major']}.{pre['minor']}",metadata_version=pre["version"],metadata_rva=hx(pre["mdrva"]),metadata_size=pre["mdsize"],flags=hx(pre["flags"]),entry_token_or_rva=hx(pre["entry"]),il_only=bool(pre["flags"]&1),native_entry_point=bool(pre["flags"]&0x10))
        out["dotnet_streams"]=pre["streams"]
        out["dotnet_user_strings"]=decode_user_strings(pe,pre)
        fields=[("CLR runtime header version",info["runtime_version"]),("Metadata version",info["metadata_version"]),("Metadata RVA",info["metadata_rva"]),("Metadata size",info["metadata_size"]),("CLR flags",info["flags"]),("IL only",info["il_only"]),("Entry point RVA" if info["native_entry_point"] else "Entry point metadata token",info["entry_token_or_rva"]),("Strong-name signature directory present (unverified)",bool(net.struct.StrongNameSignatureRva and net.struct.StrongNameSignatureSize))]
        for t in tables.tables.values():
            out["dotnet_tables"].append(dict(table=t.name,number=t.number,rows=t.num_rows,row_size=t.row_size))
        for kind,table_name in (("Assembly","Assembly"),("Reference","AssemblyRef")):
            for r in rows(table_name):
                out["dotnet_assemblies"].append(dict(kind=kind,name=safe_text(r.Name),version=version(r),culture=safe_text(r.Culture) or "neutral"))
        for r in rows("Module"):
            out["dotnet_modules"].append(dict(kind="Module",name=safe_text(r.Name),mvid=safe_text(r.Mvid)))
        for r in rows("ModuleRef"):
            out["dotnet_modules"].append(dict(kind="Reference",name=safe_text(r.Name),mvid=""))
        # P/Invoke hash only if every declared mapping is correctly resolved.
        declared=rows("ImplMap")
        implmap=getattr(tables,"ImplMap",None)
        incomplete=bool(implmap and implmap.num_rows!=len(declared))
        for i,r in enumerate(declared,1):
            try:
                scope=r.ImportScope
                if not scope or not scope.row or scope.row_index<1:raise ValueError("Invalid ModuleRef")
                dll=safe_text(scope.row.Name)
                fn=safe_text(r.ImportName)
                if not dll or not fn or len(dll)>8192 or len(fn)>8192:raise ValueError("Invalid P/Invoke name")
                target=r.MemberForwarded
                method=safe_text(target.row.Name) if target and target.row else ""
                out["dotnet_pinvoke"].append(dict(row=i,dll=dll,function=fn,managed_member=method,flags=hx(r.struct.MappingFlags)))
            except Exception:
                incomplete=True
        if declared and len(out["dotnet_pinvoke"])!=len(declared):incomplete=True
        if incomplete:
            info["pinvoke_hash_status"]="Incomplete ImplMap; fingerprint omitted"
        elif declared:
            info["pinvoke_hash"]=pinvoke_hash(out["dotnet_pinvoke"])
            info["pinvoke_hash_status"]="Calculated from CLR ImplMap (not native IMPHASH)"
        else:
            info["pinvoke_hash_status"]="No P/Invoke declarations"
        fields.extend([("P/Invoke declarations",len(out["dotnet_pinvoke"])),("P/Invoke hash",info["pinvoke_hash"] or info["pinvoke_hash_status"]),("P/Invoke hash algorithm",P_HASH_ALGORITHM)])
        out["dotnet_header"]=[dict(field=k,value=v) for k,v in fields]
        owners={}
        for i,r in enumerate(rows("TypeDef"),1):
            name=qualified(r)
            out["dotnet_types"].append(dict(kind="Definition",token=hx(0x02000000|i),name=name,namespace=safe_text(r.TypeNamespace)))
            for m in r.MethodList:
                if m.row_index>0:owners[m.row_index]=name
        for i,r in enumerate(rows("TypeRef"),1):
            out["dotnet_types"].append(dict(kind="Reference",token=hx(0x01000000|i),name=qualified(r),namespace=safe_text(r.TypeNamespace)))
        for i,r in enumerate(rows("MethodDef"),1):
            out["dotnet_methods"].append(dict(kind="MethodDef",token=hx(0x06000000|i),owner=owners.get(i,""),name=safe_text(r.Name),rva=hx(r.Rva),pinvoke=bool(getattr(r.Flags,"mdPinvokeImpl",False))))
        for i,r in enumerate(rows("MemberRef"),1):
            parent=r.Class
            owner=""
            if parent and parent.row:
                p=parent.row
                owner=qualified(p) if hasattr(p,"TypeName") else safe_text(getattr(p,"Name",""))
            out["dotnet_methods"].append(dict(kind="MemberRef",token=hx(0x0A000000|i),owner=owner,name=safe_text(r.Name),rva="",pinvoke=False))
        info["counts"]={k:len(out[k]) for k in TABLE_KEYS}
    except Exception as exc:
        # Keep valid partial results from earlier tables but never claim a partial hash.
        info["status"]="CLR metadata inspection incomplete: "+safe_text(exc)[:300]
        if not info["pinvoke_hash"]:info["pinvoke_hash_status"]="Metadata unavailable or incomplete"
    finally:
        if ref is not None:ref.close()
    return out

