"""Independent, bounded static triage and comparison helpers. Never executes samples."""
from __future__ import annotations
import hashlib, math, re, struct, ipaddress
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

BLOCK_SIZE=4096
MAX_BLOCKS=2048
MAX_IOCS=10000
MAX_RULE_BYTES=1024*1024

def hx(n):return f"0x{n:X}"
def entropy(raw):
    size=len(raw)
    return round(-sum((n/size)*math.log2(n/size) for n in Counter(raw).values()),3) if size else 0.0

def offset_int(value):
    return int(value,16) if isinstance(value,str) and value.startswith("0x") else int(value)

def file_region(pe,off):
    if off<pe.header_size:return "Headers"
    for sect in pe.sections:
        start=sect["raw_offset"]
        if sect["raw_size"] and start<=off<start+sect["raw_size"]:return sect["name"]
    return "Outside sections"

def entropy_profile(pe):
    """Uniformly sample blocks for large files; never imply a contiguous scan."""
    n=(pe.n+BLOCK_SIZE-1)//BLOCK_SIZE
    indexes=range(n) if n<=MAX_BLOCKS else [i*(n-1)//(MAX_BLOCKS-1) for i in range(MAX_BLOCKS)]
    rows=[]
    for i in indexes:
        off=i*BLOCK_SIZE;raw=pe.data[off:off+BLOCK_SIZE];e=entropy(raw)
        rows.append(dict(offset=hx(off),size=len(raw),region=file_region(pe,off),entropy=e,band="High" if len(raw)>=1024 and e>=7.2 else "Low" if e<2.0 else "Normal"))
    return rows,dict(block_size=BLOCK_SIZE,total_blocks=n,analyzed_blocks=len(rows),sampled=n>MAX_BLOCKS,high_entropy_blocks=sum(x["band"]=="High" for x in rows))

def magic_label(raw):
    """Only report recognizable header signatures; no decompression."""
    if len(raw)>=64 and raw[:2]==b"MZ":
        e=struct.unpack_from("<I",raw,0x3c)[0]
        if 64<=e<=len(raw)-24 and raw[e:e+4]==b"PE\0\0":return "PE header"
        return "MZ marker (unconfirmed PE)"
    types=[(b"PK\x03\x04","ZIP header"),(b"PK\x05\x06","ZIP end marker"),(b"7z\xbc\xaf\x27\x1c","7z header"),(b"Rar!\x1a\x07","RAR header"),(b"\x1f\x8b\x08","GZIP header"),(b"\xfd7zXZ\x00","XZ header"),(b"\x89PNG\r\n\x1a\n","PNG header"),(b"\xff\xd8\xff","JPEG header"),(b"%PDF-","PDF header"),(b"\x7fELF","ELF header"),(b"MSCF","CAB header"),(b"BSJB","CLR metadata marker"),(b"SQLite format 3\0","SQLite header")]
    for prefix,label in types:
        if raw.startswith(prefix):return label
    return "Unknown data"

def inspect_payloads(pe,r):
    """Summary only; no payloads are extracted or opened."""
    payloads=[];data=pe.data
    for resource in r["resources"]:
        off=resource.get("file_offset");n=resource.get("size",0)
        if not off or not n:continue
        start=offset_int(off)
        if start<0 or start+n>pe.n:continue
        kind=magic_label(data[start:min(start+n,start+65536)])
        resource["content_type"]=kind
        if kind=="Unknown data" and resource["type"] not in ("RCDATA","HTML") and resource["type"].isdigit()==False:continue
        payloads.append(dict(source=f'Resource {resource["type"]}/{resource["name"]}',offset=hx(start),size=n,format=kind,entropy=resource.get("entropy",""),sha256=resource.get("sha256",""),scope="Resource bytes"))
    raw_end=offset_int(r["overlay"]["offset"])
    if raw_end<pe.n:
        declared_off,declared_size=pe.directory(4)
        parsed=bool(r["certificates"] and offset_int(r["certificates"][0]["offset"])==declared_off)
        intervals=[(raw_end,pe.n)]
        if parsed and declared_size and raw_end<=declared_off<pe.n:
            end=min(pe.n,declared_off+declared_size)
            intervals=[(raw_end,declared_off),(declared_off,end),(end,pe.n)]
        for a,b in intervals:
            if a>=b:continue
            cert=parsed and a==declared_off
            raw=data[a:b]
            payloads.append(dict(source="Certificate table" if cert else "Overlay",offset=hx(a),size=b-a,format="Certificate directory (unverified)" if cert else magic_label(raw[:65536]),entropy=entropy(raw),sha256=hashlib.sha256(raw).hexdigest(),scope="Declared certificate bytes" if cert else "Trailing bytes"))
    # Qualify validated secondary PE headers by their offsets. Do not guess their full length.
    for e in r["embedded_pe"]:
        off=offset_int(e["offset"]);source=file_region(pe,off)
        if off>=raw_end:source="Overlay"
        for x in r["resources"]:
            start=x.get("file_offset")
            if start and offset_int(start)<=off<offset_int(start)+x["size"]:
                source=f'Resource {x["type"]}/{x["name"]}';break
        e["location"]=source
        payloads.append(dict(source=source,offset=e["offset"],size="",format=f'Embedded {e["format"]} header',entropy="",sha256="",scope="Header detected; extent not established"))
    return payloads

PACKER_NAMES=[
 ("UPX",re.compile(r"^\.?upx(?:[0-9]+)?$",re.I)),
 ("MPRESS",re.compile(r"^\.?mpress[0-9]*$",re.I)),
 ("ASPack",re.compile(r"^\.?aspack$",re.I)),
 ("VMProtect",re.compile(r"^\.?vmp[0-9]+$",re.I)),
 ("Themida / WinLicense",re.compile(r"^\.?themida$|^\.?winlice$",re.I)),
 ("Enigma",re.compile(r"^\.?enigma[0-9]*$",re.I)),
 ("Petite",re.compile(r"^\.?petite$",re.I)),
 ("PECompact",re.compile(r"^\.?pec[0-9]+$|^\.?pecompact$",re.I)),
]
def detect_packing(pe,r):
    evidence=[];hits=set();strong=0;families=set()
    def add(signal,level,detail,offset="",family="",weight=0):
        nonlocal strong
        key=(signal,detail)
        if key in hits:return
        hits.add(key);evidence.append(dict(signal=signal,level=level,evidence=detail,offset=offset,packer=family))
        if family:families.add(family)
        strong+=weight
    for s in pe.sections:
        name=s["name"];off=s["raw_offset"];n=s["raw_size"];e=s["entropy"]
        for family,p in PACKER_NAMES:
            if p.fullmatch(name):
                add("Packer-like section name","Medium",name,hx(off),family,1)
        if n>=1024 and e is not None and e>=7.2 and "X" in s["permissions"]:
            add("High-entropy executable section","Medium",f'{name}: {e:.3f}',hx(off),weight=1)
        if s["entry_point"] and s["virtual_size"]>n and n>0 and s["virtual_size"]/n>=4:
            add("Entry section expands substantially in memory","Medium",f'{name}: virtual {s["virtual_size"]:,} / raw {n:,}',hx(off),weight=1)
        if "X" in s["permissions"] and "W" in s["permissions"]:
            add("Writable executable section","Medium",name,hx(off))
    for marker,family in [(b"UPX!","UPX"),(b"MPRESS1","MPRESS"),(b"MPRESS2","MPRESS"),(b"VMProtect","VMProtect"),(b"Themida","Themida / WinLicense")]:
        at=pe.data.find(marker)
        if at>=0:add("Literal packer marker","Info",marker.decode("ascii"),hx(at),family,1 if family in families else 0)
    normal=[x for x in r["imports"] if x["kind"]=="Normal"]
    if not r["dotnet"]["present"] and "DLL" not in r["header"]["type"] and 0<len(normal)<=8:
        if any(x["signal"]=="High-entropy executable section" for x in evidence):
            add("Sparse native imports with high executable entropy","Medium",f"{len(normal)} native imports",weight=1)
    if strong>=3:level="Elevated packing evidence"
    elif evidence:level="Packing-related hints"
    else:level="No packing hints detected"
    return dict(status=level,packer_hints=", ".join(sorted(families)),evidence_count=len(evidence),note="Heuristics only; names, markers and entropy do not prove packing or maliciousness."),evidence

def validate_layout(pe):
    findings=[]
    def add(check,level,evidence):
        if len(findings)<128:findings.append(dict(check=check,level=level,evidence=evidence))
    secs=pe.sections
    for i,s in enumerate(secs):
        ro=s["raw_offset"];rs=s["raw_size"];va=s["rva"];vs=s["virtual_size"]
        if rs and ro<pe.header_size:add("Section overlaps headers","Medium",s["name"])
        if rs and ro+rs>pe.n:add("Truncated section backing data","Medium",s["name"])
        if s["entry_point"] and pe.entry-va>=rs:add("Entry point in virtual-only region","Medium",s["name"])
        for t in secs[i+1:]:
            a,b=t["raw_offset"],t["raw_size"]
            if rs and b and ro<a+b and a<ro+rs:add("Overlapping raw sections","Medium",f'{s["name"]} / {t["name"]}')
            a,b=t["rva"],max(t["virtual_size"],t["raw_size"]);v=max(vs,rs)
            if v and b and va<a+b and a<va+v:add("Overlapping virtual sections","Medium",f'{s["name"]} / {t["name"]}')
    for i,(address,size) in enumerate(pe.dirs):
        if not address and not size:continue
        if not address or not size:add("Inconsistent directory address/size","Info",f"Directory {i}")
        elif i==4:
            if address+size>pe.n:add("Certificate directory extends beyond EOF","Medium",hx(address))
        else:
            try:pe.rva(address,size)
            except Exception:add("Directory is not entirely file-backed","Info",f"Directory {i} at {hx(address)} ({size} bytes)")
    return findings

def library_summary(r):
    groups={}
    for kind,rows in [("Native",r["imports"]),("P/Invoke",r["dotnet_pinvoke"])]:
        for x in rows:
            dll=x["dll"];key=dll.casefold()
            if key not in groups:groups[key]=dict(library=dll,normal=0,delay=0,pinvoke=0,interesting=0,functions=set())
            z=groups[key]
            z["pinvoke" if kind=="P/Invoke" else "delay" if x.get("kind")=="Delay" else "normal"]+=1
            z["interesting"]+=bool(x.get("category"))
            z["functions"].add(x["function"].casefold())
    return sorted([dict(library=z["library"],normal=z["normal"],delay=z["delay"],pinvoke=z["pinvoke"],unique_functions=len(z["functions"]),interesting=z["interesting"]) for z in groups.values()],key=lambda x:(-(x["normal"]+x["delay"]+x["pinvoke"]),x["library"].casefold()))

# Evidence groups use declarations and static strings. They never infer execution or malware family.
CAPABILITY_RULES=[
 ("Process injection-related APIs","T1055 (candidate)",[("allocation",r"^(?:VirtualAllocEx|NtAllocateVirtualMemory|NtMapViewOfSection)$"),("remote memory write",r"^(?:WriteProcessMemory|NtWriteVirtualMemory)$"),("remote thread / APC",r"^(?:CreateRemoteThread(?:Ex)?|NtCreateThreadEx|QueueUserAPC|SetThreadContext)$")],[],2,0,"Static declarations may support cross-process memory activity; legitimate debuggers can use them."),
 ("Anti-analysis references","T1622 / T1497 (candidate)",[("debug check",r"^(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|Debugger\.get_IsAttached)$")],[("debug / VM marker",r"(?i)\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|VBoxGuest|VMware Tools|SbieDll|VirtualBox)\b")],1,0,"A reference is not evidence that a sandbox or debugger was detected."),
 ("Runtime API resolution","T1027 (candidate)",[("library loading",r"^(?:LoadLibrary(?:Ex)?[AW]?|LdrLoadDll|GetModuleHandle[AW]?)$"),("symbol lookup",r"^(?:GetProcAddress|LdrGetProcedureAddress)$")],[],2,0,"Dynamic resolution can obscure static imports, but is also common in legitimate software."),
 ("Encryption and file modification","T1486 (candidate)",[("crypto",r"^(?:CryptEncrypt|BCryptEncrypt|NCryptEncrypt|Aes(?:Managed)?\.Create|ICryptoTransform\.TransformFinalBlock|CryptoStream\..+)$"),("file modification",r"^(?:WriteFile|MoveFile(?:Ex)?[AW]?|DeleteFile[AW]?|File\.(?:WriteAllBytes|Move|Delete|OpenWrite))$")],[("ransom-note wording",r"(?i)your files (?:have been|are) encrypted|decrypt(?:ion)? (?:your files|instructions)|ransom note")],2,0,"Encryption plus file operations merits review; ransomware is not established."),
 ("Credential or browser-data references","T1555 (candidate)",[("credential access",r"^(?:CryptUnprotectData|CredRead[AW]?|CredEnumerate[AW]?|ProtectedData\.Unprotect)$")],[("browser credential store",r"(?i)(?:\bLogin Data\b|\bLocal State\b|\blogins\.json\b|\bkey4\.db\b|\\User Data\\[^\\]{1,64}\\Cookies\b)")],1,1,"Credential-related APIs and store references are stronger in combination; browser tools may be legitimate."),
 ("Registry-based startup references","T1547.001 (candidate)",[("registry mutation",r"^(?:RegSetValue(?:Ex)?[AW]?|RegCreateKey(?:Ex)?[AW]?|RegistryKey\.SetValue)$")],[("startup registry path",r"(?i)\\(?:Microsoft\\)?Windows\\CurrentVersion\\Run(?:Once)?\b")],1,1,"A startup registry reference plus mutation API merits investigation; no persistence action observed."),
 ("Service manipulation references","T1543.003 (candidate)",[("service control",r"^(?:CreateService[AW]?|ChangeServiceConfig(?:2)?[AW]?|StartService[AW]?)$")],[],1,0,"Service setup can be normal administration."),
 ("Network communication references","Network (candidate)",[("HTTP / socket",r"^(?:connect|WSAConnect|WinHttpConnect|WinHttpSendRequest|InternetConnect[AW]?|HttpSendRequest[AW]?|WebClient\.DownloadData|HttpClient\.GetAsync|TcpClient\.Connect)$")],[],1,0,"Network API or managed member references alone do not establish C2."),
 ("Remote-access-like capability combination","Review remote access",[
  ("network",r"^(?:connect|WSAConnect|WinHttpConnect|InternetConnect[AW]?|TcpClient\.Connect)$"),
  ("input or process",r"^(?:GetAsyncKeyState|SetWindowsHookEx[AW]?|BitBlt|CreateProcess[AW]?|ShellExecute[AW]?|Process\.Start)$")],[],2,0,"Network and process/input capabilities warrant review; static data cannot establish remote control."),
 ("Security telemetry references","Review defensive telemetry",[],[("telemetry artifact",r"(?i)\b(?:amsi\.dll|AmsiScanBuffer|EtwEventWrite)\b")],0,1,"Reference only; does not establish telemetry modification."),
]
_COMPILED=[(name,tech,[(k,re.compile(p,re.I)) for k,p in ap],[(k,re.compile(p)) for k,p in sp],min_a,min_s,why) for name,tech,ap,sp,min_a,min_s,why in CAPABILITY_RULES]
def capabilities(r):
    apis=[]
    for x in r["imports"]+r["dotnet_pinvoke"]:
        apis.append((x.get("resolved_name") or x["function"],f'{x["dll"]}!{x["function"]}'))
    for x in r["dotnet_methods"]:
        if x["kind"]=="MemberRef" and x.get("owner"):
            owner=x["owner"].rsplit(".",1)[-1]
            apis.append((owner+"."+x["name"],x["owner"]+"."+x["name"]))
    texts=[(x["text"],hx(x["offset"])) for x in r["strings"]]
    texts.extend((x["text"],x["offset"]) for x in r.get("dotnet_user_strings",[]))
    result=[]
    for name,tech,api_rules,string_rules,min_a,min_s,why in _COMPILED:
        a_hits=[];s_hits=[]
        for label,p in api_rules:
            names=list(dict.fromkeys(e for a,e in apis if p.fullmatch(a)))[:8]
            if names:a_hits.append((label,", ".join(names)))
        for label,p in string_rules:
            matches=[]
            for text,off in texts:
                m=p.search(text)
                if m:
                    v=(m.group()[:180],off)
                    if v not in matches:matches.append(v)
                    if len(matches)>=4:break
            if matches:s_hits.append((label,", ".join(f"{m} @ {off}" for m,off in matches)))
        if len(a_hits)>=min_a and len(s_hits)>=min_s and (a_hits or s_hits):
            evidence="; ".join(f"{k}: {v}" for k,v in a_hits+s_hits)
            confidence="Correlated static evidence" if len(a_hits)+len(s_hits)>1 else "Single static evidence group"
            result.append(dict(capability=name,technique=tech,evidence=evidence,confidence=confidence,interpretation=why))
    return result

# IOC parsing is bounded and deliberately distinguishes observations from confirmed IOCs.
URL=re.compile(r"\b(?:https?|wss?|ftp)://[^\s<>\"\x27]+",re.I)
IP4=re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IP6=re.compile(r"(?<![\w:])\[?(?:[0-9a-f]{0,4}:){2,7}[0-9a-f:.]{0,15}\]?(?![\w:])",re.I)
DOMAIN=re.compile(r"(?<![\w.@-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|biz|info|xyz|gov|edu|co|dev|onion|app|online|site|br|uk|de|top|cloud|tech)(?![\w.-])",re.I)
OTHER=[
 ("Email",re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
 ("Windows path",re.compile(r"[A-Za-z]:\\[^\r\n<>\"|?*]{1,260}")),
 ("UNC path",re.compile(r"\\\\[^\\\s<>\"]{1,100}\\[^\r\n<>\"|?*]{1,260}")),
 ("Registry path",re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR)\\[^\r\n<>\"|?*]{1,260}",re.I)),
 ("SHA-256 string",re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])",re.I)),
 ("SHA-1 string",re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])",re.I)),
 ("MD5 string",re.compile(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])",re.I)),
 ("CVE reference",re.compile(r"\bCVE-\d{4}-\d{4,}\b",re.I)),
]
def ip_context(ip):
    if ip.is_loopback:return "Loopback"
    if ip.is_link_local:return "Link-local"
    if ip.is_multicast:return "Multicast"
    if ip.is_unspecified:return "Unspecified"
    if ip.is_private:return "Private or special-use"
    if not ip.is_global:return "Non-global / special-use"
    return "Public address candidate"

def defang(kind,value):
    if kind=="URL":return re.sub(r"^https?",lambda m:"hxxps" if m.group().lower()=="https" else "hxxp",value,flags=re.I).replace(".","[.]")
    if kind in ("IPv4","Domain","Email"):return value.replace(".","[.]").replace("@","[@]")
    if kind=="IPv6":return value.replace(":","[:]")
    return value

def extract_iocs(pe,r):
    versions={s["value"] for s in r.get("version_info",[]) if "version" in s["field"].casefold()}
    out={};truncated=False;seen_occ=set()
    items=[(s["text"],s["offset"],2 if s["encoding"]=="UTF-16LE" else 1,s["encoding"]) for s in r["strings"]]
    items.extend((x["text"],offset_int(x["offset"]),2,"CLR #US") for x in r.get("dotnet_user_strings",[]))
    for text,base,stride,encoding in items:
        url_spans=[]
        def add(kind,value,m,context="Candidate"):
            nonlocal truncated
            value=value.rstrip(".,;)]}")
            if not value:return
            key=(kind,value if kind in ("URL","Windows path","UNC path","Registry path") else value.casefold())
            pos=base+(len(text[:m.start()].encode("utf-16le","replace")) if encoding=="CLR #US" else m.start()*stride)
            occurrence=(key,pos)
            if occurrence in seen_occ:return
            if len(seen_occ)<100000:seen_occ.add(occurrence)
            if key in out:
                out[key]["occurrences"]+=1;return
            if len(out)>=MAX_IOCS:truncated=True;return
            out[key]=dict(type=kind,value=value,defanged=defang(kind,value),offset=hx(pos),region=file_region(pe,pos),encoding=encoding,context=context,occurrences=1)
        for m in URL.finditer(text):
            raw=m.group().rstrip(".,;)]}")
            try:
                url=urlsplit(raw)
                if not url.hostname:continue
                _=url.port
                if any(c.isspace() for c in url.hostname):continue
                add("URL",raw,m,"URL string; not a confirmed connection")
                url_spans.append((m.start(),m.end()))
            except ValueError:continue
        for p,kind in [(IP4,"IPv4"),(IP6,"IPv6")]:
            for m in p.finditer(text):
                raw=m.group().strip("[]").rstrip(".")
                try:
                    ip=ipaddress.ip_address(raw)
                    if ip.version!=(4 if kind=="IPv4" else 6) or ip.is_unspecified:continue
                    if kind=="IPv4" and raw in versions:continue
                    add(kind,raw,m,ip_context(ip))
                except ValueError:continue
        j=0
        for m in DOMAIN.finditer(text):
            while j<len(url_spans) and url_spans[j][1]<=m.start():j+=1
            if j<len(url_spans) and url_spans[j][0]<=m.start()<url_spans[j][1]:continue
            # Application identity strings in manifests are not network host evidence.
            before=text[max(0,m.start()-24):m.start()]
            if re.search(r'(?i)\bname\s*=\s*["\x27]$',before) and re.search(r'(?i)assemblyIdentity|manifestVersion',text):continue
            add("Domain",m.group(),m,"Domain-like string; context required")
        for kind,p in OTHER:
            for m in p.finditer(text):add(kind,m.group(),m,"Static string candidate")
    return list(out.values()),truncated

def enrich_triage(pe,r):
    r["entropy_map"],r["entropy_profile"]=entropy_profile(pe)
    r["payloads"]=inspect_payloads(pe,r)
    r["packing"],r["packing_evidence"]=detect_packing(pe,r)
    r["layout_checks"]=validate_layout(pe)
    r["libraries"]=library_summary(r)
    r["iocs"],capped=extract_iocs(pe,r)
    if capped:pe.warnings.append("IOC candidates capped at 10,000 unique observations.")
    r["capabilities"]=capabilities(r)
    r["yara_matches"]=[]
    r["yara_status"]="Not requested"
    return r

def scan_local_yara(path,data,timeout=10):
    """Optional offline user-selected rules; no network, includes or sample execution."""
    try:import yara
    except ImportError as e:raise RuntimeError("Optional YARA module unavailable. Install yara-python in the Python environment running NoctisTrace.") from e
    path=Path(path)
    if not path.is_file() or path.stat().st_size>MAX_RULE_BYTES:raise ValueError("YARA source rule must be a regular file <= 1 MiB")
    with path.open("rb") as f:rule_data=f.read(MAX_RULE_BYTES+1)
    if len(rule_data)>MAX_RULE_BYTES:raise ValueError("YARA rules exceed 1 MiB")
    rules=yara.compile(source=rule_data.decode("utf-8-sig"),includes=False)
    def safe_meta(v):return str(v)[:2000]
    out=[]
    for match in rules.match(data=data,timeout=timeout)[:1000]:
        found=[]
        for s in match.strings:
            if hasattr(s,"instances"):
                for instance in s.instances[:8]:found.append(f"{s.identifier} @ {hx(instance.offset)}")
            elif isinstance(s,tuple):found.append(f"{s[1]} @ {hx(s[0])}")
            if len(found)>=32:break
        out.append(dict(rule=match.rule,namespace=match.namespace,tags=", ".join(match.tags),description=safe_meta(match.meta.get("description","")),matches="; ".join(found[:32])))
    return out

def compare_analyses(a,b):
    def keys(r,kind):
        if kind=="Imports":return {f'{x["dll"].casefold()}!{(x.get("resolved_name") or x["function"]).casefold()}' for x in r["imports"]}
        if kind=="P/Invoke":return {f'{x["dll"].casefold()}!{x["function"].casefold()}' for x in r["dotnet_pinvoke"]}
        if kind=="Exports":return {x["name"].casefold() for x in r["exports"] if x["name"]!="(unnamed)"}
        if kind=="Section SHA-256":return {x["sha256"] for x in r["sections"] if x.get("sha256") and x.get("hash_scope")=="Complete"}
        if kind=="Resource SHA-256":return {x["sha256"] for x in r["resources"] if x.get("sha256")}
        if kind=="IOC strings":return {(x["type"]+": "+x["value"]).casefold() for x in r["iocs"]}
        if kind=="Extracted strings":return {x["text"] for x in r["strings"]}
        if kind=="Capabilities":return {x["capability"] for x in r["capabilities"]}
        if kind=="YARA rules":return {x["namespace"]+":"+x["rule"] for x in r["yara_matches"]}
        return set()
    metrics=[]
    for kind in ("Imports","P/Invoke","Exports","Section SHA-256","Resource SHA-256","IOC strings","Extracted strings","Capabilities","YARA rules"):
        x,y=keys(a,kind),keys(b,kind);union=x|y;common=x&y
        comparable=kind!="YARA rules" or (a["yara_status"].startswith("Completed:") and b["yara_status"].startswith("Completed:"))
        metrics.append(dict(metric=kind,left=len(x),right=len(y),common=len(common),jaccard_percent=round(100*len(common)/len(union),2) if union and comparable else None,only_left=len(x-y),only_right=len(y-x),examples_common=sorted(common)[:12],examples_left=sorted(x-y)[:12],examples_right=sorted(y-x)[:12]))
    af,bf=a["file"],b["file"]
    return dict(schema="noctistrace.compare.v1",left=dict(name=af["name"],sha256=af["sha256"],imphash=af["imphash"],pinvoke_hash=af["pinvoke_hash"],architecture=a["header"]["machine"]),right=dict(name=bf["name"],sha256=bf["sha256"],imphash=bf["imphash"],pinvoke_hash=bf["pinvoke_hash"],architecture=b["header"]["machine"]),identical_sha256=af["sha256"]==bf["sha256"],native_imphash_match=bool(af["imphash"] and af["imphash"]==bf["imphash"]),pinvoke_hash_match=bool(af["pinvoke_hash"] and af["pinvoke_hash"]==bf["pinvoke_hash"]),metrics=metrics,note="Set similarities over extracted static evidence; not proof of common malware family. Empty sets have no similarity value.")
