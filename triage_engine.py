"""Independent, bounded static triage and comparison helpers. Never executes samples."""
from __future__ import annotations
import hashlib, math, re, struct, ipaddress, importlib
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
    """Correlate independent static hints without interpreting them as a verdict."""
    evidence=[];hits=set();groups=set();families=set()
    def add(signal,level,detail,offset="",family="",group=""):
        key=(signal,detail)
        if key in hits:return
        hits.add(key);evidence.append(dict(signal=signal,level=level,evidence=detail,offset=offset,packer=family,group=group or "context only"))
        if family:families.add(family)
        if group:groups.add(group)
    high_code=False;high_data=[];high_sections=[];entry_expand=False;entry_rwx=False
    for sec in pe.sections:
        name=sec["name"];off=sec["raw_offset"];n=sec["raw_size"];e=sec["entropy"]
        for family,pattern in PACKER_NAMES:
            if pattern.fullmatch(name):add("Packer-like section name","Medium",name,hx(off),family,"packer-like name")
        complete=sec.get("hash_scope")=="Complete"
        high=complete and n>=1024 and e is not None and e>=7.2
        if high:
            high_sections.append(dict(name=name,entropy=e,permissions=sec["permissions"],offset=hx(off)))
        if high and "X" in sec["permissions"]:
            high_code=True
            add("High-entropy executable section","Medium",f'{name}: {e:.3f}',hx(off),group="executable entropy")
            if sec["entry_point"] and pe.entry:
                add("Entry point in high-entropy code","Info",name,hx(off),group="")
        elif high and "X" not in sec["permissions"]:
            high_data.append(sec)
        if sec["entry_point"] and pe.entry and sec["virtual_size"]>n and n>0 and sec["virtual_size"]/n>=4:
            entry_expand=True
            add("Entry section expands substantially in memory","Medium",f'{name}: virtual {sec["virtual_size"]:,} / raw {n:,}',hx(off),group="entry expansion")
        if "X" in sec["permissions"] and "W" in sec["permissions"]:
            entry_rwx=entry_rwx or bool(sec["entry_point"] and pe.entry)
            add("Writable executable section","Medium",name,hx(off))
    for marker,family in [(b"UPX!","UPX"),(b"MPRESS1","MPRESS"),(b"MPRESS2","MPRESS"),(b"VMProtect","VMProtect"),(b"Themida","Themida / WinLicense")]:
        at=pe.data.find(marker)
        if at>=0:add("Literal packer marker","Info",marker.decode("ascii"),hx(at),family,"corroborating marker" if family in families else "")
    normal=[x for x in r["imports"] if x["kind"]=="Normal"]
    sparse_native=not r["dotnet"]["present"] and "DLL" not in r["header"]["type"] and 0<len(normal)<=8
    if sparse_native and high_code:
        add("Sparse native imports with high executable entropy","Medium",f"{len(normal)} native imports",group="sparse imports")
    # High-entropy non-code (e.g. compressed resources) is not a packing signal alone.
    # Surface it only alongside independent native executable context.
    if sparse_native and high_data and (entry_expand or entry_rwx or high_code):
        for sec in high_data:
            add("High-entropy non-code section in sparse-import executable","Info",f'{sec["name"]}: {sec["entropy"]:.3f}; {len(normal)} native imports',hx(sec["raw_offset"]))
        add("Sparse imports with high-entropy data and entry/code context","Medium",f"{len(normal)} native imports; {len(high_data)} high-entropy data section(s)",group="sparse imports")
    if high_code and not normal and not r["dotnet"]["present"] and "DLL" not in r["header"]["type"]:
        add("No parsed native imports with high executable entropy","Info","Native import table absent, empty or unreadable; hidden or unavailable imports cannot be distinguished.")
    # Context such as resource compression and embedded files must remain visible
    # even when it is insufficient to classify executable packing.
    has_packing_hints=bool(evidence)
    partial=[sec["name"] for sec in pe.sections if sec["raw_size"] and sec.get("hash_scope")!="Complete"]
    overall=r["file"]["entropy"]
    high_overall=pe.n>=1024 and overall>=7.2
    embedded=len(r.get("embedded_pe",[]))
    if high_overall:
        add("High overall file entropy","Info",f"{overall:.3f}/8; compressed or encrypted data is possible.")
    for sec in high_data:
        add("High-entropy non-executable section","Info",f'{sec["name"]}: {sec["entropy"]:.3f}/8; may contain compressed resources or data.',hx(sec["raw_offset"]))
    if embedded:
        add("Embedded PE headers","Info",f"{embedded} validated secondary header(s); may be bundled files or payloads. Extents and behavior are unverified.")
    if partial:
        add("Incomplete section entropy","Info",", ".join(partial))
    if len(groups)>=3:level="Elevated packing evidence"
    elif has_packing_hints:level="Packing-related hints"
    elif evidence:level="Inconclusive"
    else:level="No packing hints detected"
    return dict(status=level,packer_hints=", ".join(sorted(families)),evidence_count=len(evidence),
                support_groups=sorted(groups),entropy_incomplete_sections=partial,normal_import_count=len(normal),
                overall_entropy=overall,high_overall_entropy=high_overall,high_entropy_sections=high_sections,
                embedded_pe_headers=embedded,entropy_threshold=7.2,
                note="Heuristics only. High overall or non-executable entropy, embedded headers and missing section bytes provide context, not proof of packing. Marker names are mutable; absence is not proof of an unpacked file. Evidence groups are not a calibrated probability or malware verdict."),evidence



def imphash_context(r, parser_warnings=()):
    """Assess how much discriminatory evidence the available import hash carries.
    Does not change, suppress, or replace any fingerprint or estimate malware probability.
    """
    f=r["file"];normal=[x for x in r.get("imports",[]) if x.get("kind")=="Normal"]
    unique={(x.get("dll","").casefold(),str(x.get("resolved_name") or x.get("function") or "").casefold()) for x in normal}
    reasons=[]
    def reason(code,detail):reasons.append(dict(code=code,detail=detail))
    kind="native" if f.get("imphash") else "pestudio_clr_candidate" if f.get("pestudio_imphash_candidate") else "unavailable"
    packing=r.get("packing",{})
    if kind=="unavailable":
        reason("no_native_hash",f.get("imphash_status","No valid native IMPHASH"))
        level="unavailable";label="Unavailable"
    elif kind=="pestudio_clr_candidate":
        reason("experimental_clr","The PEStudio-compatible CLR hash uses only the first CLR mapping; it is not native IMPHASH. Reference compatibility does not establish broad compatibility or sample relatedness.")
        level="low";label="Reduced discriminatory value"
    else:
        level="context";label="Context required"
        if len(unique)<=8:
            reason("sparse_imports",f"{len(unique)} unique parsed normal imports ({len(normal)} entries). Small import sets can produce identical IMPHASH values for different files.")
            level="low"
        groups=packing.get("support_groups",[])
        if groups:
            reason("packing_evidence","Potential packing signals: "+", ".join(groups)+". The visible imports may not represent the payload.")
            if ("executable entropy" in groups and len(unique)<=8) or packing.get("status")=="Elevated packing evidence":level="low"
            elif level!="low":level="caution"
        elif packing.get("evidence_count"):
            reason("packing_context","Packing assessment is uncertain or other context is present (entropy, embedded content, section properties or incomplete evidence). Review observations before correlating imports.")
            if level=="context":level="caution"
        ref=next((x for x in r.get("reference_checks",[]) if x.get("check")=="Normal import count"),None)
        if not ref or ref.get("status")!="Match" or any("import" in str(x).lower() for x in parser_warnings):
            reason("parser_coverage","Normal import parsing may be incomplete or reference counts differ. Review parser warnings before correlating hashes.")
            level="low"
        val=r.get("imphash_validation",{})
        if val.get("status")=="MISMATCH":
            reason("engine_disagreement","Independent import engines disagree; the primary hash is not cross-validated.")
            level="low"
        elif val.get("coverage")=="Incomplete or uncertain":
            reason("import_coverage_uncertain","The import directory or complete ordered normalization could not be independently confirmed.")
            level="low"
        elif val.get("status")=="UNAVAILABLE":
            reason("engine_unavailable","Independent IMPHASH verification is unavailable; only the pinned primary result is reported.")
            if level=="context":level="caution"
        if packing.get("entropy_incomplete_sections"):
            reason("partial_entropy","Some section bytes were unavailable or only partially inspected; packing assessment is incomplete.")
            if level=="context":level="caution"
        if level=="low":label="Reduced discriminatory value"
        elif level=="caution":label="Use with caution"
    reason("interpretation","An import hash describes visible import structure, not the full file or confirmed runtime behavior. Use SHA-256 and independent evidence for correlation.")
    return dict(kind=kind,level=level,label=label,normal_import_count=len(normal),unique_normal_imports=len(unique),native_import_libraries=len({x[0] for x in unique}),packing_status=packing.get("status","Unknown"),reasons=reasons,sparse_threshold=8)


def validate_reference_hash(r,expected,kind="native"):
    if not re.fullmatch(r"[0-9a-fA-F]{32}",expected):raise ValueError("Reference hash must contain exactly 32 hexadecimal digits")
    fields={"native":"imphash","clr-candidate":"pestudio_imphash_candidate","pinvoke":"pinvoke_hash"}
    if kind not in fields:raise ValueError("Unknown fingerprint kind")
    actual=r["file"].get(fields[kind],"")
    return dict(kind=kind,expected=expected.lower(),actual=actual,status="match" if actual and actual.lower()==expected.lower() else "mismatch" if actual else "unavailable",note="Comparison with analyst-supplied reference; does not prove universal cross-tool compatibility.")

def fuzzy_fingerprints(data):
    """Optional offline whole-file fuzzy hashes. Missing/unsupported results are explicit."""
    result={}
    for name in ("tlsh","ssdeep"):
        try:
            module=importlib.import_module(name)
            value=module.hash(data)
            if name=="tlsh":
                valid=isinstance(value,str) and bool(re.fullmatch(r"(?:T1)?[a-fA-F0-9]{70}",value))
            else:
                valid=isinstance(value,str) and bool(re.fullmatch(r"[0-9]+:[A-Za-z0-9+/]+:[A-Za-z0-9+/]+",value))
            result[name]=dict(value=value if valid else "",status="Computed" if valid else "Unavailable — input insufficient or no valid digest")
        except (ImportError,OSError):
            result[name]=dict(value="",status="Optional dependency unavailable")
        except Exception:
            result[name]=dict(value="",status="Unavailable — hashing failed")
    return result


def fuzzy_comparison(a,b):
    rows=[]
    for name in ("tlsh","ssdeep"):
        av=a.get("fuzzy_hashes",{}).get(name,{});bv=b.get("fuzzy_hashes",{}).get(name,{})
        x,y=av.get("value",""),bv.get("value","")
        value=None;status="Not comparable: "+av.get("status","Not computed")+" / "+bv.get("status","Not computed")
        if x and y:
            try:
                module=importlib.import_module(name)
                score=module.diff(x,y) if name=="tlsh" else module.compare(x,y)
                if not isinstance(score,int) or score<0 or (name=="ssdeep" and score>100):raise ValueError("Invalid score")
                value=score;status="Compared"
            except Exception:status="Not comparable: comparison failed"
        rows.append(dict(metric="TLSH distance" if name=="tlsh" else "ssdeep score",value=value,status=status,interpretation="Lower distance means closer; not a percentage." if name=="tlsh" else "0–100 matching score; not a probability of family membership."))
    return rows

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

def scan_local_yara(path,data,timeout=10,*,return_digest=False):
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
    return (out,hashlib.sha256(rule_data).hexdigest()) if return_digest else out

def compare_analyses(a,b):
    def keys(r,kind):
        if kind=="Imports":return {f'{x["dll"].casefold()}!{(x.get("resolved_name") or x["function"]).casefold()}' for x in r["imports"]}
        if kind=="P/Invoke":return {f'{x["dll"].casefold()}!{x["function"].casefold()}' for x in r["dotnet_pinvoke"]}
        if kind=="Exports":return {x["name"].casefold() for x in r["exports"] if x["name"]!="(unnamed)"}
        if kind=="Section SHA-256":return {x["sha256"] for x in r["sections"] if x.get("sha256") and x.get("hash_scope")=="Complete"}
        if kind=="Resource SHA-256":return {x["sha256"] for x in r["resources"] if x.get("sha256")}
        if kind=="IOC strings":
            # Paths and URL paths may be case-sensitive; do not collapse distinct strings.
            return {x["type"]+": "+(x["value"].casefold() if x["type"] in ("Domain","IPv4","IPv6","SHA-256 string","SHA-1 string","MD5 string","CVE reference") else x["value"]) for x in r["iocs"]}
        if kind=="Extracted strings":return {x["text"] for x in r["strings"]}
        if kind=="Capabilities":return {x["capability"] for x in r["capabilities"]}
        if kind=="YARA rules":return {x["namespace"]+":"+x["rule"] for x in r["yara_matches"]}
        return set()
    metrics=[]
    for kind in ("Imports","P/Invoke","Exports","Section SHA-256","Resource SHA-256","IOC strings","Extracted strings","Capabilities","YARA rules"):
        x,y=keys(a,kind),keys(b,kind);union=x|y;common=x&y
        comparable=kind!="YARA rules" or (a["yara_status"].startswith("Completed:") and b["yara_status"].startswith("Completed:") and bool(a.get("yara_rule_sha256")) and a.get("yara_rule_sha256")==b.get("yara_rule_sha256"))
        metrics.append(dict(metric=kind,left=len(x),right=len(y),common=len(common) if comparable else None,jaccard_percent=round(100*len(common)/len(union),2) if union and comparable else None,only_left=len(x-y) if comparable else None,only_right=len(y-x) if comparable else None,examples_common=sorted(common)[:12] if comparable else [],examples_left=sorted(x-y)[:12] if comparable else [],examples_right=sorted(y-x)[:12] if comparable else [],comparable=comparable,comparison_note="Same-source rule scan required" if not comparable else "No evidence on either side" if not union else ""))
    af,bf=a["file"],b["file"]
    identical=bool(af["sha256"] and af["sha256"]==bf["sha256"])
    native_match=bool(af["imphash"] and af["imphash"]==bf["imphash"])
    pinvoke_match=bool(af["pinvoke_hash"] and af["pinvoke_hash"]==bf["pinvoke_hash"])
    ca=a.get("imphash_context") or imphash_context(a,a.get("warnings",[]))
    cb=b.get("imphash_context") or imphash_context(b,b.get("warnings",[]))
    notices=[]
    def warn(level,code,detail):notices.append(dict(level=level,code=code,detail=detail))
    if identical:warn("Info","identical_sha256","SHA-256 values agree; the files have the same cryptographic fingerprint. Does not establish maliciousness.")
    if native_match and not identical:
        warn("Review","same_imphash_different_sha256","Same native IMPHASH, different SHA-256. Matching imports are not evidence of identical files or a shared malware family.")
        if any(c["level"] in ("low","caution") for c in (ca,cb)):
            warn("Caution","imphash_low_discrimination","At least one file has sparse imports, packing-related context, or limited parser coverage. Treat the IMPHASH match as a weak pivot and correlate additional evidence.")
    if not identical and pinvoke_match:
        warn("Review","pinvoke_match_different_sha256","Matching CLR P/Invoke fingerprints are separate from native IMPHASH; they do not prove a common payload.")
    for side,c,source in (("Left",ca,a),("Right",cb,b)):
        v=source.get("imphash_validation",{})
        if v.get("status")=="MISMATCH":
            warn("Caution","imphash_engine_disagreement_"+side.lower(),side+": Independent engines disagree on native import evidence. A primary hash match is not verified across engines.")
        elif v.get("status")=="UNAVAILABLE" and c["kind"]=="native":
            warn("Info","imphash_engine_unavailable_"+side.lower(),side+": independent IMPHASH verification unavailable.")

        if c["kind"]=="pestudio_clr_candidate":
            warn("Info","experimental_clr_"+side.lower(),side+": PEStudio-compatible CLR hash (validated scope) is not a native IMPHASH comparison key.")
        if c["packing_status"]!="No packing hints detected" and c["packing_status"]!="Unknown":
            warn("Info","packing_"+side.lower(),side+": "+c["packing_status"]+"; visible imports may not represent the complete payload.")
    if not identical and not native_match and not pinvoke_match:
        warn("Info","no_matching_import_fingerprint","No matching available native or CLR import fingerprint; this does not establish that the samples are unrelated.")
    def digest_state(x,y):return "Unavailable" if not x or not y else "Match" if x==y else "Different"
    def side(r,c):
        f=r["file"]
        return dict(name=f["name"],sha256=f["sha256"],imphash=f["imphash"],pinvoke_hash=f["pinvoke_hash"],architecture=r["header"]["machine"],size=f["size"],entropy=f["entropy"],packing=r.get("packing",{}),imphash_context=c,imphash_validation={**{k:r.get("imphash_validation",{}).get(k) for k in ("status","coverage","ordered_sequence_status","yara","lief","matching_engines","disagreeing_engines","unavailable_engines")}, "primary": {k:r.get("imphash_validation",{}).get("primary",{}).get(k) for k in ("engine","version","value","parsed_count","status")}},section_count=len(r.get("sections",[])),fuzzy_hashes=r.get("fuzzy_hashes",{}))
    from advanced_engine import binary_comparison
    return dict(binary_comparison=binary_comparison(a,b),schema="noctistrace.compare.v1",left=side(a,ca),right=side(b,cb),identical_sha256=identical,native_imphash_match=native_match,pinvoke_hash_match=pinvoke_match,fingerprint_states=dict(sha256=digest_state(af["sha256"],bf["sha256"]),native_imphash=digest_state(af["imphash"],bf["imphash"]),pinvoke_hash=digest_state(af["pinvoke_hash"],bf["pinvoke_hash"])),warnings=notices,metrics=metrics,fuzzy_metrics=fuzzy_comparison(a,b),note="Set and fuzzy similarities over extracted static evidence; not proof of common malware family. Empty sets or differently configured YARA scans are not comparable. No family or maliciousness score is assigned.")
