"""Independent, bounded, read-only PE structure and hunting helpers.

No PE-bear code or assets are used. See docs/advanced-analysis.md for profiles.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from array import array
from pathlib import Path

MAX_RICH_STUB = 1024 * 1024
MAX_RELOCS = 20000
MAX_DISASM_BYTES = 4096
MAX_DIFF_BYTES = 16 * 1024 * 1024
MAX_BATCH_FILES = 1000
MAX_BATCH_ENTRIES = 20000
MAX_FILE = 256 * 1024 * 1024

def hexval(n):
    return f"0x{n:X}"

def row(field, value, note=""):
    return dict(field=field, value=value, note=note)

def pe_offsets(pe):
    p = struct.unpack_from("<I", pe.data, 0x3c)[0]
    op = p + 24
    ds = 112 if pe.is64 else 96
    return p, op, op + ds

def rich_header(pe):
    """Decode a unique structurally valid Microsoft-style DanS/Rich record."""
    p, _, _ = pe_offsets(pe)
    raw = pe.data
    end = min(p, MAX_RICH_STUB)
    candidates = []
    markers = 0
    # The encoded DanS marker and the three copies of the XOR key identify
    # the beginning; search only aligned DWORDs inside the DOS stub.
    pos = raw.find(b"Rich", 64, end)
    while pos != -1:
        markers += 1
        if markers > 64:
            return [], [row("Status", "Unavailable", "Rich marker inspection limit exceeded.")], ""
        if pos % 4 == 0 and pos + 8 <= end:
            key = struct.unpack_from("<I", raw, pos + 4)[0]
            marker = struct.pack("<4I", 0x536e6144 ^ key, key, key, key)
            start = raw.find(marker, 64, pos)
            while start != -1:
                if start % 4 == 0 and pos - start >= 16 and (pos - start - 16) % 8 == 0:
                    candidates.append((start, pos, key))
                    if len(candidates) > 1:
                        return [], [row("Status", "Ambiguous", "Multiple structurally valid Rich candidates.")], ""
                start = raw.find(marker, start + 1, pos)
        pos = raw.find(b"Rich", pos + 4, end)
    if not candidates:
        status = "Unparsed marker" if markers else "Not present" if p <= MAX_RICH_STUB else "Unavailable"
        return [], [row("Status", status, "Bounded DOS stub scan; marker alone is not a valid Rich header.")], ""
    start, stop, key = candidates[0]
    clear = b"".join(struct.pack("<I", x[0] ^ key) for x in struct.iter_unpack("<I", raw[start:stop]))
    entries = []
    count = (len(clear) - 16) // 8
    for compid, uses in list(struct.iter_unpack("<II", clear[16:]))[:4096]:
        entries.append(dict(product_id=compid >> 16, build=compid & 0xffff, count=uses, compid=hexval(compid)))
    digest = hashlib.md5(clear).hexdigest()
    details = [
        row("Status", "Parsed" if count <= 4096 else "Parsed; entry display capped"),
        row("File offset", hexval(start)), row("Encoded size", stop - start),
        row("XOR key", hexval(key), "Recorded key, not a verified Rich checksum."),
        row("Entries", count),
        row("Rich Header MD5", digest, "MD5 of decoded DanS, three zero DWORDs and CompID/count pairs; excludes Rich footer/key."),
        row("Encoded Rich MD5", hashlib.md5(raw[start:stop]).hexdigest(), "Encoded bytes, excluding Rich footer/key."),
        row("Interpretation", "Mutable toolchain metadata", "Product IDs/builds are raw. No guaranteed attribution or PE-bear compatibility."),
    ]
    return entries, details, digest

def pe_checksum(data, off):
    """PE checksum: fold little-endian 16-bit words, omit checksum field, add byte length."""
    total = 0
    # Zero the checksum bytes even for a misaligned optional header.
    view = memoryview(data)
    for start in range(0, len(data), 1024 * 1024):
        part = bytearray(view[start:start + 1024 * 1024])
        lo, hi = max(off, start), min(off + 4, start + len(part))
        if lo < hi:
            part[lo-start:hi-start] = b"\0" * (hi-lo)
        if len(part) % 2:
            part.append(0)
        words = array("H", part)
        if sys.byteorder != "little":
            words.byteswap()
        total += sum(words)
        total = (total & 0xffff) + (total >> 16)
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (total + len(data)) & 0xffffffff

def authentihash(pe):
    """Conventional Authenticode image SHA-256; refuse ambiguous file layouts.

    For contiguous raw sections, a terminal certificate table, and well-formed
    headers, the ordered section/extra-data algorithm reduces to these ranges.
    """
    p, op, dirs = pe_offsets(pe)
    data = pe.data
    header_end = pe.header_size
    table_end = op + struct.unpack_from("<H", data, p + 20)[0] + 40 * len(pe.sections)
    check = op + 64
    if not (table_end <= header_end <= len(data) and check + 4 <= header_end):
        return "", "Unavailable: invalid header extent."
    if len(pe.dirs) < 5:
        # No declared certificate directory. Do not infer the location of
        # a physically present but undeclared entry.
        return "", "Unavailable: certificate directory entry not declared."
    security = dirs + 4 * 8
    if security + 8 > header_end:
        return "", "Unavailable: truncated certificate directory entry."
    cert, size = pe.directory(4)
    if bool(cert) != bool(size):
        return "", "Unavailable: inconsistent certificate directory."
    end = len(data)
    if cert:
        if cert % 8 or size % 8 or cert + size != end or cert < header_end:
            return "", "Unavailable: nonterminal, unaligned or invalid certificate table."
        # A structurally valid certificate table (trust is not verified).
        at = cert
        records = 0
        while at < end:
            if at + 8 > end or records >= 4096:
                return "", "Unavailable: incomplete certificate record coverage."
            length = struct.unpack_from("<I", data, at)[0]
            if length < 8 or at + ((length + 7) & ~7) > end:
                return "", "Unavailable: malformed certificate record."
            at += (length + 7) & ~7
            records += 1
        end = cert
    cursor = header_end
    raw_sections = sorted((s["raw_offset"], s["raw_size"]) for s in pe.sections if s["raw_size"])
    for off, size in raw_sections:
        if off != cursor or off + size > end:
            return "", "Unavailable: raw sections overlap, contain gaps, or exceed image extent."
        cursor = off + size
    h = hashlib.sha256()
    view = memoryview(data)
    for a, b in ((0, check), (check + 4, security), (security + 8, end)):
        h.update(view[a:b])
    return h.hexdigest(), "Calculated (conventional contiguous PE layout; certificate trust not verified)"

def integrity(pe):
    _, op, _ = pe_offsets(pe)
    declared = struct.unpack_from("<I", pe.data, op + 64)[0]
    computed = pe_checksum(pe.data, op + 64)
    status = "Not set" if not declared else "Match" if declared == computed else "Mismatch"
    auth, auth_status = authentihash(pe)
    return [
        row("Declared PE checksum", hexval(declared)),
        row("Computed PE checksum", hexval(computed)),
        row("Checksum status", status, "A missing or differing checksum is not a malware verdict."),
        row("Authentihash (SHA-256)", auth or "N/A", auth_status),
        row("Signature trust", "Not verified", "Authentihash is not signature-chain verification."),
    ], auth, auth_status, status

def address_candidates(header, sections, file_size, kind, value):
    """Return all raw-backed mappings; never silently resolve overlaps."""
    if not isinstance(value, int) or value < 0 or value >= (1 << 64):
        raise ValueError("Address must be an unsigned 64-bit integer.")
    base = int(header["image_base"], 16)
    hsize = min(int(header["size_of_headers"]), file_size)
    if kind == "VA":
        if value < base:
            return dict(status="VA below image base", mappings=[])
        value -= base
        kind = "RVA"
    if kind not in ("RVA", "Offset"):
        raise ValueError("Choose RVA, VA or Offset.")
    out = []
    tails = []
    def add(rva, offset, region, remaining, permissions):
        out.append(dict(rva=rva, va=base+rva, offset=offset, region=region,
                        remaining=remaining, permissions=permissions))
    if value < hsize:
        add(value, value, "Headers", hsize-value, "---")
    for s in sections:
        raw, rva = s["raw_offset"], s["rva"]
        actual = max(0, min(s["raw_size"], file_size-raw))
        delta = value - (raw if kind == "Offset" else rva)
        if 0 <= delta < actual:
            add(rva+delta, raw+delta, s["name"], actual-delta, s["permissions"])
        elif kind == "RVA" and 0 <= delta < max(s["virtual_size"], s["raw_size"]):
            tails.append(s["name"])
    if len(out) > 1 or (out and tails):
        return dict(status="Ambiguous overlapping mappings", mappings=out)
    if out:
        return dict(status="Mapped", mappings=out)
    if kind == "Offset" and value < file_size:
        return dict(status="Raw file data without a mapped RVA", mappings=[
            dict(offset=value, va=None, rva=None, region="Unmapped file bytes",
                 remaining=file_size-value, permissions="---")])
    return dict(status="Virtual-only or truncated region" if tails else "Unmapped address", mappings=[])

def address(pe, kind, value):
    return address_candidates(pe.header, pe.sections, pe.n, kind, value)

def unique_mapping(pe, rva, size):
    m = address(pe, "RVA", rva)
    if m["status"] != "Mapped" or m["mappings"][0]["remaining"] < size:
        raise ValueError("Unmapped, ambiguous or truncated raw structure.")
    return m["mappings"][0]["offset"]

def load_config(pe):
    rva, size = pe.directory(10)
    if not rva and not size:
        return [row("Status", "Not present")], {}
    try:
        if size < 4:
            raise ValueError("Directory is too small.")
        off = unique_mapping(pe, rva, 4)
        declared = struct.unpack_from("<I", pe.data, off)[0]
        if declared < 4:
            raise ValueError("Invalid LoadConfig Size.")
        # Require whole declared region to be raw-backed for a complete parse.
        available = min(size, declared, address(pe, "RVA", rva)["mappings"][0]["remaining"])
        if available < 4:
            raise ValueError("Truncated LoadConfig.")
        fields = {
            "Size": (0,"I"), "TimeDateStamp": (4,"I"), "MajorVersion": (8,"H"),
            "MinorVersion": (10,"H"), "GlobalFlagsClear": (12,"I"), "GlobalFlagsSet": (16,"I"),
        }
        if pe.is64:
            fields.update(SecurityCookie=(88,"Q"), SEHandlerTable=(96,"Q"), SEHandlerCount=(104,"Q"),
                          GuardCFCheckFunctionPointer=(112,"Q"), GuardCFDispatchFunctionPointer=(120,"Q"),
                          GuardCFFunctionTable=(128,"Q"), GuardCFFunctionCount=(136,"Q"), GuardFlags=(144,"I"))
        else:
            fields.update(SecurityCookie=(60,"I"), SEHandlerTable=(64,"I"), SEHandlerCount=(68,"I"),
                          GuardCFCheckFunctionPointer=(72,"I"), GuardCFDispatchFunctionPointer=(76,"I"),
                          GuardCFFunctionTable=(80,"I"), GuardCFFunctionCount=(84,"I"), GuardFlags=(88,"I"))
        vals = {name: struct.unpack_from("<"+fmt, pe.data, off+pos)[0]
                for name,(pos,fmt) in fields.items() if pos+struct.calcsize("<"+fmt) <= available}
        rows = [row("Status", "Parsed selected fields" if available == declared else "Partial",
                    f"Declared size {declared}; directory size {size}; accessible {available} bytes."),
                row("RVA", hexval(rva)), row("File offset", hexval(off))]
        rows.extend(row(k, v if "Count" in k or "Version" in k or k=="Size" else hexval(v),
                        "Raw declared value; not runtime validation.") for k,v in vals.items())
        if "GuardFlags" in vals:
            for bit, label in ((0x100,"CF instrumented"),(0x200,"CFW instrumented"),(0x400,"CF function table present"),
                               (0x800,"Security cookie unused"),(0x10000,"CF long-jump table present"),
                               (0x400000,"EH continuation table present"),(0x800000,"XFG enabled")):
                rows.append(row(label, "Flagged" if vals["GuardFlags"] & bit else "Not flagged"))
        return rows, vals
    except (ValueError, struct.error) as exc:
        return [row("Status", "Unavailable", str(exc))], {}

def mitigations(pe, config):
    out = [row(k, "Flagged" if v else "Not flagged", "Optional-header flags, not effective runtime state.")
           for k,v in pe.header["protections"].items()]
    for name, key in (("Security Cookie", "SecurityCookie"), ("CFG function table", "GuardCFFunctionTable")):
        val = config.get(key)
        state = "Unavailable" if val is None else "Declared nonzero" if val else "Not declared"
        out.append(row(name, state, "Pointer declaration only; target contents not validated."))
    seh = config.get("SEHandlerTable"), config.get("SEHandlerCount")
    out.append(row("SafeSEH", "Not applicable to this architecture" if pe.header["machine"] != "x86" else
                   "Unavailable" if None in seh else "Table and count declared" if all(seh) else "Not declared",
                   "A PE32 x86 exception-handler table declaration is not proof of enforcement."))
    return out

def relocations(pe):
    rva, size = pe.directory(5)
    rows = []
    summary = [row("Status", "Not present")]
    if not (rva or size):
        return rows, summary
    types = {0:"ABSOLUTE (padding)",1:"HIGH",2:"LOW",3:"HIGHLOW",4:"HIGHADJ",10:"DIR64"}
    at = 0
    blocks = 0
    entries = 0
    issue = ""
    try:
        if not rva or size < 8:
            raise ValueError("Invalid relocation directory.")
        while at < size:
            if blocks >= 4096 or entries >= MAX_RELOCS:
                issue = "Inspection limit reached."
                break
            if size-at < 8:
                raise ValueError("Truncated block header.")
            off = unique_mapping(pe, rva+at, 8)
            page, length = struct.unpack_from("<II", pe.data, off)
            if length < 8 or length % 2 or length > size-at:
                raise ValueError("Invalid relocation block size.")
            unique_mapping(pe, rva+at, length)
            blocks += 1
            if page % 4096:
                issue = "Non-page-aligned block RVA."
            i = 8
            while i < length and entries < MAX_RELOCS:
                word = struct.unpack_from("<H", pe.data, off+i)[0]
                kind, delta = word >> 12, word & 0xfff
                target = page+delta
                name = types.get(kind, f"Type {kind} (architecture-specific)")
                extra = ""
                if kind == 4:
                    # HIGHADJ pair semantics are x86-specific. Do not assume
                    # them for ARM/RISC-V architecture-specific relocations.
                    if pe.header["machine"] == "x86":
                        if i+4 > length:
                            raise ValueError("Missing HIGHADJ adjustment word.")
                        extra = hexval(struct.unpack_from("<H", pe.data, off+i+2)[0])
                        i += 2
                    else:
                        name = "Type 4 (architecture-specific)"
                m = address(pe, "RVA", target) if kind else {"status":"Padding","mappings":[]}
                target_off = m["mappings"][0]["offset"] if m["status"]=="Mapped" else None
                rows.append(dict(block_rva=page,target_rva=target,type=name,offset=target_off,
                                 status=m["status"],adjustment=extra))
                entries += 1
                i += 2
            if i < length:
                issue = "Inspection limit reached."
                break
            at += length
    except (ValueError, struct.error) as exc:
        issue = str(exc)
    summary = [row("Status", "Partial" if issue else "Parsed", issue), row("Blocks inspected", blocks),
               row("Entries displayed", entries, "Includes ABSOLUTE padding entries; no relocation applied."),
               row("Directory size", size)]
    return rows, summary

def disassemble_bytes(raw, header, sections, kind="RVA", value=None, size=256):
    if not 1 <= size <= MAX_DISASM_BYTES:
        raise ValueError(f"Disassembly byte limit is 1–{MAX_DISASM_BYTES}.")
    if value is None:
        value = int(header["entry_point_rva"],16)
        if not value:
            return [], "Not applicable: zero entry point."
    m = address_candidates(header, sections, len(raw), kind, value)
    if m["status"] != "Mapped":
        return [], m["status"]
    a = m["mappings"][0]
    if "X" not in a["permissions"]:
        return [], "Selected bytes are outside a declared executable section."
    machine = header["machine"]
    code = bytes(raw[a["offset"]:a["offset"]+min(size,a["remaining"])])
    rows = []
    # Capstone is an optional trusted, installed dependency. Native code is
    # used only on a bounded byte slice; the analyzed file is never executed.
    try:
        import capstone as cs
        modes = {"x86": (cs.CS_ARCH_X86,cs.CS_MODE_32), "x86-64":(cs.CS_ARCH_X86,cs.CS_MODE_64)}
        if machine in modes:
            dis = cs.Cs(*modes[machine])
            dis.skipdata = True
            for ins in dis.disasm(code,a["va"]):
                delta = ins.address-a["va"]
                rows.append(dict(va=ins.address,rva=a["rva"]+delta,offset=a["offset"]+delta,
                                 bytes=bytes(ins.bytes).hex(" "),mnemonic=ins.mnemonic,operands=ins.op_str))
            if rows:
                return rows, f"Capstone {cs.__version__}; linear static x86/x64 decoding; not a control-flow analysis."
    except Exception:
        # Optional decoder failures must not prevent core analysis.
        pass
    if machine not in ("x86", "x86-64"):
        return [], "Unsupported architecture for this preview (x86/x64 only)."
    # GNU binutils fallback, on a temporary raw byte slice, with no shell.
    tool = shutil.which("objdump")
    if not tool:
        return [], "Unavailable: install Capstone or GNU binutils (objdump)."
    try:
        with tempfile.TemporaryDirectory(prefix="noctistrace-disasm-") as temp:
            path = Path(temp)/"bytes.bin"
            path.write_bytes(code)
            cmd = [tool,"-D","-z","-b","binary","-m","i386:x86-64" if machine=="x86-64" else "i386",
                   "-M","intel","--insn-width=16",f"--adjust-vma={a['va']}",str(path)]
            p = subprocess.run(cmd, capture_output=True, timeout=5, check=False, text=True,
                               encoding="utf-8", errors="replace", env={**os.environ,"LC_ALL":"C"})
            if p.returncode:
                return [], "GNU objdump could not decode the selected architecture."
            for line in p.stdout.splitlines():
                match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}(?:\s+|$))+)(.*)$",line,re.I)
                if not match:
                    continue
                v = int(match[1],16)
                delta = v-a["va"]
                b = bytes.fromhex(match[2])
                if not 0 <= delta < len(code) or code[delta:delta+len(b)] != b:
                    continue
                words = match[3].strip().split(None,1)
                rows.append(dict(va=v,rva=a["rva"]+delta,offset=a["offset"]+delta,bytes=b.hex(" "),
                                 mnemonic=words[0] if words else "",operands=words[1] if len(words)>1 else ""))
        return rows, "GNU objdump; linear static x86/x64 decoding; not a control-flow analysis."
    except (OSError,subprocess.TimeoutExpired,ValueError):
        return [], "GNU objdump unavailable or timed out."

def compiler_evidence(r):
    header = r["header"]
    out = [row("PE linker version",header["linker_version"],"Header declaration; may be forged.")]
    rich = r["rich_entries"]
    if rich:
        out.append(row("Microsoft-style Rich records",len(rich),"Raw product IDs/build numbers; compiler not conclusively identified."))
    if r["dotnet"]["present"]:
        out.append(row("CLR metadata",r["dotnet"].get("metadata_version","Unknown"),"Managed runtime metadata; not a compiler identity."))
    for item in r.get("debug",[])[:32]:
        if item.get("detail"):
            out.append(row("Debug metadata",item["detail"],"Build-path evidence; may be stale or forged."))
    for s in r.get("sections",[]):
        if s["name"].startswith((".go",".rust",".gcc")):
            out.append(row("Section-name toolchain hint",s["name"],"Heuristic only."))
    return out

def attack_mapping(r):
    """Expose existing evidence-to-technique mappings, not observed actions."""
    rows = []
    for c in r["capabilities"]:
        for technique in sorted(set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b",c.get("technique","")))):
            rows.append(dict(technique=technique,source=c["capability"],confidence=c["confidence"],
                             evidence=c["evidence"],interpretation=c["interpretation"]+" Candidate only; no behavior observed."))
    return rows

def inspect_advanced(pe,r):
    r["rich_entries"],r["rich_header"],rich = rich_header(pe)
    r["integrity"],auth,astatus,check = integrity(pe)
    r["file"].update(rich_header_md5=rich,authentihash_sha256=auth,authentihash_status=astatus,pe_checksum_status=check)
    r["load_config"],config = load_config(pe)
    r["mitigations"] = mitigations(pe,config)
    r["relocations"],r["relocation_summary"] = relocations(pe)
    r["compiler_evidence"] = compiler_evidence(r)
    r["attack_mapping"] = attack_mapping(r)
    r["disassembly"],r["disassembly_status"] = disassemble_bytes(pe.data,pe.header,pe.sections)
    r["header"]["truncation_status"] = ("Section extends past EOF" if any(s["raw_size"] and s["raw_offset"]+s["raw_size"]>pe.n for s in pe.sections)
                                        else "No section truncation detected")

def verified_sample(r):
    """Return a snapshot only if it matches the original analysis digest."""
    p = Path(r["file"]["path"])
    if not p.is_file() or p.stat().st_size > MAX_FILE:
        raise ValueError("Input is missing or exceeds the file limit; reanalyze first.")
    with p.open("rb") as f:
        data = f.read(MAX_FILE+1)
    if len(data)>MAX_FILE or hashlib.sha256(data).hexdigest()!=r["file"]["sha256"]:
        raise ValueError("Input changed since analysis; reanalyze before inspecting bytes.")
    return data

def find_bytes(data, query, mode="Hex", start=0):
    if mode == "Hex":
        needle = bytes.fromhex(query)
    elif mode == "ASCII":
        needle = query.encode("ascii")
    else:
        raise ValueError("Choose Hex or ASCII search.")
    if not 1 <= len(needle) <= 1024:
        raise ValueError("Enter between 1 and 1024 search bytes.")
    if not 0 <= start <= len(data):
        raise ValueError("Invalid start offset.")
    return data.find(needle,start)

def binary_comparison(a,b):
    headers=[]
    for key in ("format","machine","entry_point_rva","image_base","size_of_image","size_of_headers","checksum",
                "section_alignment","file_alignment","dll_characteristics","linker_version"):
        x,y=a["header"].get(key),b["header"].get(key)
        headers.append(dict(field=key,left=x,right=y,status="Same" if x==y else "Different"))
    def section_keys(r):
        counts={}
        out={}
        for s in r["sections"]:
            name=s["name"]
            counts[name]=counts.get(name,0)+1
            out[(name,counts[name])]=s
        return out
    aa,bb=section_keys(a),section_keys(b)
    sections=[]
    for key in dict.fromkeys([*aa,*bb]):
        x,y=aa.get(key),bb.get(key)
        fields=("raw_offset","raw_size","rva","virtual_size","permissions","entropy","sha256")
        comparable=bool(x and y and x.get("hash_scope")==y.get("hash_scope")=="Complete" and x.get("sha256") and y.get("sha256"))
        sections.append(dict(section=key[0],occurrence=key[1],left={k:x[k] for k in fields} if x else None,
                             right={k:y[k] for k in fields} if y else None,
                             status=("Same bytes" if x["sha256"]==y["sha256"] else "Different bytes") if comparable else
                             "Only left" if x and not y else "Only right" if y and not x else "Hash unavailable"))
    diff=dict(status="Unavailable",scope="Absolute file offsets, not sequence alignment",blocks=[])
    try:
        x,y=verified_sample(a),verified_sample(b)
        shared=min(len(x),len(y))
        checked=min(shared,MAX_DIFF_BYTES)
        different=0
        blocks=[]
        total_blocks=0
        for o in range(0,checked,65536):
            left,right=x[o:min(o+65536,checked)],y[o:min(o+65536,checked)]
            if left!=right:
                count=sum(u!=v for u,v in zip(left,right))
                different+=count
                total_blocks+=1
                if len(blocks)<128:
                    blocks.append(dict(offset=o,size=len(left),different=count))
        diff.update(status="Complete shared range" if checked==shared else "Partial: first 16 MiB of shared range",
                    checked_bytes=checked,shared_bytes=shared,different_bytes=different,
                    left_extra=max(0,len(x)-len(y)),right_extra=max(0,len(y)-len(x)),
                    total_different_blocks=total_blocks,blocks=blocks)
    except (OSError,ValueError,KeyError) as exc:
        diff["status"]="Unavailable: "+str(exc)
    fingerprints=[]
    for key,label in (("rich_header_md5","Rich Header MD5 (decoded profile)"),("authentihash_sha256","Authentihash SHA-256")):
        x,y=a["file"].get(key),b["file"].get(key)
        fingerprints.append(dict(field=label,left=x or "N/A",right=y or "N/A",
                                 status="Unavailable" if not x or not y else "Match" if x==y else "Different"))
    return dict(headers=headers,sections=sections,byte_diff=diff,fingerprints=fingerprints)

def binary_comparison_text(data):
    if not data:
        return "No byte/structure comparison available."
    d=data["byte_diff"]
    lines=["FILE OFFSET COMPARISON",d["status"],d["scope"]]
    if "checked_bytes" in d:
        lines.append(f"Compared {d['checked_bytes']:,}/{d['shared_bytes']:,} shared bytes; {d['different_bytes']:,} differing bytes; extra left/right {d['left_extra']:,}/{d['right_extra']:,}.")
    lines+=["", "ADDITIONAL FINGERPRINTS"]+[f"{r['field']}: {r['left']} → {r['right']} ({r['status']})" for r in data.get("fingerprints",[])]
    lines+=["", "HEADERS"]+[f"{r['field']}: {r['left']} → {r['right']} ({r['status']})" for r in data["headers"]]
    lines+=["","SECTIONS (matched by name and occurrence)"]
    for r in data["sections"]:
        lines.append(f"{r['section']} #{r['occurrence']}: {r['status']}")
        for side in ("left","right"):
            x=r[side]
            if x:
                lines.append(f"  {side}: RVA {hexval(x['rva'])}, raw {hexval(x['raw_offset'])}, size {x['raw_size']}, {x['permissions']}, SHA-256 {x['sha256'] or 'N/A'}")
    lines+=["","DIFFERING 64 KiB BLOCKS (up to 128 shown)"]+[f"{hexval(b['offset'])}: {b['different']:,}/{b['size']:,} bytes differ" for b in d["blocks"]]
    return "\n".join(lines)

def batch_scan(directory, analyzer, minimum=5, yara=None, recursive=False, excluded=(), progress=None, cancelled=None):
    """Scan regular MZ candidates; bound files and directory entries, never follow symlinks."""
    base=Path(directory).resolve()
    if not base.is_dir():
        raise ValueError("Select a directory.")
    excluded={Path(p).resolve() for p in excluded if p and p!="-"}
    rows=[]
    visited=0
    non_pe=0
    limited=False
    stack=[base]
    while stack and not limited and not (cancelled and cancelled()):
        folder=stack.pop()
        try:
            with os.scandir(folder) as it:
                for ent in it:
                    visited+=1
                    if visited>MAX_BATCH_ENTRIES or len(rows)>=MAX_BATCH_FILES or (cancelled and cancelled()):
                        limited=True
                        break
                    try:
                        if ent.is_symlink():
                            continue
                        if ent.is_dir(follow_symlinks=False):
                            if recursive:
                                stack.append(Path(ent.path))
                            continue
                        if not ent.is_file(follow_symlinks=False):
                            continue
                        p=Path(ent.path)
                        if p.resolve() in excluded:
                            continue
                        with p.open("rb") as f:
                            if f.read(2)!=b"MZ":
                                non_pe+=1
                                continue
                        r=analyzer(p,minimum,yara)
                        h=r["file"]
                        item=dict(path=str(p),status="Analyzed",sha256=h["sha256"],
                                  imphash=h["imphash"],imphash_validation=r["imphash_validation"]["status"],
                                  rich_header_md5=h.get("rich_header_md5",""),authentihash_sha256=h.get("authentihash_sha256",""),
                                  packing=r["packing"]["status"],entropy=h["entropy"],iocs=len(r["iocs"]),
                                  indicators=len(r["indicators"]),attack_candidates=len(r.get("attack_mapping",[])),
                                  yara_status=r["yara_status"],error="")
                    except (OSError, ValueError) as exc:
                        item=dict(path=ent.path,status="Error",error=str(exc)[:400])
                    rows.append(item)
                    if progress:
                        progress(len(rows))
        except OSError as exc:
            rows.append(dict(path=str(folder),status="Directory error",error=str(exc)[:400]))
    return dict(schema="noctistrace.batch.v1",directory=str(base),recursive=recursive,
                inspected_entries=min(visited,MAX_BATCH_ENTRIES),non_pe_skipped=non_pe,limit_reached=limited,cancelled=bool(cancelled and cancelled()),
                results=rows,note="Static PE candidates only; symlinks skipped. Counts are not malware verdicts.")

def ioc_export(r):
    return dict(schema="noctistrace.iocs.v1",sample_sha256=r["file"]["sha256"],
                sample_name=r["file"]["name"],note="Unverified candidate indicators; review before blocking.",
                indicators=r["iocs"])
