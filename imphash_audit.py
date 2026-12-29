"""Traceable, offline normal-import hashing with independent optional YARA and LIEF checks.

The primary digest is the exact bundled pefile result. Never replace it with a
heuristic, alternate ordinal profile or independent digest on disagreement.
"""
from __future__ import annotations
import hashlib
import importlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import re
import pefile
from ordlookup import ordLookup


PROFILE = "pefile/" + pefile.__version__ + "/normal-imports"
EMPTY_MD5 = hashlib.md5(b"").hexdigest()
MAX_AUDIT_IMPORTS = 30000
MAX_AUDIT_CHARS = 4 * 1024 * 1024
YARA_SOURCE = '''
import "pe"
import "console"
rule NoctisTraceInternalImportFingerprint {
    condition:
        pe.is_pe and
        console.log("NC_COUNT:", pe.number_of_imported_functions) and
        (pe.number_of_imported_functions == 0 or console.log("NC_HASH:", pe.imphash()))
}
'''


def md5_text(value):
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


def normalize(dll, name):
    library = text(dll).lower()
    parts = library.rsplit(".", 1)
    if len(parts) == 2 and parts[1] in ("dll", "ocx", "sys"):
        library = parts[0]
    return library + "." + text(name).lower()


def valid_hash(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-fA-F]{32}", value)) and value.lower() != EMPTY_MD5


def inspect_native(data):
    """Collect exact digest and ordered input from the same pinned PE parser."""
    info = dict(value="", status="No normal import table", engine="pefile", version=pefile.__version__,
                profile=PROFILE, normalized_input=None, normalized_count=0, parsed_count=0,
                rows=[], warnings=[], sequence_status="Unavailable", import_directory_present=False,
                ordinal_count=0, unresolved_ordinals=0, ordinal_alternate=None)
    ref = None
    try:
        ref = pefile.PE(data=data, fast_load=True)
        i = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
        dirs = ref.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(dirs) <= i:
            return info
        rva, size = dirs[i].VirtualAddress, dirs[i].Size
        info["import_directory_present"] = bool(rva or size)
        if not rva and not size:
            return info
        if not rva or not size:
            info["warnings"].append("Normal import directory has an inconsistent RVA or size.")
        if not rva:
            info["status"] = "Import directory inconsistent or unreadable"
            return info
        ref.parse_data_directories(directories=[i])
        for w in ref.get_warnings():
            if re.search(r"import|thunk|ordinal|\bIAT\b", str(w), re.I):
                info["warnings"].append(str(w)[:300])
        entries = getattr(ref, "DIRECTORY_ENTRY_IMPORT", ()) or ()
        total = sum(len(e.imports) for e in entries)
        info["parsed_count"] = total
        if not total:
            info["status"] = "Import table empty or unreadable"
            return info
        # Bound both the digest calculation and the exported input on hostile structures.
        if total > MAX_AUDIT_IMPORTS:
            info["status"] = "Unavailable: parsed import count exceeds audit limit"
            info["warnings"].append("Normal import audit capped; no partial hash published.")
            return info
        parts = []
        alternate_parts = []
        chars = 0
        alternate_changed = False
        for entry in entries:
            dll = text(entry.dll)
            for imp in entry.imports:
                # This uses the exact pinned pefile normalization, including its ordinal map.
                ordinal = imp.ordinal if getattr(imp,"import_by_ordinal",False) else None
                name = imp.name
                resolution = "Name"
                alt = None
                if ordinal is not None:
                    info["ordinal_count"] += 1
                    if not name:name = ordLookup(entry.dll.lower(), ordinal, make_name=True)
                    if not name:
                        raise ValueError("Ordinal lookup failed")
                    fallback = f"ord{ordinal}"
                    resolution = "Ordinal fallback" if text(name) == fallback else "Ordinal table"
                    if resolution == "Ordinal fallback":
                        info["unresolved_ordinals"] += 1
                    # Documented historic WSOCK32 vs WS2_32 normalization difference.
                    # This is a diagnostic candidate using the bundled map, not a claim
                    # of full historical/YARA compatibility.
                    if dll.lower() == "wsock32.dll":
                        alt = ordLookup(b"ws2_32.dll", ordinal, make_name=True)
                if not name:
                    info["warnings"].append("A parsed normal import has no name or usable ordinal.")
                    continue
                pair = normalize(dll, name)
                alternate = normalize(dll, alt) if alt else pair
                chars += len(pair.encode("utf-8")) + 1
                if chars > MAX_AUDIT_CHARS:
                    info["status"] = "Unavailable: normalized input exceeds audit limit"
                    info["warnings"].append("Normalized import audit capped; no partial hash published.")
                    info["rows"] = []
                    return info
                parts.append(pair)
                alternate_parts.append(alternate)
                alternate_changed |= alternate != pair
                info["rows"].append(dict(index=len(parts), dll=dll, symbol=text(name),
                    ordinal=ordinal, resolution=resolution, normalized=pair,
                    alternate_normalized=alternate if alternate != pair else None))
        if not parts:
            info["status"] = "No valid import hash"
            return info
        canonical = ",".join(parts)
        digest = ref.get_imphash()
        info["normalized_count"] = len(parts)
        if valid_hash(digest):
            info["value"] = digest.lower()
            info["status"] = "Calculated with pefile " + pefile.__version__
        else:
            info["status"] = "No valid import hash"
        if valid_hash(digest) and md5_text(canonical) == digest.lower():
            info["normalized_input"] = canonical
            info["sequence_status"] = "Reproduced"
        else:
            info["sequence_status"] = "Mismatch — sequence does not reproduce pefile digest"
            info["warnings"].append("The exported normalization did not reproduce the pinned engine result.")
        if alternate_changed:
            info["ordinal_alternate"] = dict(profile="Diagnostic WSOCK32 via bundled WS2_32 ordinals",
                value=md5_text(",".join(alternate_parts)), normalized_input=",".join(alternate_parts),
                note="Alternate mapping only; not the primary hash and not a verified historical profile.")
        return info
    except Exception as exc:
        info["status"] = "Unavailable: " + str(exc)[:240]
        info["warnings"].append("Pinned pefile import inspection failed.")
        return info
    finally:
        if ref is not None:
            ref.close()


def yara_native(data):
    """Read the independently computed hash from YARA's documented console callback."""
    info = dict(engine="YARA pe.imphash()", version=None, value="", parsed_count=None,
                status="Unavailable", detail="Optional yara-python dependency unavailable")
    try:
        yara = importlib.import_module("yara")
    except (ImportError, OSError):
        return info
    info["version"] = str(getattr(yara, "__version__", "Unknown"))
    messages = []
    def console(message):
        if isinstance(message, str) and len(messages) < 8:
            messages.append(message)
    try:
        rules = yara.compile(source=YARA_SOURCE, includes=False)
        matches = rules.match(data=data, timeout=10, console_callback=console)
        counts = [int(m.group(1)) for message in messages if (m := re.fullmatch(r"NC_COUNT:\s*([0-9]{1,10})", message))]
        hashes = [m.group(1).lower() for message in messages if (m := re.fullmatch(r"NC_HASH:\s*([0-9a-fA-F]{32})", message))]
        if len(counts) != 1 or not matches:
            info["detail"] = "YARA did not return a complete import observation"
            return info
        info["parsed_count"] = counts[0]
        if counts[0] == 0:
            info["status"] = "No normal imports"
            info["detail"] = "YARA parsed zero normal imported functions; no empty MD5 is published."
            return info
        if len(hashes) != 1 or not valid_hash(hashes[0]):
            info["detail"] = "YARA did not return a valid nonempty import hash"
            return info
        info.update(value=hashes[0], status="Computed", detail="Independent YARA PE module result")
    except Exception as exc:
        info["detail"] = "YARA validation unavailable: " + str(exc)[:250]
    return info


def lief_native(data):
    """Run native LIEF in a separate Python process with a bounded timeout."""
    info = dict(engine="LIEF PEFILE", version=None, value="", parsed_count=None,
                status="Unavailable", detail="Optional LIEF dependency unavailable (./enable-lief.sh)")
    try:
        if importlib.util.find_spec("lief") is None:
            return info
        worker = Path(__file__).resolve().with_name("lief_worker.py")
        process = subprocess.run(
            [sys.executable, "-I", "-B", str(worker)],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=20, check=False)
        if process.returncode:
            info["detail"] = f"LIEF worker exited with status {process.returncode}"
            return info
        observation = json.loads(process.stdout)
        if not isinstance(observation, dict) or not info.keys() <= observation.keys():
            info["detail"] = "Invalid LIEF worker response"
            return info
        if observation["status"] == "Computed" and not valid_hash(observation["value"]):
            info["detail"] = "Invalid LIEF digest"
            return info
        return observation
    except subprocess.TimeoutExpired:
        info["detail"] = "LIEF validation timed out after 20 seconds"
    except Exception as exc:
        info["detail"] = "LIEF validation unavailable: " + str(exc)[:250]
    return info


def internal_sequence(imports):
    """Compare ordered normalized names, not just counts, with the separate PE parser."""
    parts = []
    for row in imports:
        if row.get("kind") != "Normal":
            continue
        dll = row["dll"]
        ordinal = row.get("ordinal")
        if isinstance(ordinal, int):
            symbol = ordLookup(dll.encode("utf-8"), ordinal, make_name=True)
        else:
            symbol = row["function"]
        parts.append(normalize(dll, symbol))
    return parts


def cross_validate(data, native, imports, parser_warnings=(), yara_observation=None,
                   lief_observation=None):
    yara = dict(yara_native(data) if yara_observation is None else yara_observation)
    lief = dict(lief_native(data) if lief_observation is None else lief_observation)
    seq = native.get("normalized_input")
    try:
        actual = internal_sequence(imports)
        internal_count = len(actual)
        seq_match = seq is not None and ",".join(actual) == seq
    except (ValueError, UnicodeError, AttributeError, TypeError):
        internal_count = sum(row.get("kind") == "Normal" for row in imports)
        seq_match = False
    reasons = list(native.get("warnings", []))
    for warning in parser_warnings:
        if re.search(r"^(?:Normal imports:|Imports:|Import results capped|Truncated thunk|Invalid import)", str(warning), re.I):
            reasons.append(str(warning))

    value = native.get("value", "")
    directory = native["import_directory_present"]
    matching = ["pefile"] if value else []
    disagreeing = []
    unavailable = []
    for name, observation in (("YARA", yara), ("LIEF", lief)):
        digest = observation.get("value", "")
        count = observation.get("parsed_count")
        state = observation.get("status")
        if state == "Computed" and valid_hash(digest):
            agrees = value == digest and count == native["parsed_count"]
            observation["comparison"] = "MATCH" if agrees else "MISMATCH"
        elif state == "No normal imports" and count == 0:
            observation["comparison"] = "MISMATCH" if value or internal_count or native["parsed_count"] else "NOT_APPLICABLE"
        else:
            observation["comparison"] = "UNAVAILABLE"
        comparison = observation["comparison"]
        if comparison == "MATCH":
            matching.append(name)
            if count != internal_count:
                reasons.append(name + " and the internal parser report different normal-import counts.")
        elif comparison == "MISMATCH":
            disagreeing.append(name)
            reasons.append(name + " disagrees with primary/native import evidence (digest or count); no automatic fallback.")
        elif comparison == "UNAVAILABLE":
            unavailable.append(name)

    if disagreeing:
        status = "MISMATCH"
    elif not directory and not value and internal_count == 0 and not native["parsed_count"] and not reasons and all(
            x.get("parsed_count") in (None, 0) for x in (yara, lief)):
        status = "NOT_APPLICABLE"
    elif value and len(matching) >= 2:
        status = "MATCH"
    else:
        status = "UNAVAILABLE"
    if directory and not seq_match:
        reasons.append("The internal ordered import sequence could not be matched to the primary normalization.")
    if status == "NOT_APPLICABLE":
        coverage = "No normal import directory"
    elif value and seq_match and not reasons and status != "MISMATCH":
        coverage = "Parsed sequence agrees"
    else:
        coverage = "Incomplete or uncertain"
    if native.get("ordinal_alternate"):
        alt = native["ordinal_alternate"]
        for key, observation in (("yara", yara), ("lief", lief)):
            digest = observation.get("value")
            alt["matches_" + key] = alt["value"] == digest if digest else None
    return dict(status=status, coverage=coverage, internal_count=internal_count,
                ordered_sequence_status="Match" if seq_match else "Not applicable" if not directory and not internal_count else "Unavailable or different",
                primary=native, yara=yara, lief=lief, matching_engines=matching,
                disagreeing_engines=disagreeing, unavailable_engines=unavailable,
                limitations=list(dict.fromkeys(reasons)),
                note="Cross-validation checks agreement on visible normal imports only. MATCH requires the primary digest and at least one independent matching engine, with no observed disagreement. Inspect the engine list and coverage; optional engines can be unavailable. It is not a proof of parser completeness, malware identity, or family membership. CLR fingerprints are not compared here.")
