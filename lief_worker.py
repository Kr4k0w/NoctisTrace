"""Optional isolated LIEF import-hash reader. Receives sample bytes, never executes them."""
import hashlib
import json
import re
import struct
import sys

MAX_IMPORTS = 30000
MAX_BYTES = 256 * 1024 * 1024
EMPTY_MD5 = hashlib.md5(b"").hexdigest()


def inspect(data):
    result = dict(engine="LIEF PEFILE", version=None, value="", parsed_count=None,
                  status="Unavailable", detail="Optional LIEF dependency unavailable")
    try:
        import lief
    except (ImportError, OSError):
        return result
    result["version"] = str(lief.__version__)
    try:
        config = lief.PE.ParserConfig()
        config.parse_imports = True
        for feature in ("parse_exports", "parse_rsrc", "parse_signature", "parse_reloc",
                        "parse_exceptions", "parse_arm64x_binary"):
            if hasattr(config, feature):
                setattr(config, feature, False)
        binary = lief.PE.parse(data, config)
        if binary is None:
            result["detail"] = "LIEF could not parse the PE"
            return result
        count = sum(len(library.entries) for library in binary.imports)
        result["parsed_count"] = count
        if count == 0:
            result.update(status="No normal imports",
                          detail="LIEF parsed zero normal imported functions; no empty MD5 is published.")
            return result
        if count > MAX_IMPORTS:
            result["detail"] = "LIEF import count exceeds audit limit; no partial hash published."
            return result
        value = lief.PE.get_imphash(binary, lief.PE.IMPHASH_MODE.PEFILE)
        if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{32}", value) and value.lower() != EMPTY_MD5:
            result.update(value=value.lower(), status="Computed", detail="Independent LIEF PEFILE-mode result")
        else:
            result["detail"] = "LIEF returned no valid nonempty import hash."
    except Exception as exc:
        result["detail"] = "LIEF validation unavailable: " + str(exc)[:250]
    return result


def self_test():
    # A minimal PE32+ data fixture with one named import and no runnable code.
    data = bytearray(0x600)
    def put(offset, fmt, *values):
        struct.pack_into("<" + fmt, data, offset, *values)
    data[:2] = b"MZ"
    put(0x3c, "I", 0x80)
    data[0x80:0x84] = b"PE\0\0"
    put(0x84, "HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x22)
    op = 0x98
    put(op, "H", 0x20b)
    put(op+24, "Q", 0x140000000)
    put(op+32, "II", 0x1000, 0x200)
    put(op+56, "II", 0x2000, 0x200)
    put(op+68, "H", 3)
    put(op+108, "I", 16)
    put(op+120, "II", 0x1100, 40)
    section = op+240
    data[section:section+8] = b".idata\0\0"
    put(section+8, "IIII", 0x400, 0x1000, 0x400, 0x200)
    put(section+36, "I", 0x40000040)
    put(0x300, "IIIII", 0x1160, 0, 0, 0x1140, 0x1160)
    data[0x340:0x34d] = b"KERNEL32.dll\0"
    put(0x360, "QQ", 0x1180, 0)
    name = b"\0\0GetTickCount\0"
    data[0x380:0x380+len(name)] = name
    observation = inspect(bytes(data))
    expected = hashlib.md5(b"kernel32.gettickcount").hexdigest()
    if observation["value"] != expected or observation["parsed_count"] != 1:
        print("LIEF self-test failed:", observation, file=sys.stderr)
        return 1
    print("LIEF", observation["version"], "| PEFILE-mode import hash OK")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        raise SystemExit(self_test())
    if sys.argv[1:]:
        raise SystemExit("Unexpected argument")
    data = sys.stdin.buffer.read(MAX_BYTES+1)
    if len(data) > MAX_BYTES:
        raise SystemExit("Sample exceeds audit limit")
    print(json.dumps(inspect(data), ensure_ascii=True))
