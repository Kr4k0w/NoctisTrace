#!/usr/bin/env python3
"""Opt-in optional dependency installer. Never run as root or execute samples."""
import argparse
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

MODULES = ("yara", "tlsh", "ssdeep", "lief", "capstone")
PIP = {"yara": "yara-python==4.5.4", "tlsh": "py-tlsh==5.0.0", "ssdeep": "ssdeep==3.4", "lief": "lief==1.0.0", "capstone": "capstone==5.0.6"}
NATIVE = {
    "fedora": {"yara": "python3-yara", "tlsh": "python3-tlsh", "capstone": "python3-capstone"},
    "debian": {"yara": "python3-yara", "tlsh": "python3-tlsh", "ssdeep": "python3-ssdeep", "capstone": "python3-capstone"},
    "arch": {"yara": "python-yara", "tlsh": "python-tlsh", "ssdeep": "python-ssdeep", "capstone": "python-capstone"},
}
BUILD = {
    "fedora": {"yara": ("python3-devel", "gcc", "openssl-devel"),
               "tlsh": ("python3-devel", "gcc-c++"),
               "ssdeep": ("python3-devel", "gcc", "libffi-devel", "ssdeep-devel")},
    "debian": {"yara": ("python3-dev", "build-essential", "libssl-dev"),
               "tlsh": ("python3-dev", "build-essential"),
               "ssdeep": ("python3-dev", "build-essential", "libffi-dev", "libfuzzy-dev")},
    "arch": {"yara": ("python", "gcc", "openssl"),
             "tlsh": ("python", "gcc"),
             "ssdeep": ("python", "gcc", "libffi", "ssdeep")},
}
# Functional checks use deterministic, harmless synthetic bytes, no file or network.
CHECKS = {
    "capstone": 'import capstone as c; d=c.Cs(c.CS_ARCH_X86,c.CS_MODE_64); ins=list(d.disasm(b"\\x90\\xc3",0x1000)); assert [i.mnemonic for i in ins]==["nop","ret"]; print("Capstone",c.__version__,"| static decode OK")',
    "yara": 'import yara; r=yara.compile(source="rule NoctisTraceSelfTest { strings: $a = \\"noctistrace-self-test\\" condition: $a }"); assert r.match(data=b"noctistrace-self-test"); print("YARA", yara.__version__)',
    "tlsh": 'import tlsh,random,re; d=random.Random(17).randbytes(4096); h=tlsh.hash(d); assert re.fullmatch(r"(?:T1)?[0-9A-Fa-f]{70}", h); assert tlsh.diff(h,h)==0; print("TLSH hash + distance OK")',
    "ssdeep": 'import ssdeep,random,re; d=random.Random(17).randbytes(4096); h=ssdeep.hash(d); assert re.fullmatch(r"[0-9]+:[A-Za-z0-9+/]+:[A-Za-z0-9+/]+", h); assert ssdeep.compare(h,h)==100; print("ssdeep hash + comparison OK")',
}

def run(args, *, quiet=False, input_text=None):
    try:
        return subprocess.run([str(a) for a in args], check=False, text=True,
                              input=input_text, capture_output=quiet,
                              env={k:v for k,v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME", "PYTHONOPTIMIZE")})
    except OSError as exc:
        return subprocess.CompletedProcess(args, 1, "", str(exc))

def distro_family(info=None):
    if info is None:
        try: info = platform.freedesktop_os_release()
        except OSError: info = {}
    ids = {info.get("ID", "").lower(), *info.get("ID_LIKE", "").lower().split()}
    if ids & {"fedora", "rhel", "centos", "rocky", "almalinux"}: return "fedora"
    if ids & {"debian", "ubuntu", "linuxmint", "kali", "pop"}: return "debian"
    if ids & {"arch", "cachyos", "manjaro", "endeavouros"}: return "arch"
    return "unknown"

def manager(family):
    return {"fedora": "dnf", "debian": "apt-get", "arch": "pacman"}.get(family)

def available(family, package):
    query = {"fedora": ["dnf", "-q", "info", package],
             "debian": ["apt-cache", "show", package],
             "arch": ["pacman", "-Si", package]}.get(family)
    return bool(query and run(query, quiet=True).returncode == 0)

def install_native(family, packages, yes=False):
    if not packages or not manager(family):
        return False
    args = [manager(family), "-S" if family == "arch" else "install"]
    if yes:
        args += ["--noconfirm" if family == "arch" else "-y"]
    args += list(packages)
    command = ["sudo", *args]
    print("Native package command:", shlex.join(command), flush=True)
    if not shutil.which(manager(family)) or not shutil.which("sudo"):
        print("Package manager or sudo unavailable. Run the distribution-specific command manually.")
        return False
    if not yes:
        if not sys.stdin.isatty():
            print("Skipping system package changes in non-interactive mode; use --yes to authorize them.")
            return False
        try: consent = input("Install these packages using sudo? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt): return False
        if consent not in ("y", "yes"): return False
    return run(command).returncode == 0

def smoke(python, module, *, show=False):
    command = [python, "-I", "-B", Path(__file__).resolve().with_name("lief_worker.py"), "--self-test"] if module == "lief" else [python, "-I", "-B", "-c", CHECKS[module]]
    result = run(command, quiet=True)
    if result.returncode == 0:
        if show: print("  " + result.stdout.strip())
        return True
    if show:
        lines = (result.stderr or result.stdout or "check failed").strip().splitlines()
        print("  " + module.upper() + ": " + (lines[-1] if lines else "check failed"))
    return False

def ensure_owned(app, venv):
    if app.is_symlink() or not (app/".noctistrace-owned").is_file() or not (app/"noctistrace.py").is_file():
        raise RuntimeError("Run ./install.sh first (owned NoctisTrace installation required).")
    if venv.is_symlink() or (venv.exists() and (not venv.is_dir() or not (venv/".noctistrace-owned").is_file())):
        raise RuntimeError("Existing optional environment is not owned by NoctisTrace. It will not be modified.")

def ensure_venv(venv, family, yes):
    python = venv/"bin/python"
    if not python.is_file() or not (venv/"pyvenv.cfg").is_file():
        venv.mkdir(parents=True, exist_ok=True)
        (venv/".noctistrace-owned").touch()
        if run([sys.executable, "-m", "venv", venv]).returncode:
            if family != "debian" or not install_native(family, ["python3-venv"], yes) or run([sys.executable, "-m", "venv", venv]).returncode:
                raise RuntimeError("Could not create the optional environment; install your Python venv support and retry.")
    # Preserve existing Python and packages; do not recreate an already working venv.
    if run([python, "-I", "-c", "import sys; assert sys.version_info >= (3,10)"], quiet=True).returncode:
        raise RuntimeError("Existing optional Python is unusable. Back up the owned environment and repair it before retrying.")
    return python

def expose_system(venv, python, module):
    """Only keep access to system packages when a verified native binding works."""
    cfg = venv/"pyvenv.cfg"
    if cfg.is_symlink(): raise RuntimeError("Refusing to modify a symlinked pyvenv.cfg.")
    original = cfg.read_text()
    regex = r"(?im)^include-system-site-packages[ \t]*=[ \t]*(?:true|false)[ \t]*$"
    if not re.search(regex, original): raise RuntimeError("Unrecognized pyvenv.cfg; cannot safely enable system packages.")
    changed = re.sub(regex, "include-system-site-packages = true", original)
    if changed != original:
        cfg.write_text(changed)
    if smoke(python, module):
        if changed != original: print("Enabled access to distro Python packages in the existing optional environment.")
        return True
    if changed != original: cfg.write_text(original)
    return False

def build_missing(python, module):
    missing = []
    if run([python, "-I", "-c", 'from pathlib import Path; import sysconfig; assert (Path(sysconfig.get_path("include"))/"Python.h").is_file()'], quiet=True).returncode:
        missing.append("Python.h (headers for the optional environment's Python)")
    compiler = "g++" if module == "tlsh" else "gcc"
    if not shutil.which(compiler):
        missing.append(compiler)
    elif module in ("ssdeep", "yara"):
        headers = ("ffi.h", "fuzzy.h") if module == "ssdeep" else ("openssl/crypto.h",)
        for h in headers:
            if run([compiler, "-x", "c", "-E", "-"], quiet=True, input_text=f"#include <{h}>\n").returncode:
                missing.append(h)
    return missing

def pip_install(python, module, family, yes):
    def pip(*args):
        return run([python, "-I", "-m", "pip", "--disable-pip-version-check", *args]).returncode == 0
    if run([python, "-I", "-m", "pip", "--version"], quiet=True).returncode:
        if run([python, "-I", "-m", "ensurepip", "--upgrade"]).returncode:
            print("pip is unavailable in the optional environment.")
            return False
    # Prefer binary wheels where available; do not require a toolchain for a wheel.
    if pip("install", "--only-binary=:all:", PIP[module]) and smoke(python, module):
        return True
    if module in ("lief", "capstone"):
        print(f"No compatible working {module} wheel. Core analysis remains available; use a supported Python environment.")
        return False
    missing = build_missing(python, module)
    if missing:
        print("Missing build prerequisites:", ", ".join(missing))
        if not install_native(family, BUILD.get(family, {}).get(module, ()), yes):
            print("Install matching compiler and development headers, then retry.")
            return False
        missing = build_missing(python, module)
        if missing:
            print("Still missing:", ", ".join(missing), "— check that development packages match the active Python version.")
            return False
    if module == "ssdeep":
        # ssdeep 3.4 setup imports pkg_resources, removed in setuptools 82.
        # Build in a disposable environment rather than downgrading the shared runtime.
        with tempfile.TemporaryDirectory(prefix="noctistrace-ssdeep-build-") as temp:
            build = Path(temp)/"build"
            if run([python, "-I", "-m", "venv", build]).returncode: return False
            bp = build/"bin/python"
            if run([bp, "-I", "-m", "pip", "--disable-pip-version-check", "install",
                    "setuptools<82", "wheel", "cffi", "six"]).returncode: return False
            if run([bp, "-I", "-m", "pip", "--disable-pip-version-check", "wheel",
                    "--no-build-isolation", "--no-deps", "--wheel-dir", temp, PIP[module]]).returncode: return False
            wheels = list(Path(temp).glob("ssdeep-*.whl"))
            return len(wheels) == 1 and pip("install", str(wheels[0])) and smoke(python, module)
    return pip("install", PIP[module]) and smoke(python, module)

def enable_one(module, venv, python, family, mode, yes):
    if smoke(python, module):
        print(f"{module}: already working; keeping the existing installation.")
        return True
    if mode != "pip":
        system = Path("/usr/bin/python3")
        if system.is_file() and smoke(system, module) and expose_system(venv, python, module):
            print(f"{module}: using the existing distro binding.")
            return True
        pkg = NATIVE.get(family, {}).get(module)
        if pkg and available(family, pkg):
            if install_native(family, [pkg], yes) and expose_system(venv, python, module):
                print(f"{module}: enabled from the distro package.")
                return True
        if mode == "native":
            print(f"{module}: no usable native binding; try --pip or install the matching package manually.")
            return False
    print(f"{module}: trying the application-local pip installation.", flush=True)
    return pip_install(python, module, family, yes)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=["yara", "tlsh", "ssdeep", "lief", "capstone", "both", "all"])
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--native", action="store_true", help="Use distro packages only; no pip fallback.")
    options.add_argument("--pip", action="store_true", help="Skip native binding installation; use application-local pip.")
    options.add_argument("--check", action="store_true", help="Read-only functional checks; never install anything.")
    parser.add_argument("--yes", action="store_true", help="Authorize automatic sudo package installation (optional).")
    args = parser.parse_args(argv)
    targets = MODULES if args.target == "all" else ("tlsh", "ssdeep") if args.target == "both" else (args.target,)
    app = Path(os.environ.get("XDG_DATA_HOME") or Path.home()/".local/share")/"noctistrace"
    venv = app/"yara-venv"
    family = distro_family()
    marker = venv/".noctistrace-ready"
    try:
        ensure_owned(app, venv)
        if args.check:
            python = venv/"bin/python" if marker.is_file() and (venv/"bin/python").is_file() else sys.executable
            print(f"Checking active Python: {python}")
            states = [smoke(python, m, show=True) for m in targets]
            return 0 if all(states) else 1
        if os.geteuid() == 0: raise RuntimeError("Run without sudo; only package-manager commands may use sudo.")
        print(f"Distribution family: {family} | Python {sys.version.split()[0]}", flush=True)
        python = ensure_venv(venv, family, args.yes)
        mode = "native" if args.native else "pip" if args.pip else "auto"
        states = {}
        for m in targets:
            try: states[m] = enable_one(m, venv, python, family, mode, args.yes)
            except (OSError, RuntimeError) as exc:
                print(f"{m}: {exc}", file=sys.stderr); states[m] = False
            # Validate the final runtime even after an installer reported failure.
            states[m] = smoke(python, m, show=True)
            if states[m]: marker.touch()
            print(f"{m.upper()}: {'READY' if states[m] else 'UNAVAILABLE'}")
        # Keep an existing ready environment active after a partial failure.
        if not marker.exists() and any(smoke(python, m) for m in MODULES): marker.touch()
        print("Core analysis remains available. No samples or rule files were downloaded.")
        return 0 if all(states.values()) else 1
    except (OSError, RuntimeError) as exc:
        print(f"NoctisTrace: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
