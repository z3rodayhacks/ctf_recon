#!/usr/bin/env python3
"""
ctf_kitty_recon.py

Usage:
    python3 ctf_kitty_recon.py <target>

Behavior:
 - Opens three kitty terminals in parallel:
    A) rustscan -> interactive ffuf prompt (runs in same kitty terminal A)
    B) nmap full-port scan: nmap -p- -T4 -Pn <target>
    C) nmap service/version scan: nmap -p- -sV -T4 -Pn <target>
 - Waits for all kitty processes to exit, then prints a summary.
 - Requires: kitty and nmap in PATH. rustscan and ffuf are optional.
 - Intended for CTF / authorised testing only.
"""
import sys
import shutil
import subprocess
import tempfile
import os
import threading
import time
import shlex

# Resolve tools
KITTY = shutil.which("kitty")
NMAP = shutil.which("nmap")
RUSTSCAN = shutil.which("rustscan")
FFUF = shutil.which("ffuf")

if len(sys.argv) != 2:
    print("Usage: python3 ctf_kitty_recon.py <target>")
    sys.exit(2)

target = sys.argv[1].strip()

# Pre-checks
if KITTY is None:
    print("[!] kitty not found in PATH. Install kitty or use a different launcher.")
    sys.exit(1)
if NMAP is None:
    print("[!] nmap not found in PATH. Install nmap and re-run.")
    sys.exit(1)

print(f"[+] Launching kitty terminals for target: {target}")
print(f"    kitty: {KITTY}")
print(f"    nmap:  {NMAP}")
print(f"    rustscan: {'found' if RUSTSCAN else 'not found (interactive terminal will still allow manual fuzzing)'}")
print(f"    ffuf: {'found' if FFUF else 'not found (script will print suggested commands)'}")
print()

# Helper script template (doubled braces remain for runtime formatting inside helper)
helper_template = r"""#!/usr/bin/env python3
import os, sys, subprocess, shlex

RUSTSCAN = {RUSTSCAN}
FFUF = {FFUF}
TARGET = {TARGET}
DEFAULT_WORDLIST = '/usr/share/wordlists/dirb/common.txt'

def run_cmd(cmd):
    print('\\n$ ' + ' '.join(shlex.quote(x) for x in cmd) + '\\n')
    subprocess.run(cmd)

# Stage 1: rustscan if available
if RUSTSCAN:
    try:
        run_cmd([RUSTSCAN, '-a', TARGET])
    except Exception as e:
        print('[!] rustscan execution failed:', e)
else:
    print('[*] rustscan not available. You can run it manually here if desired.')

# After rustscan, interactive prompt for fuzzing
print('\\n--- Directory fuzzing interactive prompt (this runs in the same terminal) ---')
print('Detected: ffuf ' + ('available' if FFUF else 'NOT found; suggested commands will be shown'))
print('Press Enter to continue...')
input()

ports = input('Enter port(s) to fuzz (examples: 80 | 80,8080 | 8000-8005): ').strip()
if not ports:
    print('No ports provided. Exiting interactive helper.')
    sys.exit(0)

# wordlist selection
wl = input(f'Path to wordlist (Enter = default {{DEFAULT_WORDLIST}}): ').strip()
if not wl:
    wl = DEFAULT_WORDLIST

if not os.path.exists(wl):
    print(f"[!] Warning: wordlist '{{wl}}' not found.")
    c = input('Continue anyway (y) or abort (n)? [y/n]: ').strip().lower()
    if c not in ('y','yes'):
        print('Aborting interactive fuzzing.')
        sys.exit(1)

parts = [p.strip() for p in ports.split(',') if p.strip()]
for p in parts:
    if '-' in p:
        # range: suggest commands
        print('\\n[!] Port range detected; suggesting ffuf commands (not executing ranges automatically).')
        print(f"ffuf -u http://{TARGET}:{{p}}/FUZZ -w {{wl}} -t 50 -mc 200,301,302,403,401")
        print(f"ffuf -u https://{TARGET}:{{p}}/FUZZ -w {{wl}} -t 50 -mc 200,301,302,403,401")
        continue
    # single port -> execute or suggest
    if FFUF:
        for scheme in ('http', 'https'):
            url = f"{{scheme}}://{TARGET}:{{p}}/FUZZ"
            cmd = [FFUF, '-u', url, '-w', wl, '-t', '50', '-mc', '200,301,302,403,401']
            print('\\n[+] Running ffuf against ' + url + ' (Ctrl-C to stop)\\n')
            try:
                run_cmd(cmd)
            except KeyboardInterrupt:
                print('[*] ffuf interrupted by user; moving to next port.')
                continue
    else:
        print('\\n[!] ffuf not found. Suggested commands:')
        print(f"ffuf -u http://{TARGET}:{{p}}/FUZZ -w {{wl}} -t 50 -mc 200,301,302,403,401")
        print(f"ffuf -u https://{TARGET}:{{p}}/FUZZ -w {{wl}} -t 50 -mc 200,301,302,403,401")

print('\\n[*] Interactive fuzzing helper finished.')
"""

# Fill template safely using repr() to quote values
helper_py = helper_template.format(
    RUSTSCAN=repr(RUSTSCAN),
    FFUF=repr(FFUF),
    TARGET=repr(target)
)

# Write helper to temp file (will run inside kitty terminal A)
tf = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix="_ctf_ffuf_helper.py")
tf.write(helper_py)
tf.flush()
tf.close()
os.chmod(tf.name, 0o700)

# Build kitty commands (use shlex.quote for safety)
if RUSTSCAN:
    rustscan_cmd_str = f"{shlex.quote(RUSTSCAN)} -a {shlex.quote(target)}"
else:
    rustscan_cmd_str = "echo 'rustscan not found; interactive helper will run.'"

helper_cmd_str = f"python3 {shlex.quote(tf.name)}"

term_a_full = f"{rustscan_cmd_str}; {helper_cmd_str}"
term_a_cmd = [KITTY, "-e", "bash", "-lc", term_a_full]

term_b_cmd = [
    KITTY, "-e", "bash", "-lc",
    f"echo 'nmap full port scan: nmap -p- -T4 -Pn {shlex.quote(target)}'; {shlex.quote(NMAP)} -p- -T4 -Pn {shlex.quote(target)}"
]

term_c_cmd = [
    KITTY, "-e", "bash", "-lc",
    f"echo 'nmap service/version scan: nmap -p- -sV -T4 -Pn {shlex.quote(target)}'; {shlex.quote(NMAP)} -p- -sV -T4 -Pn {shlex.quote(target)}"
]

processes = {}
launch_lock = threading.Lock()

def launch(name, cmd):
    with launch_lock:
        print(f"[+] Launching {name} in kitty...")
    p = subprocess.Popen(cmd)
    processes[name] = p
    rc = p.wait()
    with launch_lock:
        print(f"[+] {name} exited with return code: {rc}")

threads = []
t_a = threading.Thread(target=launch, args=("rustscan+ffuf (terminal A)", term_a_cmd), daemon=False)
t_b = threading.Thread(target=launch, args=("nmap-full (terminal B)", term_b_cmd), daemon=False)
t_c = threading.Thread(target=launch, args=("nmap-sV (terminal C)", term_c_cmd), daemon=False)

threads.extend([t_a, t_b, t_c])

# Start threads (spawns separate kitty windows)
for t in threads:
    t.start()
    time.sleep(0.25)  # small stagger so windows open cleanly

# Wait for all to finish
for t in threads:
    t.join()

# Cleanup helper file
try:
    os.remove(tf.name)
except Exception:
    pass

print("\n[*] All terminals exited. Summary of exit codes:")
for name, p in processes.items():
    print(f"  - {name}: returncode={p.returncode}")

print("\n[*] Done.")
