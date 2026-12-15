import argparse
import ast
import json
import os
import pwd
import shutil
import signal
import socket
import subprocess
import sys
from pathlib import Path

# Constants for service management
SERVICE = "fiwu.service"
CONFIG = Path("/etc/fiwu/config.json")
BACKUP_DIR = Path("/var/backups/fiwu")
BACKUP = BACKUP_DIR / "config.json"
EXTENSION_UUID = "fiwu-toggle@rnd.smile.fr"
CONTROL_SOCKET = "/run/fiwu/control.sock"  # served by fiwu.py control_server


def start() -> None:
    """Start the Fiwu service and ensure unbuffered Python output."""
    subprocess.run(["sudo", "systemctl", "set-environment", "PYTHONUNBUFFERED=1"], check=False)
    subprocess.run(["sudo", "systemctl", "start", SERVICE], check=False)

def stop() -> None:
    """Stop the Fiwu service."""
    subprocess.run(["sudo", "systemctl", "stop", SERVICE], check=False)

def status() -> None:
    """Display the current status of the Fiwu service."""
    subprocess.run(["systemctl", "--no-pager", "status", SERVICE])

def _read_config_text() -> str:
    """config.json as text; sudo only if an admin made it unreadable."""
    if os.access(CONFIG, os.R_OK):
        return CONFIG.read_text()
    return subprocess.run(["sudo", "/usr/bin/cat", str(CONFIG)],
                          capture_output=True, text=True, check=True).stdout

def rules() -> None:
    """Print the location of the configuration file and display its contents."""
    print(f"Configuration: {CONFIG}", flush=True)

    if CONFIG.exists():
        try:
            print(_read_config_text(), end="", flush=True)
        except (OSError, subprocess.CalledProcessError) as e:
            sys.exit(f"Could not read {CONFIG}: {e}")
    else:
        print("Config not found", flush=True)

def _request(payload: dict) -> str | None:
    """One request to the daemon: None if done, else the reason; OSError if Fiwu is down."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(CONTROL_SOCKET)
        s.sendall(json.dumps(payload).encode() + b"\n")
        reply = json.loads(s.makefile().readline() or "{}")
    if reply.get("ok"):
        return None
    error = reply.get("error", "no reply")
    return "only root, admins and group fiwu can do this" if error == "permission denied" else error

def control(op: str) -> None:
    """Backend of GNOME prefs and panel toggle: put (config on stdin) or stop; reason on stderr."""
    try:
        payload = {"op": "put", "config": json.load(sys.stdin)} if op == "put" else {"op": op}
    except ValueError as e:
        sys.exit(f"invalid config: {e}")
    try:
        error = _request(payload)
    except (FileNotFoundError, ConnectionRefusedError):
        sys.exit("Fiwu is not running")
    except (OSError, ValueError) as e:
        sys.exit(f"no valid answer from Fiwu ({e})")
    if error:
        sys.exit(error)

def set_gui(mode: str) -> None:
    """Set the popup engine: live through the daemon, or in the file while Fiwu is stopped."""
    try:
        config = json.loads(_read_config_text()) if CONFIG.exists() else {}
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        sys.exit(f"Could not read {CONFIG}: {e}")

    config["gui"] = mode

    try:
        error = _request({"op": "put", "config": config})
        if error:
            sys.exit(f"{CONFIG} not updated: {error}")
    except (FileNotFoundError, ConnectionRefusedError):
        # Fiwu stopped: group fiwu writes the file directly, others through sudo
        data = json.dumps(config, indent=4)
        try:
            if os.access(CONFIG, os.W_OK):
                CONFIG.write_text(data)
            else:
                subprocess.run(["sudo", "/usr/bin/tee", str(CONFIG)], input=data.encode(),
                               stdout=subprocess.DEVNULL, check=True)
        except (OSError, subprocess.CalledProcessError) as e:
            sys.exit(f"{CONFIG} not updated: Fiwu is stopped and the file needs root, sudo "
                     f"or group fiwu ({e})")
        # -g only configures, changed from start Fiwu as a side effect of restart
        print(f"gui set to {mode}; Fiwu is stopped, start it with: fiwu -e", flush=True)
    except (OSError, ValueError) as e:
        sys.exit(f"{CONFIG} not updated: no valid answer from Fiwu on {CONTROL_SOCKET} ({e})")

    # "dev" is only read at startup
    if mode == "dev" and subprocess.run(["systemctl", "is-active", "--quiet", SERVICE],
                                        stderr=subprocess.DEVNULL).returncode == 0:
        subprocess.run(["sudo", "systemctl", "restart", SERVICE], check=False)

def get_logs() -> None:
    """Exec into journalctl to follow logs for the Fiwu service."""
    os.execvp("sudo", ["sudo", "journalctl", "-u", SERVICE, "-f", "-n", "50"])

def upgrade() -> bool:
    """Upgrade Fiwu via APT and restart if updated successfully.
    
    Returns:
        True if upgrade was successful, False otherwise.
    """
    print("Checking for package updates via APT...", flush=True)
    subprocess.run(["sudo", "apt-get", "update"], check=False)
    result = subprocess.run(
        ["sudo", "apt-get", "install", "--only-upgrade", "-y", "fiwu"], check=False
    )
    if result.returncode == 0:
        subprocess.run(["sudo", "systemctl", "restart", SERVICE], check=False)
        return True
    return False

def uninstall() -> None:
    """Uninstall Fiwu by running install.sh scripts or purging via APT.
    
    Attempts to find uninstall.sh in the current directory, then repo root,
    before falling back to apt purge.
    """
    # 1. Check current working directory for uninstall.sh
    cwd_script = Path.cwd() / "uninstall.sh"
    if cwd_script.exists():
        os.execvp("sudo", ["sudo", "bash", str(cwd_script)])

    # 2. Check repo root fallback
    script_dir = Path(__file__).resolve().parent
    repo_uninstall = script_dir.parents[1] / "uninstall.sh"
    if repo_uninstall.exists():
        os.execvp("sudo", ["sudo", "bash", str(repo_uninstall)])

    # 3. Fallback for standalone package installations
    if Path("/etc/fedora-release").exists():
        print("Removing DNF package...", flush=True)
        subprocess.run(["sudo", "dnf", "remove", "-y", "fiwu"], check=False)
    else:
        print("Purging APT package...", flush=True)
        subprocess.run(["sudo", "apt-get", "purge", "-y", "fiwu"], check=False)
        subprocess.run(["sudo", "apt-get", "autoremove", "-y"], check=False)

def reinstall() -> None:
    """Reinstall Fiwu by running install.sh scripts or via APT.
    
    Attempts to find install.sh in the current directory, then repo root,
    before falling back to apt reinstall.
    """
    # 1. Check current working directory for install.sh
    cwd_script = Path.cwd() / "install.sh"
    if cwd_script.exists():
        os.execvp("sudo", ["sudo", "bash", "-c", f"cd {cwd_script.parent} && ./install.sh"])

    # 2. Check repo root fallback
    script_dir = Path(__file__).resolve().parent
    repo_install = script_dir.parents[1] / "install.sh"
    if repo_install.exists():
        os.execvp("sudo", ["sudo", "bash", "-c", f"cd {repo_install.parent} && ./install.sh"])

    # 3. Fallback to APT reinstall if installed via remote PPA
    print("Reinstalling via APT...", flush=True)
    subprocess.run(["sudo", "apt-get", "install", "--reinstall", "-y", "fiwu"], check=False)

# --- GNOME extension setup: run by the package's install/uninstall hooks (as root) ---

def _run_as(user: str, uid: int, *cmd: str) -> subprocess.CompletedProcess | None:
    """Run cmd as user on their session bus, or a temporary one (e.g. install over SSH)."""
    bus = Path(f"/run/user/{uid}/bus")
    if bus.is_socket():
        prefix = ["runuser", "-u", user, "--", "env", f"XDG_RUNTIME_DIR=/run/user/{uid}",
                  f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}"]
    elif shutil.which("dbus-run-session"):
        prefix = ["runuser", "-u", user, "--", "dbus-run-session", "--"]
    else:
        return None
    try:
        return subprocess.run([*prefix, *cmd], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _extension_list(user: str, uid: int, key: str) -> list[str] | None:
    """org.gnome.shell <key> as a list; None if gsettings is unavailable."""
    result = _run_as(user, uid, "gsettings", "get", "org.gnome.shell", key)
    if not result or result.returncode != 0:
        return None
    try:
        return list(ast.literal_eval(result.stdout.strip().removeprefix("@as ")))
    except (ValueError, SyntaxError):
        return None


def _set_extension_list(user: str, uid: int, key: str, items: list[str]) -> None:
    value = "[" + ", ".join(f"'{i}'" for i in items) + "]" if items else "@as []"
    _run_as(user, uid, "gsettings", "set", "org.gnome.shell", key, value)


def _desktop_user() -> tuple[str, int] | None:
    """The user installing the package (sudo / login), else the first logged-in non-root user."""
    name = os.environ.get("SUDO_USER")
    if not name or name == "root":
        try:
            name = os.getlogin()
        except OSError:
            name = None
    if not name or name == "root":
        try:
            out = subprocess.run(["loginctl", "list-users", "--no-legend"],
                                 capture_output=True, text=True).stdout
        except OSError:
            out = ""
        name = next((c[1] for c in (line.split() for line in out.splitlines())
                     if len(c) > 1 and c[1] != "root"), None)
    try:
        return (name, pwd.getpwnam(name).pw_uid) if name else None
    except KeyError:
        return None


def gnome_extension(action: str) -> None:
    """enable: for the desktop user (ready after next login); remove: for every user."""
    try:
        if action == "enable":
            found = _desktop_user()
            if not found:
                print("[fiwu] GNOME extension not enabled: no desktop user found "
                      "(enable it from the Extensions app after login)", flush=True)
                return
            user, uid = found
            # Group fiwu lets the desktop user change rules and edit the config without sudo
            subprocess.run(["usermod", "-aG", "fiwu", user], check=False)
            enabled = _extension_list(user, uid, "enabled-extensions")
            if enabled is None:
                print(f"[fiwu] GNOME extension not added to {user}'s enabled list: "
                      f"gsettings unavailable (no GNOME session bus?)", flush=True)
            elif EXTENSION_UUID not in enabled:
                _set_extension_list(user, uid, "enabled-extensions", [*enabled, EXTENSION_UUID])
            _run_as(user, uid, "gnome-extensions", "enable", EXTENSION_UUID)
        else:
            for pw in pwd.getpwall():
                if not (1000 <= pw.pw_uid < 65534 and os.path.isdir(pw.pw_dir)):
                    continue
                user, uid = pw.pw_name, pw.pw_uid
                _run_as(user, uid, "gnome-extensions", "disable", EXTENSION_UUID)
                for key in ("enabled-extensions", "disabled-extensions"):
                    items = _extension_list(user, uid, key)
                    if items and EXTENSION_UUID in items:
                        _set_extension_list(user, uid, key, [i for i in items if i != EXTENSION_UUID])
                shutil.rmtree(Path(pw.pw_dir, ".local/share/gnome-shell/extensions", EXTENSION_UUID),
                              ignore_errors=True)  # a per-user copy, if any
    except Exception as e:
        # install.sh shows "[fiwu] " lines even on success
        print(f"[fiwu] GNOME extension {action} skipped: {e}", flush=True)

def main() -> None:
    """Parse arguments and execute the corresponding command."""
    signal.signal(signal.SIGINT, lambda *_: sys.exit(130))  # Ctrl-C (e.g. at sudo): no traceback
    parser = argparse.ArgumentParser(prog="fiwu", description="Fiwu Ctrl")

    group = parser.add_mutually_exclusive_group()

    # Service Control
    group.add_argument("-e", "--start", dest="start", action="store_true", help="start service")
    group.add_argument("-c", "--stop", dest="stop", action="store_true", help="stop service")
    group.add_argument("-s", "--status", dest="status", action="store_true", help="service status")
    
    # Diagnostics
    group.add_argument("-l", "--logs", dest="logs", action="store_true", help="show logs")
    group.add_argument("-r", "--rules", dest="rules", action="store_true", help="show rules")
    
    # Maintenance
    group.add_argument("-u", "--upgrade", dest="upgrade", action="store_true", help="upgrade service")
    group.add_argument(
        "-i",
        "--reinstall",
        dest="reinstall",
        action="store_true",
        help="repair/reinstall (re-run install.sh)",
    )
    
    # GUI Configuration
    group.add_argument(
        "-g",
        "--gui",
        dest="gui",
        choices=["zenity", "tkinter", "dev"],
        metavar="{zenity,tkinter}",
        help="set the popup engine (zenity/tkinter), applied without a restart",
    )
    
    # Removal
    group.add_argument("-x", "--uninstall", dest="uninstall", action="store_true", help="uninstall fiwu")

    # Package install/uninstall hooks only (hidden from --help)
    group.add_argument("--gnome-extension", dest="gnome_extension", choices=["enable", "remove"],
                       help=argparse.SUPPRESS)
    group.add_argument("--control", dest="control", choices=["put", "stop"], help=argparse.SUPPRESS)

    args = parser.parse_args()

    if args.start:
        start()
    elif args.stop:
        stop()
    elif args.status:
        status()
    elif args.rules:
        rules()
    elif args.logs:
        get_logs()
    elif args.gui:
        set_gui(args.gui)
    elif args.upgrade:
        upgrade()
    elif args.uninstall:
        uninstall()
    elif args.reinstall:
        reinstall()
    elif args.gnome_extension:
        gnome_extension(args.gnome_extension)
    elif args.control:
        control(args.control)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()