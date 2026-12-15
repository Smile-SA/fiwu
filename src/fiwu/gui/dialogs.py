import os
import sys
import pwd
import subprocess
import tkinter as tk

from fiwu.logger_config import logger

import atexit
import collections
import json
import threading
import time
from types import SimpleNamespace

# Runs as the desktop user and forks one fresh process per popup 
# bypassing the per-popup python startup + imports + systemd-run + process scan.
POPUP_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "popup_window.py")
_PROC_INFO_TTL = 3600.0
CLICK_GUARD = 0.5  # seconds a new popup ignores clicks, which may be meant for the previous one
ZENITY_ANSWERS = {0: 0, 10: 1, 11: 3}  # Yes, No, closed; zenity's default exit 1 also means "failed to open"
_proc_info_cache = {"ts": 0.0, "items": None}


def _gui_process_infos(gui_processes):
    """Cached stand-in for process iteration limited to GUI processes (Native)"""
    now = time.monotonic()
    if _proc_info_cache["items"] is None or now - _proc_info_cache["ts"] > _PROC_INFO_TTL:
        items = []
        for pid_dir in os.listdir('/proc'):
            if not pid_dir.isdigit():
                continue
            try:
                # 1. Get process name
                with open(f"/proc/{pid_dir}/comm", "r") as f:
                    name = f.read().strip()
                
                if name not in gui_processes:
                    continue
                    
                # 2. Get username via file owner UID
                uid = os.stat(f"/proc/{pid_dir}").st_uid
                username = pwd.getpwuid(uid).pw_name
                
                # 3. Get environment variables (null-byte separated)
                env = {}
                with open(f"/proc/{pid_dir}/environ", "r") as f:
                    for item in f.read().split('\0'):
                        if '=' in item:
                            k, v = item.split('=', 1)
                            env[k] = v
                            
                items.append(SimpleNamespace(info={'name': name, 'username': username, 'environ': env}))
            except (OSError, KeyError):
                # KeyError happens if UID isn't in pwd database
                continue
                
        if items:
            _proc_info_cache.update(ts=now, items=items)
        return items
    return _proc_info_cache["items"]


class _PopupDaemon:
    def __init__(self):
        self._lock = threading.Lock()
        self._proc = None
        self._key = None
        self._seq = 0

    @staticmethod
    def _spawn(s):
        cmd = [
            "runuser", "-u", s["user"], "--", "env",
            f"DISPLAY={s['display']}",
            f"WAYLAND_DISPLAY={s['wayland_display']}",
            f"XDG_RUNTIME_DIR={s['xdg_runtime_dir']}",
            f"DBUS_SESSION_BUS_ADDRESS={s['dbus_address']}",
            "systemd-run", "--pipe", "--user",
            "--setenv=GDK_BACKEND=x11",
            "--setenv=TK_USE_INPUT_METHODS=0",
            sys.executable, POPUP_SCRIPT,
        ]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, bufsize=1)
        errs = collections.deque(maxlen=20)
        proc.errs = errs
        threading.Thread(target=lambda: [errs.append(l.rstrip()) for l in proc.stderr],
                         daemon=True).start()
        watchdog = threading.Timer(15.0, proc.kill)
        watchdog.start()
        try:
            for line in proc.stdout:
                if line.strip() == "READY":
                    return proc
        finally:
            watchdog.cancel()
        proc.kill()
        time.sleep(0.2)
        logger.error(f"[TK] popup daemon failed to start (exit={proc.poll()}): "
                     f"{' | '.join(errs) or 'no stderr output'}")
        return None

    def _ensure(self, s):
        key = tuple(sorted(s.items()))
        if self._proc is not None and self._proc.poll() is None and key == self._key:
            return True
        self._stop_locked()
        proc = self._spawn(s)
        if proc is None:
            return False
        self._proc, self._key = proc, key
        return True

    def _stop_locked(self):
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=1)
        except Exception:
            proc.kill()

    def stop(self):
        self._stop_locked()  # at exit, without the lock: ask() holds it while a popup is open

    def warm(self, s):
        with self._lock:
            self._ensure(s)

    def ask(self, s, service_name, dst_ip, port):
        """Return 0-5, or None if the daemon is unusable (caller falls back)."""
        with self._lock:
            for _ in range(2):
                if not self._ensure(s):
                    return None
                self._seq += 1
                try:
                    self._proc.stdin.write(json.dumps(
                        {"id": self._seq, "service": service_name, "ip": dst_ip, "port": port}) + "\n")
                    self._proc.stdin.flush()
                    for line in self._proc.stdout:
                        try:
                            msg = json.loads(line)
                        except ValueError:
                            continue
                        if msg.get("id") == self._seq:
                            return int(msg["code"])
                except (BrokenPipeError, OSError, ValueError) as e:
                    logger.debug(f"[TK] popup daemon error: {e}")
                errs = getattr(self._proc, "errs", None)
                logger.error(f"[TK] popup daemon died while serving a popup: "
                             f"{' | '.join(errs) if errs else 'no stderr output'}")
                self._stop_locked()
            return None


_popup_daemon = _PopupDaemon()
atexit.register(_popup_daemon.stop)


def prewarm_popup(force_tk: bool = False, gui_engine_pref: str = "tkinter") -> None:
    """Call once at fiwu startup so even the first popup is instant."""
    threading.Thread(
        target=lambda: ask_user_gui("", "", None, force_tk=force_tk,
                                    gui_engine_pref=gui_engine_pref, prewarm_only=True),
        daemon=True).start()

def ask_user_zenity(
    service_name: str, 
    dst_ip: str, 
    port: int | None,
    user: str,
    display: str,
    wayland_display: str,
    xdg_runtime_dir: str,
    dbus_address: str
) -> int:
    """Launch a Zenity dialog to ask the user for permission.
    
    Runs as the target desktop user via runuser/systemd-run to ensure 
    proper environment context.
    
    Returns:
        0 if allowed, 1 if blocked, 3 if the dialog was closed, None if it failed to open.
    """
    message = f"{service_name} wants to connect to {dst_ip}:{port}"
    
    # Construct command to run zenity as the specific desktop user
    zenity_cmd = [
        "runuser", "-u", user, "--", "env",
        f"DISPLAY={display}",
        f"WAYLAND_DISPLAY={wayland_display}",
        f"XDG_RUNTIME_DIR={xdg_runtime_dir}",
        f"DBUS_SESSION_BUS_ADDRESS={dbus_address}",
        "systemd-run",
        "--pipe",
        "--user",
        "--setenv=ZENITY_CANCEL=10", "--setenv=ZENITY_ESC=11",
        "zenity", "--question", 
        "--title=Fiwu Alert", 
        f"--text={message}",
        "--width=250",
        "--ok-label=Yes", "--cancel-label=No"
    ]
    
    try:
        result = subprocess.run(zenity_cmd, capture_output=True, text=True)
        if result.returncode in ZENITY_ANSWERS:
            return ZENITY_ANSWERS[result.returncode]
        logger.error(f"[Zenity] popup failed (exit={result.returncode}): {result.stderr.strip()}")
    except Exception as e:
        logger.error(f"[Zenity] Exception running popup: {e}")
        
    return None


def ask_user_tkinter(
    service_name: str, 
    dst_ip: str, 
    port: int | None,
    user: str | None = None,
    display: str | None = None,
    wayland_display: str | None = None,
    xdg_runtime_dir: str | None = None,
    dbus_address: str | None = None,
    on_answer=None
) -> int:
    """Launch a Tkinter dialog to ask the user for permission.
    
    If 'user' is specified, it spawns a subprocess running as that user to 
    ensure proper desktop environment integration. Otherwise, it runs natively.
    
    Returns:
        0 (Allow once), 1 (Block once), 2 (Allow all), 3 (Block all), 
        or 4 (Error/Fallback).
    """
    if user is not None:
        #Fast path: pre-warmed popup daemon
        code = _popup_daemon.ask(
            {"user": user, "display": display, "wayland_display": wayland_display,
             "xdg_runtime_dir": xdg_runtime_dir, "dbus_address": dbus_address},
            service_name, dst_ip, port)
        if code is not None and 0 <= code <= 5:
            return code
        logger.warning("[TK] popup daemon unavailable, using one-shot fallback")

        # Spawn as user to ensure proper X11/Wayland integration
        module_dir = os.path.dirname(os.path.abspath(__file__))
        
        inline_code = (
            f"import sys; sys.path.insert(0, {module_dir!r}); "
            f"from fiwu.gui.dialogs import ask_user_tkinter; "
            f"sys.exit(10 + ask_user_tkinter({service_name!r}, {dst_ip!r}, {port!r}))"  # a crash exits 1
        )

        cmd = [
            "runuser", "-u", user, "--", "env",
            f"DISPLAY={display}",
            f"WAYLAND_DISPLAY={wayland_display}",
            f"XDG_RUNTIME_DIR={xdg_runtime_dir}",
            f"DBUS_SESSION_BUS_ADDRESS={dbus_address}",
            "systemd-run", "--pipe", "--user",
            "--setenv=GDK_BACKEND=x11",
            "--setenv=TK_USE_INPUT_METHODS=0",
            sys.executable, "-c", inline_code
        ]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True)
            if 10 <= result.returncode <= 15:
                return result.returncode - 10
            logger.error(f"[TK] popup failed (exit={result.returncode}): {result.stderr.strip()}")
        except Exception as e:
            logger.error(f"[TK] Exception running popup: {e}")
            
        return None

    # --- Native Tkinter Window Construction ---
    
    result = {'code': 3}

    root = tk.Tk(className="Fiwu")
    root.title("Fiwu Alert")
    
    dpi = root.winfo_fpixels('1i')
    scale = dpi / 96.0
    try:
        root.tk.call('tk', 'scaling', scale)
    except Exception:
        pass

    CSS = {
        "bg": "#2D2D2D",
        "fg": "#E5E5E5",
        "fg_bold": "#FFFFFF",
        "disabled_fg": "#555555",
        "font_main": ("Ubuntu", int(12 * scale)),
        "font_bold": ("Ubuntu", int(12 * scale), "bold"),
        "font_control": ("Ubuntu", int(11 * scale)),
        "font_btn": ("Ubuntu", int(11 * scale), "bold"),
        "btn_bg": "#3D3D3D",
        "btn_hover": "#4A4A4A",
        "btn_active": "#2D2D2D",
        "btn_border": "#555555",
        "cb_size": int(20 * scale),
        "cb_bg_off": "#3D3D3D",
        "cb_bg_on": "#666666",
        "cb_border_off": "#555555",
        "cb_border_on": "#FFFFFF",
        "window_width": int(375 * scale),
        "padding_x": int(20 * scale),
        "padding_y": int(20 * scale),
    }

    root.configure(bg=CSS["bg"])
    root.resizable(False, False)

    try:
        root.attributes("-topmost", True)
    except Exception:
        pass

    main_frame = tk.Frame(root, bg=CSS["bg"], padx=CSS["padding_x"], pady=CSS["padding_y"])
    main_frame.pack(fill="both", expand=True)

    msg_frame = tk.Frame(main_frame, bg=CSS["bg"])
    msg_frame.pack(fill="x", pady=(0, 24))

    row1 = tk.Frame(msg_frame, bg=CSS["bg"])
    row1.pack(anchor="center")

    tk.Label(row1, text=service_name, bg=CSS["bg"], fg=CSS["fg_bold"], font=CSS["font_bold"]).pack(side="left")
    tk.Label(row1, text=" wants to connect to", bg=CSS["bg"], fg=CSS["fg"], font=CSS["font_main"]).pack(side="left")
    tk.Label(msg_frame, text=f"{dst_ip}:{port}", bg=CSS["bg"], fg=CSS["fg_bold"], font=CSS["font_bold"]).pack(anchor="center", pady=(4, 0))

    def make_checkbox(parent, text, command=None):
        frame = tk.Frame(parent, bg=CSS["bg"], cursor="hand2")
        var = tk.BooleanVar(value=False)
        state = {"enabled": True}

        canvas = tk.Canvas(frame, width=CSS["cb_size"], height=CSS["cb_size"], bg=CSS["bg"], highlightthickness=0, bd=0)
        canvas.pack(side="left", padx=(0, 10))

        label = tk.Label(frame, text=text, bg=CSS["bg"], fg=CSS["fg"], font=CSS["font_control"])
        label.pack(side="left")

        def draw(hover=False):
            canvas.delete("all")
            sz = CSS["cb_size"]
            if not state["enabled"]:
                bg_col, border_col = "#222222", "#444444"
            elif var.get():
                bg_col, border_col = CSS["cb_bg_on"], CSS["cb_border_on"]
            elif hover:
                bg_col, border_col = CSS["btn_hover"], CSS["cb_border_off"]
            else:
                bg_col, border_col = CSS["cb_bg_off"], CSS["cb_border_off"]

            canvas.create_rectangle(0, 0, sz - 1, sz - 1, fill=bg_col, outline=border_col, width=1)
            if var.get():
                canvas.create_text(sz // 2, sz // 2, text="✔", fill="#FFFFFF", font=("Sans", 10, "bold"))

        def toggle(event=None):
            if not state["enabled"]:
                return
            var.set(not var.get())
            draw()
            if command:
                command()

        for w in (frame, canvas, label):
            w.bind("<Button-1>", toggle)
            w.bind("<Enter>", lambda e: draw(hover=True))
            w.bind("<Leave>", lambda e: draw(hover=False))

        draw()
        return {
            "widget": frame,
            "is_checked": lambda: var.get(),
            "set_checked": lambda val: (var.set(val), draw()),
            "set_enabled": lambda val: (state.update({"enabled": val}), label.config(fg=CSS["fg"] if val else CSS["disabled_fg"]), draw())
        }

    cb_frame = tk.Frame(main_frame, bg=CSS["bg"])
    cb_frame.pack(pady=(0, 26))

    cb_once = make_checkbox(cb_frame, "Apply once", lambda: cb_all["set_enabled"](not cb_once["is_checked"]()))
    cb_all = make_checkbox(cb_frame, "Apply to all IPs", lambda: cb_once["set_enabled"](not cb_all["is_checked"]()))

    cb_once["widget"].pack(side="left", padx=(0, 28))
    cb_all["widget"].pack(side="left")

    opened_at = time.monotonic()

    def finish():
        if time.monotonic() - opened_at < CLICK_GUARD:
            result['code'] = 3
            return
        root.withdraw()
        if on_answer:
            on_answer(result['code'])
        root.destroy()

    def choose_yes():
        # 2 = Allow once, 4 = Allow all
        result['code'] = 2 if cb_once["is_checked"]() else (4 if cb_all["is_checked"]() else 0)
        finish()

    def choose_no():
        # 3 = Block once, 5 = Block all
        result['code'] = 3 if cb_once["is_checked"]() else (5 if cb_all["is_checked"]() else 1)
        finish()

    def make_button(parent, text, command):
        canvas = tk.Canvas(parent, width=1, height=int(40 * scale), bg=CSS["bg"], highlightthickness=0, bd=0, cursor="hand2", takefocus=True)

        def draw(state="normal"):
            canvas.delete("all")
            w, h = canvas.winfo_width(), canvas.winfo_height()
            if w < 10 or h < 10:
                return

            bg_col = CSS["btn_hover"] if state == "hover" else CSS["btn_bg"]
            has_focus = (canvas.focus_get() == canvas)
            border_col = CSS["cb_border_on"] if has_focus else CSS["btn_border"]
            r = int(6 * scale)

            # Draw rounded rectangle corners
            canvas.create_arc((0, 0, 2*r, 2*r), start=90, extent=90, fill=bg_col, outline="", style="pieslice")
            canvas.create_arc((w-2*r, 0, w, 2*r), start=0, extent=90, fill=bg_col, outline="", style="pieslice")
            canvas.create_arc((w-2*r, h-2*r, w, h), start=270, extent=90, fill=bg_col, outline="", style="pieslice")
            canvas.create_arc((0, h-2*r, 2*r, h), start=180, extent=90, fill=bg_col, outline="", style="pieslice")
            
            canvas.create_rectangle((r, 0, w-r, h), fill=bg_col, outline="")
            canvas.create_rectangle((0, r, w, h-r), fill=bg_col, outline="")

            # Border lines
            canvas.create_arc((0, 0, 2*r, 2*r), start=90, extent=90, outline=border_col, style="arc")
            canvas.create_arc((w-2*r-1, 0, w-1, 2*r), start=0, extent=90, outline=border_col, style="arc")
            canvas.create_arc((w-2*r-1, h-2*r-1, w-1, h-1), start=270, extent=90, outline=border_col, style="arc")
            canvas.create_arc((0, h-2*r-1, 2*r, h-1), start=180, extent=90, outline=border_col, style="arc")

            canvas.create_line(r, 0, w-r, 0, fill=border_col)
            canvas.create_line(r, h-1, w-r, h-1, fill=border_col)
            canvas.create_line(0, r, 0, h-r, fill=border_col)
            canvas.create_line(w-1, r, w-1, h-r, fill=border_col)

            canvas.create_text(w // 2, h // 2, text=text, fill=CSS["fg_bold"], font=CSS["font_btn"])

        canvas.bind("<Configure>", lambda e: draw("normal"))
        canvas.bind("<Enter>", lambda e: draw("hover"))
        canvas.bind("<Leave>", lambda e: draw("normal"))
        canvas.bind("<FocusIn>", lambda e: draw("normal"))
        canvas.bind("<FocusOut>", lambda e: draw("normal"))
        canvas.bind("<Button-1>", lambda e: (canvas.focus_set(), command()))
        canvas.bind("<space>", lambda e: command())
        canvas.bind("<Return>", lambda e: command())
        return canvas

    btn_frame = tk.Frame(main_frame, bg=CSS["bg"])
    btn_frame.pack(fill="x")

    btn_no = make_button(btn_frame, "No", choose_no)
    btn_yes = make_button(btn_frame, "Yes", choose_yes)

    btn_no.pack(side="left", expand=True, fill="x", padx=(0, 8))
    btn_yes.pack(side="left", expand=True, fill="x", padx=(8, 0))

    root.bind("<Escape>", lambda e: choose_no())
    root.protocol("WM_DELETE_WINDOW", finish)

    root.update_idletasks()
    width = CSS["window_width"]
    height = root.winfo_reqheight()
    sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
    root.geometry(f"{width}x{height}+{(sw - width) // 2}+{(sh - height) // 2}")

    root.mainloop()
    return result['code']


def ask_user_gui(
    service_name: str, 
    dst_ip: str, 
    port: int | None,
    force_zenity: bool = False, 
    force_tk: bool = False, 
    gui_engine_pref: str = "tkinter",
    prewarm_only: bool = False
) -> int:
    """Determine GUI backend and launch the appropriate user prompt.
    
    Detects the current desktop session environment to set up correct 
    DISPLAY, WAYLAND_DISPLAY, and DBUS variables for privileged processes.
    """
    # Determine target user (desktop user or sudoer)
    user = os.environ.get("FIWU_DESKTOP_USER") or os.environ.get("SUDO_USER")
    display = ":0"
    wayland_display = "wayland-0"
    dbus_address = None

    gui_processes = ['gnome-shell', 'Xorg', 'wayland', 'kwin_wayland', 'xfce4-session', 'lxsession', 'mate-session']
    
    # Search for a running GUI process to extract environment variables
    for proc in _gui_process_infos(gui_processes):
        if proc.info['name'] in gui_processes:
            user = user or proc.info['username']
            if proc.info['environ']:
                env = proc.info['environ']
                display = env.get('DISPLAY', display)
                wayland_display = env.get('WAYLAND_DISPLAY', wayland_display)
                dbus_address = env.get('DBUS_SESSION_BUS_ADDRESS', dbus_address)
            break

    user = user or "root"

    try:
        pw = pwd.getpwnam(user)
        uid = pw.pw_uid
        xdg_runtime_dir = f"/run/user/{uid}"
        dbus_address = dbus_address or f"unix:path=/run/user/{uid}/bus"

        # Determine which GUI engine to use
        if force_zenity:
            gui_engine = "zenity"
        elif force_tk:
            gui_engine = "tkinter"
        else:
            gui_engine = gui_engine_pref

        # startup hook
        if prewarm_only:  
            if gui_engine != "zenity":
                _popup_daemon.warm({"user": user, "display": display, "wayland_display": wayland_display,
                                    "xdg_runtime_dir": xdg_runtime_dir, "dbus_address": dbus_address})
            return 0

        if gui_engine == "zenity":
            return ask_user_zenity(service_name, dst_ip, port, user, display, wayland_display, xdg_runtime_dir, dbus_address)
        else:
            try:
                return ask_user_tkinter(service_name, dst_ip, port, user, display, wayland_display, xdg_runtime_dir, dbus_address)
            except Exception as e:
                logger.error(f"Tkinter execution failed, no popup: {e}")
                return None
    except Exception as e:
        logger.error(f"GUI session detection error: {e}")
        return None