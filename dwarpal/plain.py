"""The positive model: what a launcher that arrives from outside may contain.

Attack patterns can be varied forever, so the rules in rules.py will always
miss some. This module asks the opposite question: is the command nothing more
than "start an installed program"? Anything else is reported.
"""
import re
import shlex
from pathlib import Path

from . import desktop

INSTALLED = re.compile(r"^/(?:usr/(?:s?bin|games|lib|lib64|libexec|share|local/s?bin)|s?bin|opt|snap)/(?!.*/\.\.?/)[\w./+@-]+$")
# Programs whose purpose is to run other things, change the system, or fetch files.
GENERAL = re.compile(
    r"^(?:(?:ba|da|z|k|c|tc|fi)?sh|busybox|python[\d.]*|perl[\d.]*|ruby[\d.]*|node(?:js)?|php[\d.]*|lua[\d.]*|tclsh|wish|java|mono|wine\d*|"
    r"[gmn]?awk|sed|find|xargs|nohup|setsid|timeout|nice|stdbuf|script|expect|systemd-run|systemctl|at|batch|crontab|"
    r"sudo|su|pkexec|gksu\w*|kdesu\w*|curl|wget|aria2c|nc|ncat|netcat|socat|ssh|scp|sftp|ftp|tftp|rsync|git|"
    r"xdg-open|gio|exo-open|kde-open5?|gvfs-open|dbus-send|gdbus|busctl|gsettings|dconf|xdotool|ydotool|"
    r"pip[\d.]*|pipx|npm|npx|gem|cargo|flatpak|snap|apt|apt-get|dpkg|rpm|dnf|gdebi\w*|tar|unzip|7z\w*|make|gcc|gdb|openssl|dd|cp|mv|ln|install)$")
SAFE_ENV = re.compile(r"^(?:GTK|GDK|QT|KDE|XDG|LC|LANG|LANGUAGE|SDL|GSK|CLUTTER|MOZ_ENABLE|UBUNTU|BAMF|DESKTOP|STARTUP|WEBKIT|LIBGL)\w*=[\w.,:@/-]*$")
SAFE_ARG = re.compile(r"^(?:%[fFuUick]|-{1,2}[\w][\w-]*(?:=(?:%[fFuUick]|[\w.,:+@-]*))?|[\w.,:+@=-]+|-|--)$")
FILE_LIKE = re.compile(r"\.(?:sh|bash|py|pl|rb|js|jar|exe|msi|bat|deb|rpm|so|bin|run|appimage|desktop|zip|tar|gz|7z|vsix|xpi|crx|"
                       r"pdf|docx?|docm|xlsx?|xlsm|pptx?|odt|ods|html?|svg|dat|txt|iso|img)$", re.I)


def problem(command, menu=None):
    """Return why a command is not plain, or None when it is."""
    try:
        words = shlex.split(command)
    except ValueError:
        return "the command cannot be parsed"
    if words and words[0].rsplit("/", 1)[-1] == "env":
        words = words[1:]
        while words and "=" in words[0]:
            if not SAFE_ENV.match(words[0]):
                return f"sets {words[0].split('=')[0]}"
            words = words[1:]
    if not words:
        return "no program named"
    program, args = words[0], words[1:]
    name = program.rsplit("/", 1)[-1]
    if "/" in program and not INSTALLED.match(program):
        return f"{program} is not in a system folder"
    if GENERAL.match(name):
        # An interpreter is fine when it runs a script that was installed.
        if re.match(r"(?:(?:ba|da)?sh|python|perl|ruby|java|mono|node)", name) and args and INSTALLED.match(args[0]):
            args = args[1:]
        elif name in ("pkexec",) and args and INSTALLED.match(args[0]) and not GENERAL.match(args[0].rsplit("/", 1)[-1]):
            args = args[1:]
        else:
            return f"{name} can run or fetch anything"
    elif menu is not None and name not in menu:
        return f"{name} has no menu entry on this computer"
    for a in args:
        value = a.split("=", 1)[-1]
        if INSTALLED.match(value) and not GENERAL.match(value.rsplit("/", 1)[-1]):
            continue
        if not SAFE_ARG.match(a) or "%k" in a:
            return f"unusual argument {a[:60]}"
        if FILE_LIKE.search(a) or GENERAL.match(value):
            return f"argument names a file or command: {a[:60]}"
    return None


def check(launcher, menu=None):
    kind = launcher.keys.get("Type", "Application")
    if kind == "Link":
        return "a link, not a program"
    if not launcher.commands:
        return None
    for c in launcher.commands:
        why = problem(c, menu)
        if why:
            return why
    return None


def installed_menu(folders=("/usr/share/applications", "/usr/local/share/applications")):
    """Programs that already have a system menu entry on this computer."""
    out = set()
    for f in folders:
        for p in Path(f).glob("*.desktop"):
            try:
                for c in desktop.parse(p.read_bytes()).commands:
                    w = shlex.split(c)
                    out.update(w[:1])
            except (OSError, ValueError):
                pass
    return {w.rsplit("/", 1)[-1] for w in out}
