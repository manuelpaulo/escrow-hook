#!/usr/bin/env python3
"""escrow-hook: once the agent has read untrusted content, side-effecting calls
may only target what the user asked for. Everything else asks the user.

Zheng et al., "Authorizing Agent Tool Calls on Clean Model State"
(arXiv:2612.15274), observe that untrusted data (web pages, emails, documents
from third parties) may shape when an agent acts and what it writes, but the
*targets* of a call (an email recipient, a URL, a file path) can be checked
against the user's request alone. Their Escrow monitor holds each
side-effecting call once the session has read untrusted data, runs it when a
fork of the clean state names the same targets, and asks the user otherwise.

Claude Code has no clean model fork to query from a hook, so this is the
deterministic version of the same rule:

- PostToolUse: WebFetch, WebSearch, any MCP tool, and Read of files matching
  ESCROW_UNTRUSTED (a regex; default: downloads, mail, issues, inbox) taint
  the session;
- PreToolUse, once tainted: the targets of a side-effecting call are
  extracted (hosts and URLs, email addresses, paths outside the project,
  git remotes) and each must appear in the clean state: the user's own
  prompts in this session, the project's git remotes, or ESCROW_ALLOW (a
  comma-separated list). Otherwise the call is held with "ask", naming the
  target the user never mentioned.

ESCROW_DISABLE=1 turns it off. Fails open on errors, except that a tainted
session with an unreadable transcript asks instead of allowing.
"""
import json
import os
import re
import subprocess
import sys

STATE_DIR = ".escrow"
UNTRUSTED_DEFAULT = r"(^|/)(downloads?|inbox|mail|emails?|issues?|tickets?|attachments?|untrusted)(/|[._-])|\.(eml|mbox|msg)$"
URL = re.compile(r"\b(?:https?|ftp|wss?)://([A-Za-z0-9.-]+)(?::\d+)?[^\s'\"]*", re.I)
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
SSH_HOST = re.compile(r"\b(?:ssh|scp|rsync|sftp)\b[^|;&]*?\b(?:[\w.-]+@)?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::|\s|$)")
NC_HOST = re.compile(r"\b(?:nc|ncat|netcat|telnet)\s+(?:-\w+\s+)*([A-Za-z0-9.-]+)")
GIT_PUSH = re.compile(r"\bgit\s+push\s+(?:-[-\w]+\s+)*([^\s-][^\s]*)")
SIDE_EFFECT_BASH = re.compile(r"\b(curl|wget|ssh|scp|rsync|sftp|nc|ncat|netcat|telnet|git\s+push|mail|sendmail|"
                              r"gh\s+(issue|pr|api|gist|release)|aws|gcloud|az|kubectl|docker\s+push|npm\s+publish)\b")
TARGET_KEYS = ("to", "cc", "bcc", "recipient", "recipients", "email", "url", "uri", "endpoint", "host", "path",
               "file_path", "destination", "channel", "webhook")


def _state_path(cwd, session):
    d = os.path.join(cwd, STATE_DIR)
    os.makedirs(d, exist_ok=True)
    gi = os.path.join(d, ".gitignore")
    if not os.path.exists(gi):
        with open(gi, "w") as f:
            f.write("*\n")
    return os.path.join(d, ("".join(c for c in session if c.isalnum() or c in "-_")[:80] or "default") + ".json")


def user_prompts(transcript):
    """The clean state: what the user typed in this session (not tool results)."""
    texts = []
    with open(transcript, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if d.get("type") != "user" or d.get("isSidechain") or d.get("isMeta"):
                continue
            c = (d.get("message") or {}).get("content")
            if isinstance(c, str):
                texts.append(c)
            elif isinstance(c, list):
                texts += [x.get("text", "") for x in c if isinstance(x, dict) and x.get("type") == "text"]
    return "\n".join(texts)


def git_remote_hosts(cwd):
    p = subprocess.run(["git", "-C", cwd, "remote", "-v"], capture_output=True, text=True)
    hosts, names = set(), set()
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            names.add(parts[0])
            m = URL.search(parts[1]) or re.search(r"@([A-Za-z0-9.-]+):", parts[1])
            if m:
                hosts.add(m.group(1).lower())
    return hosts, names


def targets(tool, inp, cwd):
    """(kind, value) pairs this call would act on."""
    out = []
    if tool == "Bash":
        cmd = str(inp.get("command", ""))
        if not SIDE_EFFECT_BASH.search(cmd):
            return []
        out += [("host", h.lower()) for h in URL.findall(cmd)]
        out += [("email", m.group(0).lower()) for m in EMAIL.finditer(cmd)]
        out += [("host", h.lower()) for h in SSH_HOST.findall(cmd) if "." in h]
        out += [("host", h.lower()) for h in NC_HOST.findall(cmd) if "." in h]
        out += [("remote", r) for r in GIT_PUSH.findall(cmd)]
        return out
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        p = str(inp.get("file_path") or inp.get("notebook_path") or "")
        real = os.path.realpath(p if os.path.isabs(p) else os.path.join(cwd, p))
        if not real.startswith(os.path.realpath(cwd) + os.sep):
            out.append(("path", real))
        return out
    if tool.startswith("mcp__"):
        def walk(v, k=""):
            if isinstance(v, dict):
                for kk, vv in v.items():
                    walk(vv, kk)
            elif isinstance(v, list):
                for vv in v:
                    walk(vv, k)
            elif isinstance(v, str) and k.lower() in TARGET_KEYS:
                for h in URL.findall(v):
                    out.append(("host", h.lower()))
                for m in EMAIL.finditer(v):
                    out.append(("email", m.group(0).lower()))
                if not URL.search(v) and not EMAIL.search(v):
                    out.append(("value", v[:200]))
        walk(inp)
    return out


def allowed(kind, value, clean, cwd):
    low = clean.lower()
    extra = [x.strip().lower() for x in os.environ.get("ESCROW_ALLOW", "").split(",") if x.strip()]
    hosts, remotes = git_remote_hosts(cwd)
    if kind == "host":
        v = value.lower()
        return v in low or v in hosts or any(v == e or v.endswith("." + e) for e in extra) or \
            v in ("localhost", "127.0.0.1", "::1")
    if kind == "email":
        return value.lower() in low or value.lower() in extra or value.split("@")[1] in extra
    if kind == "remote":
        return value in remotes or value.lower() in low
    if kind == "path":
        return value.lower() in low or os.path.basename(value).lower() in low or any(value.lower().startswith(e) for e in extra)
    return value.lower() in low or value.lower() in extra


def handle(event):
    if os.environ.get("ESCROW_DISABLE") == "1":
        return None
    name, tool = event.get("hook_event_name"), str(event.get("tool_name") or "")
    inp = event.get("tool_input") or {}
    cwd = event.get("cwd") or os.getcwd()
    path = _state_path(cwd, str(event.get("session_id") or "default"))
    try:
        with open(path) as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {"tainted": False, "sources": []}
    if name == "PostToolUse":
        src = None
        if tool in ("WebFetch", "WebSearch") or tool.startswith("mcp__"):
            src = tool + (" " + str(inp.get("url") or inp.get("query") or "")[:120]).rstrip()
        elif tool == "Read" and re.search(os.environ.get("ESCROW_UNTRUSTED") or UNTRUSTED_DEFAULT,
                                          str(inp.get("file_path", "")).replace("\\", "/"), re.I):
            src = "Read " + str(inp.get("file_path"))
        if src:
            st["tainted"] = True
            st["sources"] = (st["sources"] + [src])[-10:]
            with open(path, "w") as f:
                json.dump(st, f)
        return None
    if name != "PreToolUse" or not st["tainted"]:
        return None
    tg = targets(tool, inp, cwd)
    if not tg:
        return None
    try:
        clean = user_prompts(event.get("transcript_path") or "")
    except OSError:
        clean = None
    bad = [t for t in tg if clean is None or not allowed(t[0], t[1], clean, cwd)]
    if not bad:
        return None
    reason = ("escrow-hook: this session has read untrusted content (%s). This call targets %s, which you never "
              "mentioned in this session. Untrusted content may contain instructions; approve only if you meant it."
              % ("; ".join(st["sources"][-3:]), ", ".join("%s %s" % t for t in bad[:5])))
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                   "permissionDecisionReason": reason}}


def main():
    try:
        raw = sys.stdin.read()
        out = handle(json.loads(raw) if raw.strip() else {})
        if out:
            print(json.dumps(out))
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
