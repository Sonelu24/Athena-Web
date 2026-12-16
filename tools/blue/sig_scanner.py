#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
YARA-Style Web Shell & Malware Signature Engine v2.0 (Blue Team - Threat Hunting & Malware Detection)

Combines five static signature-hunting engines in one zero-dependency tool:
  1. Pure-Python YARA Rule Parser & Compiler (--rules <file.yar>):
     Parses standard YARA .yar / .yara rule files (meta, strings, condition) with text
     strings (nocase, wide/UTF-16LE), hex byte patterns with ?? wildcards, regex rules,
     and safe boolean condition evaluation (any/all/N of them, and/or/not) without yara-python.
  2. 20 Built-In High-Fidelity SOC Detection Rules:
     Detects PHP/JSP/ASPX web shells & polyglots, Bash/Python/Netcat/PowerShell reverse
     shells, ransomware notes & shadow-copy wipers, LSASS/Mimikatz markers, cryptominers,
     and LOLBin download cradles.
  3. Exact Byte-Offset, Line Number & SHA-256 Evidence Extraction:
     Reports hex byte offset (0x00000018), MITRE ATT&CK ID, severity, defanged snippet,
     and full SHA-256 digest for every flagged file.
  4. Concurrent Multi-Threaded Recursive Scanner (-t, --ext, --max-size):
     Scans files or entire directory trees in parallel via ThreadPoolExecutor (strictly read-only).
  5. Multi-Format Reporting (-o, --list-rules):
     Exports findings to JSON (.json), Markdown (.md), or SARIF 2.1.0 (.sarif) for SOC/CI pipelines.

MITRE ATT&CK: T1505.003 (Web Shell), T1027 (Obfuscated Files), T1059 (Command & Scripting),
              T1486 (Data Encrypted for Impact), T1490 (Inhibit System Recovery),
              T1003.001 (LSASS Memory), T1496 (Resource Hijacking)

Static read-only analysis only. Uses only the Python standard library.
"""

import argparse
import hashlib
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

BANNER = r"""
                   :                                                           
           .      t#,      L.                      ,;                   :      
          ;W     ;##W.     EW:        ,ft        f#i              i     Ef     
         f#E    :#L:WE     E##;       t#E      .E#t              LE     E#t    
       .E#f    .KG  ,#D    E###t      t#E     i#W,              L#E     E#t    
      iWW;     EE    ;#f   E#fE#f     t#E    L#D.              G#W.     E#t    
     L##Lffi  f#.     t#i  E#t D#G    t#E  :K#Wfff;           D#K.      E#t fi 
    tLLG##L   :#G     GK   E#t  f#E.  t#E  i##WLLLLt         E#K.       E#t L#j
      ,W#i     ;#L   LW.   E#t   t#K: t#E   .E#L           .E#E.        E#t L#L
     j#E.       t#f f#:    E#t    ;#W,t#E     f#E:        .K#E          E#tf#E:
   .D#j          f#D#;     E#t     :K#D#E      ,WW;      .K#D           E###f  
  ,WK,            G#t      E#t      .E##E       .D#;    .W#G            E#K,   
  EG.              t       ..         G#E         tt   :W##########Wt   EL     
  ,                                    fE              :,,,,,,,,,,,,,.  :      
                                        ,                                      
           [ YARA-Style Web Shell & Malware Signature Engine v2.0 ]
"""

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class CompiledPattern:
    identifier: str
    kind: str  # "text", "hex", "regex"
    regex: re.Pattern[bytes]
    raw: str


@dataclass
class SignatureRule:
    name: str
    severity: str = "MEDIUM"
    mitre: str = "T1027"
    category: str = "Malware"
    description: str = ""
    condition: str = "any of them"
    patterns: list[CompiledPattern] = field(default_factory=list)
    source: str = "built-in"


# ---------------------------------------------------------------------------
# 1. Pure-Python YARA Pattern Compiler & Safe Condition Evaluator
# ---------------------------------------------------------------------------
def compile_hex_pattern(hex_body: str) -> re.Pattern[bytes]:
    """Compiles a YARA hex block like '47 49 46 38 ?? 61 [1-4] 3C 3F' into a byte regex."""
    tokens = hex_body.strip().split()
    parts: list[bytes] = []
    for tok in tokens:
        t = tok.strip()
        if not t:
            continue
        if t == "??":
            parts.append(b".")
        elif re.fullmatch(r"\[\d+(?:-\d+)?\]", t):
            inner = t[1:-1]
            if "-" in inner:
                lo, hi = inner.split("-", 1)
                parts.append(f".{{{lo},{hi}}}".encode("ascii"))
            else:
                parts.append(f".{{{inner}}}".encode("ascii"))
        elif re.fullmatch(r"[0-9A-Fa-f]{2}", t):
            parts.append(re.escape(bytes.fromhex(t)))
        elif re.fullmatch(r"[0-9A-Fa-f]\?", t):
            hi_nibble = int(t[0], 16) << 4
            byte_class = b"[" + b"".join(re.escape(bytes([hi_nibble | i])) for i in range(16)) + b"]"
            parts.append(byte_class)
    if not parts:
        raise ValueError(f"Empty or invalid hex pattern: {hex_body}")
    return re.compile(b"".join(parts), re.DOTALL)


def compile_text_pattern(text: str, nocase: bool = False, wide: bool = False) -> re.Pattern[bytes]:
    """Compiles a YARA text string with optional nocase and UTF-16LE wide modifiers."""
    flags = re.IGNORECASE if nocase else 0
    ascii_pat = re.escape(text.encode("utf-8"))
    if wide:
        wide_pat = re.escape(text.encode("utf-16-le"))
        return re.compile(b"(?:" + ascii_pat + b"|" + wide_pat + b")", flags)
    return re.compile(ascii_pat, flags)


def compile_regex_pattern(expr: str, flags_str: str = "") -> re.Pattern[bytes]:
    """Compiles a YARA /regex/flags pattern into a byte regex."""
    flags = 0
    if "i" in flags_str.lower():
        flags |= re.IGNORECASE
    if "s" in flags_str.lower():
        flags |= re.DOTALL
    return re.compile(expr.encode("utf-8"), flags)


def evaluate_condition(cond_expr: str, matched_ids: set[str], all_ids: list[str]) -> bool:
    """
    Safely evaluates YARA-style condition expressions without eval():
      - 'any of them', 'all of them', '<N> of them'
      - 'any of ($a*)', 'all of ($a*)', '<N> of ($a*)'
      - Boolean combinations with $id, 'and', 'or', 'not', and parentheses.
    """
    expr = re.sub(r"\s+", " ", cond_expr.strip())
    if not expr:
        return bool(matched_ids)

    # Replace YARA quantifiers with boolean literals 'TRUE' / 'FALSE'
    def _eval_quantifier(m: re.Match[str]) -> str:
        quant = m.group(1).lower()
        target = m.group(2).strip()
        if target == "them":
            pool = all_ids
        else:
            inner = target.strip("() ")
            if inner.endswith("*"):
                prefix = inner[:-1]
                pool = [i for i in all_ids if i.startswith(prefix)]
            else:
                pool = [t.strip() for t in inner.split(",") if t.strip()]
        hits = sum(1 for i in pool if i in matched_ids)
        if quant == "any":
            ok = hits >= 1
        elif quant == "all":
            ok = len(pool) > 0 and hits == len(pool)
        elif quant.isdigit():
            ok = hits >= int(quant)
        else:
            ok = False
        return "TRUE" if ok else "FALSE"

    expr = re.sub(
        r"\b(any|all|\d+)\s+of\s+(them|\([^)]+\))",
        _eval_quantifier,
        expr,
        flags=re.I,
    )

    # Tokenize boolean expression
    token_re = re.compile(r"\(|\)|\b(?:and|or|not|TRUE|FALSE)\b|\$[A-Za-z0-9_]+", re.I)
    tokens = token_re.findall(expr)
    if not tokens:
        return bool(matched_ids)

    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos].lower() == "or":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_not()
        while pos < len(tokens) and tokens[pos].lower() == "and":
            pos += 1
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not() -> bool:
        nonlocal pos
        if pos < len(tokens) and tokens[pos].lower() == "not":
            pos += 1
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            return False
        tok = tokens[pos]
        pos += 1
        if tok == "(":
            val = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            return val
        if tok.upper() == "TRUE":
            return True
        if tok.upper() == "FALSE":
            return False
        if tok.startswith("$"):
            return tok in matched_ids
        return False

    return parse_or()


def parse_yara_text(yara_text: str, source_label: str = "custom") -> list[SignatureRule]:
    """Parses YARA-syntax rule blocks into compiled SignatureRule objects."""
    # Strip // and /* */ comments outside string quotes (simple safe pre-clean)
    cleaned = re.sub(r"/\*.*?\*/", "", yara_text, flags=re.DOTALL)
    cleaned = re.sub(r"(?m)^\s*//.*$", "", cleaned)

    rules: list[SignatureRule] = []
    rule_re = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^{]+)?\{(.*?)\n\s*\}", re.DOTALL)

    for m in rule_re.finditer(cleaned):
        rname = m.group(1)
        body = m.group(2)

        meta_sec = ""
        strings_sec = ""
        cond_sec = "any of them"

        # Split sections by meta:, strings:, condition:
        sec_matches = list(re.finditer(r"(?m)^\s*(meta|strings|condition)\s*:", body))
        sections: dict[str, str] = {}
        for idx, sm in enumerate(sec_matches):
            key = sm.group(1).lower()
            start = sm.end()
            end = sec_matches[idx + 1].start() if idx + 1 < len(sec_matches) else len(body)
            sections[key] = body[start:end].strip()

        meta_sec = sections.get("meta", "")
        strings_sec = sections.get("strings", "")
        cond_sec = sections.get("condition", "any of them").strip()

        meta: dict[str, str] = {}
        for mm in re.finditer(r'([A-Za-z0-9_]+)\s*=\s*"([^"]*)"', meta_sec):
            meta[mm.group(1).lower()] = mm.group(2)

        patterns: list[CompiledPattern] = []
        for line in strings_sec.splitlines():
            sline = line.strip()
            if not sline or not sline.startswith("$"):
                continue

            # Text string: $s1 = "foo" nocase wide
            tm = re.match(r'(\$[A-Za-z0-9_]+)\s*=\s*"((?:\\.|[^"\\])*)"(.*)$', sline)
            if tm:
                ident, raw_str, mods = tm.group(1), tm.group(2), tm.group(3).lower()
                unescaped = raw_str.encode("utf-8").decode("unicode_escape")
                patterns.append(
                    CompiledPattern(
                        identifier=ident,
                        kind="text",
                        regex=compile_text_pattern(unescaped, nocase=("nocase" in mods), wide=("wide" in mods)),
                        raw=f'"{raw_str}"',
                    )
                )
                continue

            # Hex signature: $h1 = { 4D 5A ?? 00 }
            hm = re.match(r"(\$[A-Za-z0-9_]+)\s*=\s*\{([^}]+)\}", sline)
            if hm:
                ident, hex_body = hm.group(1), hm.group(2)
                try:
                    patterns.append(
                        CompiledPattern(
                            identifier=ident,
                            kind="hex",
                            regex=compile_hex_pattern(hex_body),
                            raw="{" + hex_body.strip() + "}",
                        )
                    )
                except ValueError:
                    pass
                continue

            # Regex signature: $r1 = /pattern/i
            rm = re.match(r"(\$[A-Za-z0-9_]+)\s*=\s*/(.+)/([ims]*)\s*$", sline)
            if rm:
                ident, expr, rflags = rm.group(1), rm.group(2), rm.group(3)
                try:
                    patterns.append(
                        CompiledPattern(
                            identifier=ident,
                            kind="regex",
                            regex=compile_regex_pattern(expr, rflags),
                            raw=f"/{expr}/{rflags}",
                        )
                    )
                except re.error:
                    pass

        if patterns:
            sev = meta.get("severity", "MEDIUM").upper()
            if sev not in SEV_RANK:
                sev = "MEDIUM"
            rules.append(
                SignatureRule(
                    name=rname,
                    severity=sev,
                    mitre=meta.get("mitre", "T1027"),
                    category=meta.get("category", "Custom YARA"),
                    description=meta.get("description", f"Matched custom YARA rule {rname}"),
                    condition=cond_sec or "any of them",
                    patterns=patterns,
                    source=source_label,
                )
            )

    return rules


def parse_yara_file(rule_path: Path) -> list[SignatureRule]:
    """Reads and compiles a .yar / .yara rule file from disk."""
    content = rule_path.read_text(encoding="utf-8-sig", errors="replace")
    return parse_yara_text(content, source_label=rule_path.name)


# ---------------------------------------------------------------------------
# 2. Built-In 20-Rule SOC Threat Hunting Ruleset (Written in Native YARA Syntax!)
# ---------------------------------------------------------------------------
BUILTIN_YARA_RULESET = r"""
rule PHP_Polyglot_WebShell {
    meta:
        severity = "CRITICAL"
        mitre = "T1505.003"
        category = "Web Shell"
        description = "Image magic header (GIF89a/PNG/JPEG) combined with embedded PHP execution tag"
    strings:
        $gif = { 47 49 46 38 39 61 }
        $png = { 89 50 4E 47 0D 0A 1A 0A }
        $jpg = { FF D8 FF }
        $php = /<\?(?:php)?\s+.*(?:eval|system|shell_exec|passthru|assert|exec)\s*\(/is
    condition:
        ($gif or $png or $jpg) and $php
}

rule PHP_Eval_Base64_Backdoor {
    meta:
        severity = "CRITICAL"
        mitre = "T1505.003"
        category = "Web Shell"
        description = "Obfuscated PHP eval/assert with base64_decode, gzinflate, or str_rot13"
    strings:
        $r1 = /(?:eval|assert)\s*\(\s*(?:gzinflate|gzuncompress|base64_decode|str_rot13|urldecode)\s*\(/i
        $r2 = /preg_replace\s*\(\s*["'][^"']*\/e["']/i
    condition:
        any of them
}

rule PHP_Classic_WebShell_Signature {
    meta:
        severity = "CRITICAL"
        mitre = "T1505.003"
        category = "Web Shell"
        description = "Known classic PHP web shell family markers (c99, r57, b374k, WSO, FilesMan)"
    strings:
        $s1 = "c99shell" nocase
        $s2 = "r57shell" nocase
        $s3 = "b374k" nocase
        $s4 = "WSO_VERSION" nocase
        $s5 = "FilesMan"
    condition:
        any of them
}

rule PHP_Superglobal_Command_Exec {
    meta:
        severity = "CRITICAL"
        mitre = "T1505.003"
        category = "Web Shell"
        description = "Direct OS command execution from HTTP $_GET/$_POST/$_REQUEST/$_COOKIE input"
    strings:
        $r1 = /(?:system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i
    condition:
        any of them
}

rule JSP_Runtime_Exec_WebShell {
    meta:
        severity = "CRITICAL"
        mitre = "T1505.003"
        category = "Web Shell"
        description = "Java/JSP web shell invoking Runtime.getRuntime().exec() or ProcessBuilder from request input"
    strings:
        $s1 = "Runtime.getRuntime().exec("
        $s2 = "new ProcessBuilder("
        $s3 = "request.getParameter("
    condition:
        ($s1 or $s2) and $s3
}

rule ASPX_Cmd_WebShell {
    meta:
        severity = "CRITICAL"
        mitre = "T1505.003"
        category = "Web Shell"
        description = "ASP.NET/ASPX web shell invoking ProcessStartInfo or JScript eval(Request.Item)"
    strings:
        $s1 = "ProcessStartInfo"
        $s2 = "RedirectStandardOutput"
        $s3 = "Request[" nocase
        $r1 = /eval\s*\(\s*Request\.Item\s*\[/i
    condition:
        ($s1 and $s2 and $s3) or $r1
}

rule Bash_DevTcp_Reverse_Shell {
    meta:
        severity = "CRITICAL"
        mitre = "T1059.004"
        category = "Reverse Shell"
        description = "Interactive Bash reverse shell using /dev/tcp or /dev/udp socket redirection"
    strings:
        $r1 = /bash\s+-i\s+>&\s*\/dev\/(?:tcp|udp)\/[^\s\/]+\/\d+/i
        $r2 = /0<&196;exec\s+196<>\/dev\/tcp\//i
    condition:
        any of them
}

rule Python_Pty_Reverse_Shell {
    meta:
        severity = "CRITICAL"
        mitre = "T1059.006"
        category = "Reverse Shell"
        description = "Python reverse shell connecting via socket and spawning interactive /bin/sh via pty"
    strings:
        $s1 = "socket.socket("
        $s2 = "os.dup2("
        $s3 = "pty.spawn("
        $s4 = "subprocess.call([\"/bin/"
    condition:
        $s1 and ($s2 or $s3 or $s4)
}

rule Netcat_Exec_Reverse_Shell {
    meta:
        severity = "HIGH"
        mitre = "T1059.004"
        category = "Reverse Shell"
        description = "Netcat/Ncat shell execution flag (-e /bin/sh or cmd.exe) or mkfifo named-pipe shell"
    strings:
        $r1 = /\bnc(?:at)?\b[^\n]{0,60}\s-(?:e|c)\s+(?:\/bin\/(?:ba)?sh|cmd(?:\.exe)?)/i
        $r2 = /mkfifo\s+\/tmp\/[^\s;]+.*\|\s*(?:\/bin\/)?(?:ba)?sh\s+-i/i
    condition:
        any of them
}

rule PowerShell_Reverse_Shell_Launcher {
    meta:
        severity = "CRITICAL"
        mitre = "T1059.001"
        category = "Reverse Shell"
        description = "PowerShell TCPClient reverse shell or memory-resident IEX download cradle"
    strings:
        $s1 = "Net.Sockets.TCPClient" nocase wide
        $s2 = "GetStream()" nocase wide
        $r1 = /IEX\s*\(\s*\(New-Object\s+Net\.WebClient\)\.DownloadString/i
    condition:
        ($s1 and $s2) or $r1
}

rule PowerShell_Encoded_Hidden_Exec {
    meta:
        severity = "HIGH"
        mitre = "T1027"
        category = "Obfuscation"
        description = "Hidden/bypass PowerShell invocation with Base64 -EncodedCommand payload"
    strings:
        $r1 = /powershell(?:\.exe)?\b[^\n]{0,100}-w(?:indowstyle)?\s+hidden[^\n]{0,100}-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{20,}/i
        $r2 = /powershell(?:\.exe)?\b[^\n]{0,100}-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{32,}/i
    condition:
        any of them
}

rule Ransomware_ShadowCopy_Wipe {
    meta:
        severity = "CRITICAL"
        mitre = "T1490"
        category = "Ransomware"
        description = "Volume Shadow Copy or backup catalog deletion to inhibit system recovery"
    strings:
        $r1 = /vssadmin(?:\.exe)?\s+delete\s+shadows/i
        $r2 = /wmic(?:\.exe)?\s+shadowcopy\s+delete/i
        $r3 = /wbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)/i
        $r4 = /bcdedit(?:\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/i
    condition:
        any of them
}

rule Ransomware_Note_Indicator {
    meta:
        severity = "HIGH"
        mitre = "T1486"
        category = "Ransomware"
        description = "Ransomware demand note phrasing combined with Tor/.onion or cryptocurrency payment instructions"
    strings:
        $a1 = "YOUR FILES HAVE BEEN ENCRYPTED" nocase
        $a2 = "ALL YOUR FILES ARE ENCRYPTED" nocase
        $a3 = "DECRYPT YOUR FILES" nocase
        $b1 = ".onion" nocase
        $b2 = "bitcoin" nocase
        $b3 = "monero" nocase
        $b4 = "decryptor" nocase
    condition:
        any of ($a*) and any of ($b*)
}

rule Mimikatz_LSASS_Credential_Dumper {
    meta:
        severity = "CRITICAL"
        mitre = "T1003.001"
        category = "Credential Access"
        description = "Mimikatz command strings or LSASS MiniDumpWriteDump credential extraction markers"
    strings:
        $s1 = "sekurlsa::logonpasswords" nocase wide
        $s2 = "lsadump::sam" nocase wide
        $s3 = "lsadump::dcsync" nocase wide
        $s4 = "MiniDumpWriteDump" nocase wide
        $s5 = "lsass.exe" nocase wide
    condition:
        $s1 or $s2 or $s3 or ($s4 and $s5)
}

rule Linux_Credential_Key_Harvester {
    meta:
        severity = "HIGH"
        mitre = "T1003.008"
        category = "Credential Access"
        description = "Script harvesting /etc/shadow alongside SSH private keys or AWS credentials"
    strings:
        $s1 = "/etc/shadow"
        $s2 = ".ssh/id_rsa"
        $s3 = ".aws/credentials"
    condition:
        2 of them
}

rule Cryptominer_Stratum_Config {
    meta:
        severity = "HIGH"
        mitre = "T1496"
        category = "Cryptominer"
        description = "Stratum mining pool protocol or XMRig miner configuration indicators"
    strings:
        $s1 = "stratum+tcp://" nocase
        $s2 = "stratum+ssl://" nocase
        $s3 = "xmrig" nocase
        $s4 = "donate-level" nocase
    condition:
        $s1 or $s2 or ($s3 and $s4)
}

rule Curl_Wget_Pipe_To_Shell {
    meta:
        severity = "HIGH"
        mitre = "T1059.004"
        category = "Dropper"
        description = "Remote payload fetched via curl/wget and piped directly into sh/bash"
    strings:
        $r1 = /\b(?:curl|wget)\b[^\n]{0,120}https?:\/\/[^\n|]{3,120}\|\s*(?:sudo\s+)?(?:\/bin\/)?(?:ba)?sh\b/i
    condition:
        any of them
}

rule LOLBin_Remote_Download_Cradle {
    meta:
        severity = "HIGH"
        mitre = "T1105"
        category = "Dropper"
        description = "Windows LOLBin (certutil, bitsadmin, mshta, regsvr32) remote payload retrieval"
    strings:
        $r1 = /certutil(?:\.exe)?\b[^\n]{0,60}-urlcache[^\n]{0,60}-f\s+https?:\/\//i
        $r2 = /mshta(?:\.exe)?\s+https?:\/\/[^\s]+\.hta/i
        $r3 = /regsvr32(?:\.exe)?\b[^\n]{0,60}\/i:https?:\/\/[^\s]+\s+scrobj\.dll/i
    condition:
        any of them
}

rule Reflective_PE_Loader_Marker {
    meta:
        severity = "HIGH"
        mitre = "T1055"
        category = "Defense Evasion"
        description = "Windows process injection / reflective loader API sequence (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)"
    strings:
        $a1 = "VirtualAllocEx" wide
        $a2 = "WriteProcessMemory" wide
        $a3 = "CreateRemoteThread" wide
        $a4 = "NtUnmapViewOfSection" wide
    condition:
        3 of them
}

rule Cron_Systemd_Persistence_Dropper {
    meta:
        severity = "MEDIUM"
        mitre = "T1053.003"
        category = "Persistence"
        description = "Script writing hidden cron jobs or systemd services pointing into /tmp or /dev/shm"
    strings:
        $r1 = /(?:crontab|\/etc\/cron\.)[^\n]{0,120}(?:\/tmp\/|\/dev\/shm\/|curl\s|wget\s)/i
        $r2 = /ExecStart\s*=\s*(?:\/tmp\/|\/dev\/shm\/)/i
    condition:
        any of them
}
"""


def load_rules(custom_file: str | None = None, custom_only: bool = False) -> list[SignatureRule]:
    """Loads built-in SOC rules and optionally appends custom .yar file rules."""
    rules: list[SignatureRule] = []
    if not custom_only:
        rules.extend(parse_yara_text(BUILTIN_YARA_RULESET, source_label="built-in"))
    if custom_file:
        rpath = Path(custom_file)
        if not rpath.is_file():
            raise FileNotFoundError(f"Custom YARA rule file not found: {rpath}")
        rules.extend(parse_yara_file(rpath))
    return rules


# ---------------------------------------------------------------------------
# 3. Scanning Engine (Raw Byte Matching, Offsets, Snippets & SHA-256)
# ---------------------------------------------------------------------------
def _safe_snippet(data: bytes, start: int, end: int) -> str:
    """Extracts a compact, printable, URL-defanged snippet around a match offset."""
    raw = data[start : min(end, start + 90)]
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
    text = re.sub(r"https?://", lambda m: m.group(0).replace("http", "hxxp"), text, flags=re.I)
    return text.strip()


def scan_bytes(data: bytes, label: str, rules: list[SignatureRule], min_sev: str = "LOW") -> dict:
    """Evaluates all compiled SignatureRules against an in-memory byte buffer."""
    min_rank = SEV_RANK.get(min_sev.upper(), 3)
    hits: list[dict] = []

    for rule in rules:
        if SEV_RANK.get(rule.severity, 3) > min_rank:
            continue

        matched_ids: set[str] = set()
        evidence_matches: list[dict] = []

        for pat in rule.patterns:
            m = pat.regex.search(data)
            if m:
                matched_ids.add(pat.identifier)
                line_no = data.count(b"\n", 0, m.start()) + 1
                evidence_matches.append({
                    "string_id": pat.identifier,
                    "offset": m.start(),
                    "offset_hex": f"0x{m.start():08X}",
                    "line": line_no,
                    "snippet": _safe_snippet(data, m.start(), m.end()),
                })

        if matched_ids and evaluate_condition(rule.condition, matched_ids, [p.identifier for p in rule.patterns]):
            first = min(evidence_matches, key=lambda x: x["offset"])
            hits.append({
                "rule": rule.name,
                "severity": rule.severity,
                "mitre": rule.mitre,
                "category": rule.category,
                "description": rule.description,
                "source": rule.source,
                "offset": first["offset"],
                "offset_hex": first["offset_hex"],
                "line": first["line"],
                "snippet": first["snippet"],
                "matched_strings": sorted(matched_ids),
            })

    hits.sort(key=lambda h: (SEV_RANK.get(h["severity"], 9), h["offset"]))
    sha256 = hashlib.sha256(data).hexdigest() if hits else ""
    return {
        "file": label,
        "size_bytes": len(data),
        "sha256": sha256,
        "hits": hits,
    }


def scan_file(path: Path, rules: list[SignatureRule], max_bytes: int, min_sev: str) -> dict | None:
    """Reads a file safely (up to max_bytes) and scans it against loaded rules."""
    try:
        st = path.stat()
        if st.st_size == 0 or st.st_size > max_bytes:
            return None
        data = path.read_bytes()
        return scan_bytes(data, str(path), rules, min_sev=min_sev)
    except Exception:
        return None


def collect_target_files(target: Path, extensions: set[str] | None = None) -> list[Path]:
    """Collects scannable file paths from a single file or recursive directory."""
    if target.is_file():
        return [target]
    files: list[Path] = []
    for root, dirs, filenames in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(root) / fname
            if extensions and fpath.suffix.lower() not in extensions:
                continue
            files.append(fpath)
    return files


# ---------------------------------------------------------------------------
# 4. Built-In Safe In-Memory --demo Mode (Zero Files Written to Disk)
# ---------------------------------------------------------------------------
def build_demo_report(rules: list[SignatureRule]) -> dict:
    """Scans 6 harmless in-memory simulated artifacts so --demo works 100% offline."""
    simulated_artifacts: list[tuple[str, bytes]] = [
        (
            "uploads/avatar_upload.php",
            b"GIF89a\x01\x00<?php /* demo */ @eval(base64_decode('cGhwaW5mbygpOw==')); ?>",
        ),
        (
            "scripts/sync_task.ps1",
            b"# Demo PS launcher\n$c = New-Object Net.Sockets.TCPClient('203.0.113.55',4444); $s = $c.GetStream();\n",
        ),
        (
            "backup/cleanup.bat",
            b"@echo off\nvssadmin.exe delete shadows /all /quiet\nbcdedit /set {default} recoveryenabled no\n",
        ),
        (
            "docs/README_DECRYPT.txt",
            b"YOUR FILES HAVE BEEN ENCRYPTED!\nVisit http://demo-recovery.onion to obtain the decryptor via bitcoin.\n",
        ),
        (
            "public/index.html",
            b"<!DOCTYPE html><html><head><title>Corporate Portal</title></head><body><h1>Welcome</h1></body></html>",
        ),
        (
            "app/config.py",
            b"APP_ENV = 'production'\nDEBUG = False\nALLOWED_HOSTS = ['example.com']\n",
        ),
    ]

    results = [scan_bytes(buf, name, rules) for name, buf in simulated_artifacts]
    flagged = [r for r in results if r["hits"]]
    total_hits = sum(len(r["hits"]) for r in flagged)

    return {
        "target_scope": "Simulated Web/App Server Directory (6 In-Memory Artifacts)",
        "rules_loaded": len(rules),
        "files_scanned": len(results),
        "files_flagged": len(flagged),
        "total_matches": total_hits,
        "findings": flagged,
        "clean_files": [r["file"] for r in results if not r["hits"]],
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


# ---------------------------------------------------------------------------
# 5. Console Output & Multi-Format Exporters (JSON / Markdown / SARIF 2.1.0)
# ---------------------------------------------------------------------------
def print_report(report: dict) -> None:
    """Prints a compact, single-screen Signature Scan report."""
    print(f"[*] Target Scope : {report['target_scope']}")
    print(
        f"[*] Engine Stats : {report['rules_loaded']} Rules Loaded | "
        f"{report['files_scanned']} File(s) Scanned | {report['files_flagged']} Flagged"
    )
    print("=" * 84)

    findings = report["findings"]
    print(f"\n[🚨 Signature Detections ({report['total_matches']} Match(es) across {len(findings)} File(s))]")
    if not findings:
        print("  ✅ Clean scan - zero web shells, reverse shells, or malware signatures matched.")
    else:
        for f in findings[:10]:
            top_sev = f["hits"][0]["severity"]
            print(f"  • [{top_sev:<8}] {f['file']}  (SHA256: {f['sha256'][:16]}...)")
            for idx, h in enumerate(f["hits"][:3]):
                branch = "└─" if idx == min(len(f["hits"]), 3) - 1 else "├─"
                print(
                    f"               {branch} {h['rule']} ({h['mitre']}) @ {h['offset_hex']} (L{h['line']})"
                )
                print(f"                  Snippet: {h['snippet']}")
            if len(f["hits"]) > 3:
                print(f"               └─ (+{len(f['hits']) - 3} additional rule matches in file)")

    clean_count = report["files_scanned"] - report["files_flagged"]
    if clean_count > 0:
        print(f"\n[✅ Verified Clean Files]  {clean_count} file(s) matched 0 signatures.")

    all_hits = [h for f in findings for h in f["hits"]]
    if any(h["severity"] == "CRITICAL" for h in all_hits):
        verdict = "CRITICAL - MALICIOUS SIGNATURES DETECTED"
    elif any(h["severity"] == "HIGH" for h in all_hits):
        verdict = "HIGH - SUSPICIOUS ARTIFACTS FLAGGED"
    elif all_hits:
        verdict = "MEDIUM - REVIEW MATCHED SIGNATURES"
    else:
        verdict = "CLEAN - NO MALICIOUS SIGNATURES FOUND"

    print("\n" + "=" * 84)
    print(f"[!] VERDICT : {verdict} ({report['total_matches']} Match(es))")
    print("=" * 84)


def export_markdown(report: dict) -> str:
    """Exports scan results to a clean Markdown SOC report."""
    lines = [
        "# 🔵 YARA-Style Signature Scan Report",
        "",
        f"- **Target Scope:** `{report['target_scope']}`",
        f"- **Timestamp:** `{report['timestamp']}`",
        f"- **Rules Loaded:** `{report['rules_loaded']}`",
        f"- **Files Scanned / Flagged:** `{report['files_scanned']}` / `{report['files_flagged']}` (`{report['total_matches']}` total matches)",
        "",
        "## Matched Signatures",
        "",
    ]
    if not report["findings"]:
        lines.append("No malicious signatures matched.")
    else:
        lines.extend([
            "| Severity | File | Rule | MITRE | Offset | SHA-256 (Short) |",
            "|---|---|---|---|---|---|",
        ])
        for f in report["findings"]:
            for h in f["hits"]:
                lines.append(
                    f"| **{h['severity']}** | `{f['file']}` | `{h['rule']}` | `{h['mitre']}` | "
                    f"`{h['offset_hex']}` (L{h['line']}) | `{f['sha256'][:16]}` |"
                )
    return "\n".join(lines) + "\n"


def export_sarif(report: dict) -> dict:
    """Exports findings in OASIS SARIF 2.1.0 format for CI/CD and GitHub Code Scanning."""
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    sarif_rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    for f in report["findings"]:
        for h in f["hits"]:
            rid = h["rule"]
            if rid not in sarif_rules:
                sarif_rules[rid] = {
                    "id": rid,
                    "shortDescription": {"text": h["description"] or rid},
                    "properties": {"tags": [h["mitre"], h["category"]], "severity": h["severity"]},
                }
            sarif_results.append({
                "ruleId": rid,
                "level": level_map.get(h["severity"], "warning"),
                "message": {"text": f"{h['description']} (offset {h['offset_hex']}, SHA-256: {f['sha256']})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"].replace("\\", "/")},
                            "region": {"startLine": h["line"]},
                        }
                    }
                ],
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Athena Signature Scanner",
                        "version": "2.0",
                        "rules": list(sarif_rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }


# ---------------------------------------------------------------------------
# 6. CLI Entry Point
# ---------------------------------------------------------------------------
def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="YARA-Style Web Shell & Malware Signature Engine v2.0 (Pure Python Standard Library)"
    )
    parser.add_argument("target", nargs="?", help="File or directory path to scan recursively")
    parser.add_argument("-r", "--rules", help="Path to custom YARA-syntax (.yar / .yara) rule file")
    parser.add_argument("--custom-only", action="store_true", help="Use only --rules file (skip built-in SOC ruleset)")
    parser.add_argument("--list-rules", action="store_true", help="List all loaded detection rules and exit")
    parser.add_argument("--ext", help="Comma-separated file extensions to include (e.g. .php,.ps1,.sh,.txt)")
    parser.add_argument("--max-size", type=float, default=10.0, help="Max file size in MB to scan (default: 10)")
    parser.add_argument(
        "--min-severity", default="LOW", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum severity level to report (default: LOW)",
    )
    parser.add_argument("-t", "--threads", type=int, default=12, help="Concurrent worker threads (default: 12)")
    parser.add_argument("-o", "--output", help="Export results to JSON (.json), Markdown (.md), or SARIF (.sarif)")
    parser.add_argument("--demo", action="store_true", help="Run built-in offline signature scan demonstration")
    args = parser.parse_args()

    try:
        rules = load_rules(custom_file=args.rules, custom_only=args.custom_only)
    except Exception as exc:
        print(f"[!] Error loading rules: {exc}", file=sys.stderr)
        sys.exit(1)

    if args.list_rules:
        print(f"[*] Loaded Signature Rules ({len(rules)} Total)")
        print("=" * 84)
        for r in rules:
            print(f"  • [{r.severity:<8}] {r.name:<34} ({r.mitre:<9}) [{r.category}]")
        print("=" * 84)
        return

    if args.demo:
        report = build_demo_report(rules)
    elif args.target:
        target_path = Path(args.target)
        if not target_path.exists():
            print(f"[!] Target path not found: {target_path}", file=sys.stderr)
            sys.exit(1)

        exts = None
        if args.ext:
            exts = {e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}" for e in args.ext.split(",") if e.strip()}

        files = collect_target_files(target_path, extensions=exts)
        max_bytes = int(max(0.1, args.max_size) * 1024 * 1024)

        def _worker(fp: Path) -> dict | None:
            return scan_file(fp, rules, max_bytes=max_bytes, min_sev=args.min_severity)

        with ThreadPoolExecutor(max_workers=max(1, min(args.threads, len(files) or 1))) as pool:
            raw_results = [res for res in pool.map(_worker, files) if res is not None]

        flagged = [r for r in raw_results if r["hits"]]
        flagged.sort(key=lambda r: (SEV_RANK.get(r["hits"][0]["severity"], 9), r["file"]))
        total_matches = sum(len(r["hits"]) for r in flagged)

        report = {
            "target_scope": str(target_path),
            "rules_loaded": len(rules),
            "files_scanned": len(raw_results),
            "files_flagged": len(flagged),
            "total_matches": total_matches,
            "findings": flagged,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
    else:
        parser.print_help()
        print("\n💡 Tip: Run with --demo, --list-rules, or scan a folder: python sig_scanner.py /var/www/html")
        sys.exit(0)

    print_report(report)

    if args.output:
        out_path = Path(args.output)
        suf = out_path.suffix.lower()
        if suf == ".md":
            out_path.write_text(export_markdown(report), encoding="utf-8")
        elif suf == ".sarif":
            out_path.write_text(json.dumps(export_sarif(report), indent=2), encoding="utf-8")
        else:
            out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[+] Exported signature scan report to {out_path}")


if __name__ == "__main__":
    main()
