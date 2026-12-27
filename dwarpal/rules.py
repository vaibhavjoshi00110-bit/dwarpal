"""Detection rules. Each one is small, explained, and mapped to MITRE ATT&CK."""
import re
from collections import namedtuple

Rule = namedtuple("Rule", "weight attack en hi")

RULES = {
 "MASQ-EXT": Rule(40, "T1036.007", "The file is a program shortcut but its name pretends to be a document.",
    "यह प्रोग्राम शॉर्टकट है, पर नाम दस्तावेज़ जैसा दिखाया गया है।"),
 "MASQ-ICON": Rule(20, "T1036.008", "It shows a document icon but runs a command.",
    "आइकन दस्तावेज़ का है, पर यह कमांड चलाता है।"),
 "MASQ-UNICODE": Rule(40, "T1036.002", "The name contains invisible or direction-changing characters.",
    "नाम में छिपे हुए या दिशा बदलने वाले अक्षर हैं।"),
 "SHELL": Rule(10, "T1059.004", "It runs an inline shell or script command.",
    "यह सीधे शेल/स्क्रिप्ट कमांड चलाता है।"),
 "DOWNLOAD": Rule(20, "T1105", "It downloads something from the network.",
    "यह नेटवर्क से कुछ डाउनलोड करता है।"),
 "FETCH-RUN": Rule(35, "T1204.002", "It downloads something and then runs it.",
    "यह कुछ डाउनलोड करके उसे चलाता है।"),
 "DECODER": Rule(20, "T1140", "It decodes hidden data while running.",
    "यह चलते समय छिपा डेटा डिकोड करता है।"),
 "HIDDEN-CMD": Rule(35, "T1027.010", "A readable command was found hidden under one or more encodings.",
    "एन्कोडिंग की परतों के नीचे छिपी कमांड मिली।"),
 "PIPE-SHELL": Rule(30, "T1059.004", "It feeds processed data straight into a command shell.",
    "यह तैयार किए गए डेटा को सीधे कमांड शेल में भेजता है।"),
 "NEIGHBOUR": Rule(30, "T1204.002", "It runs a program from the same folder instead of an installed one.",
    "यह इंस्टॉल किए प्रोग्राम के बजाय उसी फ़ोल्डर का प्रोग्राम चलाता है।"),
 "RUNS-HIDDEN": Rule(35, "T1564.001", "The program it starts sits in a hidden or temporary folder.",
    "यह जो प्रोग्राम चलाता है वह छिपे या अस्थायी फ़ोल्डर में है।"),
 "INLINE-CODE": Rule(30, "T1059", "It carries its own program code inside the shortcut and uses it to run system commands.",
    "शॉर्टकट के अंदर ही प्रोग्राम कोड है, जो सिस्टम कमांड चलाता है।"),
 "GLOB-CMD": Rule(30, "T1027.010", "A command name is disguised with wildcard characters.",
    "कमांड का नाम वाइल्डकार्ड अक्षरों से छिपाया गया है।"),
 "REMOTE-LINK": Rule(30, "T1204.001", "The shortcut opens a file on another computer.",
    "यह शॉर्टकट दूसरे कंप्यूटर की फ़ाइल खोलता है।"),
 "INSTALLS": Rule(30, "T1204.002", "It installs a loose package file with administrator rights.",
    "यह एडमिन अधिकार से अलग से मिली पैकेज फ़ाइल इंस्टॉल करता है।"),
 "REMOTE-CTRL": Rule(35, "T1219", "It gives another computer control of this one.",
    "यह दूसरे कंप्यूटर को इस कंप्यूटर का नियंत्रण देता है।"),
 "NOT-PLAIN": Rule(30, "T1204.002", "It arrived from outside and does more than start an installed program.",
    "यह बाहर से आया है और इंस्टॉल किए प्रोग्राम को खोलने से ज़्यादा कुछ करता है।"),
 "UNUSUAL": Rule(30, "T1204.002", "The trained model has not seen a normal shortcut that works like this.",
    "प्रशिक्षित मॉडल ने ऐसा सामान्य शॉर्टकट पहले नहीं देखा।"),
 "HIDDEN-PATH": Rule(15, "T1564.001", "It uses a hidden or temporary file as a program.",
    "यह छिपी या अस्थायी फ़ाइल को प्रोग्राम की तरह इस्तेमाल करता है।"),
 "DECOY": Rule(20, "T1204.002", "It opens a document or web page while another command runs.",
    "यह दस्तावेज़ दिखाकर साथ में दूसरी कमांड चलाता है।"),
 "PADDING": Rule(20, "T1027.001", "The file is stuffed with junk data to hide the real command.",
    "असली कमांड छिपाने के लिए फ़ाइल में बेकार डेटा भरा है।"),
 "EMBEDDED-ELF": Rule(50, "T1027.009", "A Linux program is hidden inside the file as text.",
    "फ़ाइल के अंदर टेक्स्ट के रूप में Linux प्रोग्राम छिपा है।"),
 "PERSIST": Rule(25, "T1547", "It installs something that starts again by itself.",
    "यह ऐसा कुछ लगाता है जो अपने-आप फिर शुरू हो जाता है।"),
 "RAW-IP": Rule(10, "T1071.001", "It contacts a bare IP address instead of a named site.",
    "यह वेबसाइट के नाम के बजाय सीधे IP पते से जुड़ता है।"),
 "TRUST-BYPASS": Rule(30, "T1553", "It marks a launcher as trusted without asking the user.",
    "यह उपयोगकर्ता से पूछे बिना लॉन्चर को भरोसेमंद बना देता है।"),
 "DEFENCE-OFF": Rule(30, "T1562.001", "It tries to turn off a protection or erase history.",
    "यह सुरक्षा बंद करने या इतिहास मिटाने की कोशिश करता है।"),
 "ELF-MASQ": Rule(60, "T1036.008", "A Linux program is named like a document.",
    "Linux प्रोग्राम को दस्तावेज़ जैसा नाम दिया गया है।"),
 "PDF-ACTIVE": Rule(30, "T1204.002", "The PDF contains active content (script, launch action or attached file).",
    "PDF में सक्रिय सामग्री (स्क्रिप्ट, लॉन्च या जुड़ी फ़ाइल) है।"),
 "OFFICE-MACRO": Rule(40, "T1204.002", "The Office file contains macros.",
    "Office फ़ाइल में मैक्रो हैं।"),
 "AUTO-HIDDEN": Rule(40, "T1547", "An automatic start entry points to a hidden or temporary program.",
    "अपने-आप शुरू होने वाली एंट्री छिपे या अस्थायी प्रोग्राम पर जाती है।"),
 "AUTO-MINUTE": Rule(15, "T1053.003", "A scheduled job runs every minute.",
    "निर्धारित काम हर मिनट चलता है।"),
}

DOC_EXT = r"(?:pdf|docx?|xlsx?|pptx?|odt|ods|odp|rtf|txt|csv|jpe?g|png|zip)"
DOC_NAME = re.compile(r"\." + DOC_EXT + r"\s*$", re.I)
DOC_ICON = re.compile(r"pdf|x-office|office-document|libreoffice|(?:text|document)-x|spreadsheet|"
                      r"presentation|application-(?:vnd|msword)|^document$", re.I)
# Direction overrides are never needed in a file name. Zero-width joiners are:
# Hindi, Telugu, Persian and other scripts use them for correct spelling, so
# they only count when they sit next to plain Latin letters.
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]|(?<=[A-Za-z0-9.])[\u200b-\u200d\u2060\ufeff]|[\u200b-\u200d\u2060\ufeff](?=[A-Za-z0-9.])")

_I = re.I
SHELL = re.compile(r"\b(?:ba|da|z|k)?sh\s+(?:-\w{1,20}\s+){0,6}-\w*c\b|\b(?:python[\d.]*|perl|ruby|node|php)\s+-[ceEr]\b|\beval\b", _I)
DOWNLOAD = re.compile(r"\b(?:curl|wget|aria2c)\b[^|;&\n]{0,400}?(?:https?:|ftp:|\$|\d+\.\d+\.\d+\.\d+|[\w-]+\.[a-z]{2,}/)|"
                      r"urllib\.request|(?-i:urlopen|URI\.open)|requests\.get|/dev/tcp/|\bgio\s+(?:cat|copy)\s+[^|;&\n]{0,80}?(?:https?|ftp|smb|sftp):|\b(?:nc|ncat|netcat)\s+(?:-\w+\s+){0,4}[\w.-]+\s+\d+", _I)
RUNS = re.compile(r"\|\s*(?:sudo\s+)?(?:/\S{0,60}/)?(?:busybox\s+)?(?:(?:ba|da|z|k)?sh|python[\d.]*|perl)\b|"
                  r"\bchmod\s+(?:-\w{1,20}\s+){0,6}(?:[augo]*\+\w*x|0?[1-7]?[1357][0-7]{2})\b|"
                  r"\beval\b|\bexec\(|\b(?:(?:ba|da)?sh|python[\d.]*|perl)\s+<\(|(?:^|[;&]\s*)(?:ba|da)?sh\s+(?:/tmp|/var/tmp|/dev/shm|~|\$HOME)/", _I)
DECODER = re.compile(r"\bbase(?:64|32)\s+(?:-\w{1,20}\s+){0,6}(?:-\w*[dD]|--decode)|\bxxd\s+(?:-\w{1,20}\s+){0,6}-r|"
                     r"a85decode|b64decode|unhexlify|fromhex|\bopenssl\s+(?:enc|base64|aes)[^|;\n]{0,200}?\s-d\b|"
                     r"zlib\.decompress", _I)
_HIDDEN = (r"(?:(?:/var)?/tmp/|/dev/shm/|(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/root)/(?:[\w.-]{1,80}/){0,8}\."
           r"(?!local/share/(?:applications|flatpak|Steam)|local/bin|nix-profile|cargo|steam|wine)[\w-])")
HIDDEN_PATH = re.compile(_HIDDEN)
HIDDEN_PROG = re.compile(r"^\s*(?:(?:\S*/)?(?:ba|da)?sh\s+(?:-c\s+)?|(?:\S*/)?python[\d.]*\s+|\S*nohup\s+|\S*env\s+)?[\"']?" + _HIDDEN)
VIEWER = re.compile(r"\b(?:xdg-open|gio\s+open|exo-open|kde-open5?|firefox|google-chrome|chromium|evince|okular|"
                    r"atril|xreader|libreoffice|soffice|eog)\b[^;&|\n]{0,400}?(?:https?:|\.pdf|\.docx?|\.pptx?|\.xlsx?|\$)", _I)
CHAINED = re.compile(r"[;&|\n]\s*\S")
PIPE_SHELL = re.compile(r"\|\s*(?:/\S{0,60}/)?(?:busybox\s+)?(?:ba|da|z|k)?sh\b\s*(?:[\"'&;)]|$)", re.M)
NEIGHBOUR = re.compile(r"^\s*(?:(?:\S{0,60}/)?(?:xterm|x-terminal-emulator|gnome-terminal|konsole|\w{1,12}-?terminal)\s+(?:-\w+\s+){0,3}(?:-e|-x|--)\s+)?(?:\S{0,60}/)?(?:(?:ba|da|z|k)?sh|python[\d.]*|perl|env)?\s*[\"']?\.{1,2}/[\w.]|%k\b", re.M)
INLINE_CODE = re.compile(r"\b(?:python[\d.]*|perl|ruby|node|php|lua)\s+(?:-\w+\s+){0,3}-[ceEr]\b.{0,4000}?(?:\bos\.(?:system|popen|exec\w*)|\bsubprocess\b|\bsystem\s*\(|\bexec\s*\(|\beval\s*\(|child_process)", re.S)
GLOB_CMD = re.compile(r"(?:^|[;&|(\"'\s])/(?:usr/)?s?bin/\w*[?*\[][\w?*\[\]]*\s|(?:^|[;&|]\s*)\w+[?*]\w+\s+[+\w/.-]", re.M)
INSTALLS = re.compile(r"\b(?:pkexec|sudo|gksu\w*)\s+(?:\S{0,40}/)?(?:dpkg\s+-i|apt(?:-get)?\s+(?:-\w+\s+){0,3}install\s+(?:-\w+\s+){0,3}\S*/|rpm\s+-\w*[iU])", re.I)
REMOTE_CTRL = re.compile(r"\bx11vnc\b[^;&|\n]{0,200}?\s-connect\b|\b(?:nc|ncat|netcat)\b[^;&|\n]{0,100}?\s-\w*[ec]\s*\S*sh\b|\bsocat\b[^;&|\n]{0,200}?exec:|\bssh\b[^;&|\n]{0,200}?\s-\w*R\s*\S*\d+:|\bmkfifo\b.{0,200}?\bnc\b", re.I)
PERSIST = re.compile(r"\bcrontab\s+(?:-(?!l)|/|<)|>\s*/etc/cron|/etc/cron\.\w+/\S|\bsystemctl\s+(?:--\w{1,20}\s+){0,6}(?:enable|link)\b|"
                     r"\.config/autostart/|\.config/systemd/user/|>>\s*\S*\.(?:bashrc|profile|bash_profile|zshrc)", _I)
RAW_IP = re.compile(r"(?:https?|wss?|ftp)://(?!127\.|0\.0\.0\.0)\d{1,3}(?:\.\d{1,3}){3}|/dev/tcp/\d")
TRUST = re.compile(r"metadata::(?:trusted|xfce-exe-checksum)", _I)
DEFENCE = re.compile(r"\bsetenforce\s+0|\bufw\s+disable|\b(?:systemctl|service)\s+(?:stop|disable|mask)\s+\S*(?:clam|audit|apparmor|falco|firewall)|"
                     r"\bhistory\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null", _I)
COMMANDY = re.compile(r"\b(?:curl|wget|bash|sh|chmod|eval|python3?|nohup|crontab|systemctl|xxd|base64|mkfifo|nc|perl)\b|https?://|/dev/tcp|/tmp/")


def mixed_scripts(name):
    """True when one word mixes Latin with look-alike Cyrillic or Greek letters."""
    return any(re.search("[A-Za-z]", w) and re.search("[\u0370-\u03ff\u0400-\u04ff]", w) for w in re.split(r"[\s\-_/()]+", name))


def command_hits(text):
    """Rules that fire on a piece of shell text."""
    hits = {}

    def hit(rule, match):
        if match and rule not in hits:
            hits[rule] = " ".join(match.group().split())[:160]

    hit("SHELL", SHELL.search(text))
    hit("DOWNLOAD", DOWNLOAD.search(text))
    hit("DECODER", DECODER.search(text))
    hit("HIDDEN-PATH", HIDDEN_PATH.search(text))
    hit("PERSIST", PERSIST.search(text))
    hit("RAW-IP", RAW_IP.search(text))
    hit("TRUST-BYPASS", TRUST.search(text))
    hit("DEFENCE-OFF", DEFENCE.search(text))
    hit("INLINE-CODE", INLINE_CODE.search(text))
    hit("GLOB-CMD", GLOB_CMD.search(text))
    hit("INSTALLS", INSTALLS.search(text))
    hit("REMOTE-CTRL", REMOTE_CTRL.search(text))
    hit("PIPE-SHELL", PIPE_SHELL.search(text))
    runs = RUNS.search(text)
    if "DOWNLOAD" in hits:
        hit("FETCH-RUN", runs)
    viewer = VIEWER.search(text)
    if viewer and CHAINED.search(text) and (runs or "DOWNLOAD" in hits or "DECODER" in hits):
        hit("DECOY", viewer)
    return hits
