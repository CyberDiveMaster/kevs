"""Keyword rules behind the viewer's two trial columns, Attack type and
Affected if. No network, no state: build.py hands each CVE's wording (as
cached by fetch_cve_metadata.py) to attack_type() and affected_if() and
ships what they return.

Both columns are a trial that may be dropped again. Everything they need
lives in this file, in the three text fields fetch_cve_metadata.py keeps
for it (title / description / cwes), in a few lines of build.py and in
the parts of docs/js/app.js marked "trial columns".

These are rules, not judgement: they look for phrases and CVSS values and
know nothing they aren't told. Where the wording does not say, the answer
is "not stated" rather than a guess -- except for the few inferences
spelled out below, which carry "(likely)".

- Attack type says what the attacker gets (code execution, privilege
  escalation, ...). Four web techniques keep their own name instead,
  because that is how they are known and their effect is not one of the
  others: XSS, CSRF, SQL injection, SSRF. A description that names
  several effects ("execute arbitrary code or cause a denial of service")
  gets the first that matches in ATTACK_TYPE_RULES, which is ordered
  worst first.
- Affected if says what has to be true of the reader's own environment:
  something of theirs is reachable over the network (and then over which
  protocol and, for web interfaces, whether it is the management side or
  the side users see), someone has to open something, the attacker must
  already be on the machine, or the flaw is in a component built into
  their own application.
"""
import re

# ---------------------------------------------------------------- Attack type

ATTACK_TYPES = [
    "Code execution", "Privilege escalation", "Auth bypass", "File write / upload", "Path traversal",
    "SQL injection", "Information disclosure", "SSRF", "XSS", "CSRF", "Security feature bypass", "Spoofing",
    "Denial of service", "Memory corruption",
]

# Checked in this order; the first that matches is the answer.
ATTACK_TYPE_RULES = [
    # Named web techniques first: "CSRF ... to execute commands" is CSRF.
    ("CSRF", r"cross[- ]site request forgery|\bcsrf\b"),
    ("SQL injection", r"sql injection|\bsqli\b|arbitrary sql|sql (commands?|statements?|queries|query)"),
    ("SSRF", r"server[- ]side request forgery|\bssrf\b"),
    ("XSS", r"cross[- ]site scripting|\bxss\b|web script or html|script injection|html injection"),
    ("Code execution",
     r"execut\w* (of )?(arbitrary |malicious |remote |system |shell |os |php |unauthorized |attacker[- ]\w+ )*(code|commands?|programs?|binaries|payloads?)"
     r"|remote code execution|remote command execution|\brce\b|(command|code|template|expression|ognl|object|eval|jndi) injection"
     r"|inject\w* (arbitrary )?(os |shell |system )?commands?|run (arbitrary|malicious)|arbitrary (code|command) execution|os command"
     r"|operating system commands?"
     r"|deserializ|web ?shell|remote file inclu|file inclusion|load\w* (arbitrary|malicious) (\w+ )?(libraries|library|dlls?|modules?|code)"
     r"|execute (arbitrary )?php|code execution|command execution"
     # "allows remote attackers to gain root access" is a takeover from outside, not a local step up.
     r"|remote attackers? to (gain|obtain) (root|administrat\w+|system)([- ]level)? (access|privileges)"),
    ("Privilege escalation",
     r"gain\w* (elevated |root |system |administrat\w+ |higher |kernel )*privileges|elevat\w+ (of |their |the )?privileges?"
     r"|escalat\w+ (of |their |the )?privileges?|privilege escalation|privilege elevation|gain root|local privilege|sandbox escape"
     r"|escape (the |from the )?sandbox|obtain (root|system|administrat\w+) (access|privileges)"),
    ("Auth bypass",
     r"bypass\w* (the |of |for )?(authentication|login|authorization|access control|access restrictions)|authentication bypass"
     r"|(missing|improper|incorrect|broken|insufficient|weak) (authentication|authorization|access control)|authorization bypass"
     r"|hard-?coded (credentials?|passwords?|keys?|accounts?)|default (credentials?|passwords?|accounts?)|unauthorized access"
     r"|access control|gain (administrative |admin |unauthorized |full )access|forge\w* (a |an )?(session|cookie|token)"
     r"|password reset|account takeover|take over (any |arbitrary |an )?(user )?accounts?|log ?in as (any|an arbitrary|another|admin)"
     r"|without (proper )?authorization|unauthenticated (admin|administrative) access|authentication is not required"
     r"|create (an? )?(new )?(admin|administrat\w+|arbitrary|rogue) (user|account)"
     # A certificate is how the other end proves who it is: getting past
     # its validation is getting past authentication (CWE-295 sits under
     # CWE-287, Improper Authentication). A signature on data is another
     # matter, and stays with Security feature bypass below.
     r"|bypass\w* (the |of |a )?certificate (validation|verification|checks?)|certificate (validation|verification) bypass"),
    ("File write / upload",
     r"arbitrary file upload|upload\w* (of )?(arbitrary|malicious|dangerous|unrestricted|any) files?|(unrestricted|insecure) (file )?upload"
     r"|(over)?writ\w+ (to )?(arbitrary|any) files?|arbitrary file (write|creation|deletion|overwrite|delete)"
     r"|delet\w+ (arbitrary|any) files?|creat\w+ (arbitrary|any) files?|dangerous type|file upload vulnerability"),
    ("Path traversal", r"directory traversal|path traversal|\.\./|dot dot|traversal sequence"),
    ("Information disclosure",
     r"information disclosure|obtain\w* (sensitive|potentially sensitive|confidential) (information|data)|sensitive (information|data)"
     r"|read\w* (of )?(arbitrary|any|local|sensitive) (files?|memory|data)|arbitrary file read|out-of-bounds read"
     # Not a bare "disclos": a great many descriptions end "The exploit has been disclosed to the public"
     # or "The vendor was contacted early about this disclosure", and F5 writes "undisclosed requests".
     r"|\bdisclos(e|es|ing)\b|(?<!this )\bdisclosure\b|\bdisclosed (the |any |all )?(sensitive|confidential|arbitrary|internal|private"
     r"|user|contents?|files?|memory|credentials?|passwords?|information|data|source|hash)"
     r"|(information|data|credential|hash|token|address|pointer) leak|leak\w* (of |the |sensitive |internal )*(information|data|credentials?"
     r"|secrets?|tokens?|hash(es)?|files?)|exposure of|xml external entit|\bxxe\b|local file inclu"
     r"|retriev\w+ (the |arbitrary |sensitive )|credentials? (in|to) (plain|clear)|enumerate"),
    ("Security feature bypass",
     r"security feature bypass|bypass\w* (a |the |of |certain |intended )?(security|protection|restrictions?|sandbox|same[- ]origin|secure boot"
     r"|mark of the web|smartscreen|signature|validation|verification|filter|captcha)|captcha bypass"),
    ("Spoofing", r"spoof"),
    # A crash the description itself calls exploitable is worse than an outage.
    ("Memory corruption", r"exploitable (crash|memory corruption)|exploit heap corruption"),
    ("Denial of service",
     r"denial[- ]of[- ]service|\bdos\b|crash|to reload|exhaust|infinite loop|hang\b|null pointer|unresponsive|memory leak"
     r"|consum\w+ (all |excessive )?(cpu|memory|resources)|occupy a connection"),
]
ATTACK_TYPE_RULES = [(label, re.compile(pattern, re.I)) for label, pattern in ATTACK_TYPE_RULES]

# Wording that names the flaw rather than what it gives the attacker
# ("Improper Signature Validation", "stack-based buffer overflow"). Only
# used when nothing above matched anywhere: a record titled after its flaw
# whose description goes on to say "to cause a denial of service" is a
# denial of service.
FLAW_NAME_RULES = [
    ("Auth bypass", r"(improper|insufficient|missing|incorrect) certificate (\w+ )?(verification|validation)"),
    ("Security feature bypass", r"(improper|insufficient|missing) signature (verification|validation)|protection mechanism"),
    ("Memory corruption",
     r"memory corruption|buffer overflow|use[- ]after[- ]free|out-of-bounds (write|access)|heap[- ]based|stack[- ]based|type confusion"
     r"|integer (overflow|underflow)|double free|buffer copy|untrusted pointer|corrupt\w* memory|race condition|out-of-bounds"),
]
FLAW_NAME_RULES = [(label, re.compile(pattern, re.I)) for label, pattern in FLAW_NAME_RULES]

# A title may say how the attacker gets in ("Authentication Bypass in ...",
# "Arbitrary File Upload in ...") while the description says where that
# leads. When it leads to running code, that is the answer.
_OUTRANKED_BY_CODE_EXECUTION = {"Auth bypass", "Path traversal", "File write / upload"}
_CODE_EXECUTION = dict(ATTACK_TYPE_RULES)["Code execution"]

# Only consulted when the wording matched nothing. A CWE names the flaw,
# not what it is used for, so it is the weaker of the two sources.
CWE_ATTACK_TYPE = {}
for _label, _ids in {
    "Code execution": "77 78 94 95 96 98 502 917 1336 470",
    "SQL injection": "89 564",
    "XSS": "79 80",
    "CSRF": "352",
    "SSRF": "918",
    "Path traversal": "22 23 35 36",
    "Information disclosure": "200 201 203 209 359 497 532 538 125 126 908 611",
    "Auth bypass": "287 288 290 294 295 296 297 299 303 304 305 306 307 259 798 1390 284 285 862 863 639 425 732 276 264 384 613 640",
    "Privilege escalation": "269 250 266 268 274 59 427 426",
    "File write / upload": "434 73",
    "Denial of service": "400 770 835 674 476 404 617 401 772",
    "Memory corruption": "119 120 121 122 787 416 415 843 190 191 824 788 129 131 680 822 823 825 362",
    "Security feature bypass": "693 347 345 346 353",
}.items():
    for _id in _ids.split():
        CWE_ATTACK_TYPE["CWE-" + _id] = _label


# Oracle writes every advisory to one template that never names the flaw,
# only the outcome: "Successful attacks of this vulnerability can result
# in takeover of Oracle WebLogic Server."
_ORACLE_OUTCOME = re.compile(r"successful attacks of this vulnerability can result in (.*)", re.I | re.S)


def _oracle_attack_type(text):
    match = _ORACLE_OUTCOME.search(text)
    if not match:
        return None
    outcome = match.group(1).lower()
    if "takeover" in outcome:
        return "Privilege escalation" if "logon to the infrastructure" in text.lower() else "Code execution"
    if "unauthorized access to critical data" in outcome or "unauthorized read access" in outcome:
        return "Information disclosure"
    if "hang or frequently repeatable crash" in outcome:
        return "Denial of service"
    return None


def _first_rule(rules, text):
    for label, pattern in rules:
        if pattern.search(text):
            return label
    return None


def attack_type(title, description, cwes):
    """One of ATTACK_TYPES, or None when neither the wording nor the CWE
    says.

    Where the title and the description point different ways, the title
    is believed: it is the CNA's own few words for the issue, while a long
    description mentions things in passing (a stored XSS whose description
    adds "... there is also no CSRF check" is an XSS). One thing outranks
    it: code execution in the description when the title only says how
    the attacker gets in. A title that merely names the flaw ("Improper
    Signature Validation") matches nothing here, so the description
    decides."""
    text = f"{title or ''} . {description or ''}"
    oracle = _oracle_attack_type(text)
    if oracle:
        return oracle
    in_title = _first_rule(ATTACK_TYPE_RULES, title) if title else None
    if in_title in _OUTRANKED_BY_CODE_EXECUTION and _CODE_EXECUTION.search(text):
        return "Code execution"
    if in_title:
        return in_title
    anywhere = _first_rule(ATTACK_TYPE_RULES, text)
    if anywhere:
        return anywhere
    flaw = _first_rule(FLAW_NAME_RULES, text)
    if flaw:
        return flaw
    from_cwe = [CWE_ATTACK_TYPE[c] for c in cwes or [] if c in CWE_ATTACK_TYPE]
    if from_cwe:
        return min(from_cwe, key=ATTACK_TYPES.index)
    return None


# ---------------------------------------------------------------- Affected if

# The viewer's filter works on these keys. The text in the cell starts
# with the label and may add detail after it ("(router)", "(likely)", ...).
# A description that names two ways in gets both keys, joined by "+"
# ("web_mgmt+web_user"), and shows up under either in the filter.
AFFECTED_IF_KINDS = {
    "web_mgmt": "Reachable: HTTP(S) · management interface",
    "web_user": "Reachable: HTTP(S) · user-facing",
    "web_unknown": "Reachable: HTTP(S) · side not stated",
    "net_service": "Reachable: other network service",
    "net_unknown": "Reachable: entry point not stated",
    "component": "Built with: component in your own application",
    "user_opens": "Someone opens: crafted page, link or file",
    "local": "Attacker already inside: local access",
}
_NEEDS_CLICK = " · needs a user click"


def _rx(pattern):
    return re.compile(pattern, re.I)


def _rx_pairs(pairs):
    return [(label, _rx(pattern)) for label, pattern in pairs]


# Wording that means "this is reached over HTTP". "cookie", "portal",
# "endpoint" and "request" are left out on purpose: they turn up in
# product names (TIA Portal, Endpoint Manager) and in other protocols.
_WEB = _rx(
    r"\bweb\b|\bweb-|\bhttps?\b|\burls?\b|\buris?\b|\.(php|jsp|jspx|asp|aspx|cgi|do|action|cfm|ashx|html?|py)\b|\bcgi-bin\b|/goform/"
    r"|/api/|wordpress|\bplugin\b|cms\b|servlet|rest api|(api|rest|http|web) endpoint|endpoint (/|`)|cross[- ]site|\bxss\b|\bcsrf\b"
    r"|sql injection|\bhtml\b|webmail|query string|http header|\bajax\b|\bgraphql\b|\bssrf\b|server[- ]side request"
    r"|\b(get|post|put) (request|parameter|method)|\bparameters?\b|\bparam\b|\bjwt\b|session cookie|\bwebshell\b|\bupload\w*")
# A link to a real site, as opposed to a request shown as an example
# (http://192.168.0.1/..., http://target/..., http://example.com/...).
_REFERENCE_URL = _rx(
    r"https?://(?!\d{1,3}(?:\.\d{1,3}){3}(?![\d.]))(?!(?:localhost|target|victim|example|your|host|site|server|ip)\b)"
    r"[\w-]+(?:\.[\w-]+)+[^\s\"'<>)]*")
# CWEs that are about web requests, for descriptions that only give a title.
_WEB_CWES = {"CWE-79", "CWE-80", "CWE-89", "CWE-352", "CWE-918", "CWE-434", "CWE-601", "CWE-611", "CWE-98", "CWE-22", "CWE-23"}
# Products that are used through a browser or an HTTP API, for the many
# descriptions that never say so ("TeamCity before 2023.11.4 allowed
# authentication bypass"). Matched against the vendor / product names
# only, and the answer then says "HTTP(S) (likely)".
_KNOWN_WEB_PRODUCTS = _rx(
    r"coldfusion|exchange server|sharepoint|confluence|\bjira\b|bitbucket|\bbamboo\b|teamcity|gitlab|jenkins|vcenter|weblogic"
    r"|websphere|\bjboss\b|\btomcat\b|internet information services|\biis\b|http server|\bnginx\b|ofbiz|zimbra|roundcube|grafana"
    r"|kibana|moveit|screenconnect|langflow|mlflow|flowise|\bn8n\b|strapi|n-central|endpoint manager|epmm|mobileiron"
    r"|workspace one|identity manager|sitecore|telerik|liferay|phpmyadmin|webmin|nagios|cacti|zabbix|\bsolr\b|superset|airflow"
    r"|metabase|nexus repository|artifactory|manageengine|servicedesk|adselfservice|desktop central|sysaid|crushftp|goanywhere"
    r"|accellion|kiteworks|\bcleo\b|aviatrix|expedition|fortiweb|fortimanager|fortisiem|forticlient ems|big-ip|web help desk"
    r"|e-business suite|peoplesoft|netweaver|commvault|sharefile|xenmobile|owncloud|nextcloud|\bgitea\b|\bgogs\b|sonarqube"
    r"|rundeck|\bharbor\b|\bminio\b|elasticsearch|couchdb|ollama|open webui|\bdify\b|litellm|geoserver|openemr|magento"
    r"|netscaler|citrix (adc|gateway)|connect secure|policy secure|pulse secure|fortios|fortiproxy|pan-os|sonicos|\bsma\b"
    r"|sophos (firewall|xg)|adaptive security appliance|\basa\b|firepower|firebox|fireware|papercut|qts\b|quts|photo station"
    r"|diskstation|\bdsm\b|sentry|cloud services appliance|\bcsa\b|veeam service provider console|unified pam|simplehelp"
    r"|beyondtrust|remote support|privileged remote access|helpdesk|service desk|web gateway|mail gateway|secure email gateway")
# Firewalls and VPN gateways serve both a login page for users and a
# settings interface. Being one of these says nothing about which side a
# flaw is on, so no side is inferred for them.
_DUAL_ROLE = _rx(
    r"firewalls?|gateways?|appliances?|load balancers?|\butm\b|netscaler|citrix adc|connect secure|policy secure|pulse secure|fortios"
    r"|fortiproxy|pan-os|sonicos|\bsma\b|sophos|check point|adaptive security appliance|\basa\b|firepower|firebox|fireware|big-ip")

# A network service that is not a web interface. Only used when the
# wording has none of the web signs above.
_SERVICES = _rx_pairs([
    ("SSH", r"\bssh\b|\bsshd\b|openssh"),
    ("Telnet", r"\btelnet\b|\btelnetd\b"),
    ("SNMP", r"\bsnmp\b"),
    ("SMTP (mail)", r"\bsmtp\b|\bexim\b|\bsendmail\b|\bpostfix\b"),
    ("IMAP / POP3 (mail)", r"\bimap\b|\bpop3\b"),
    ("FTP", r"\bs?ftp\b|\bftpd\b|\btftp\b"),
    ("RDP", r"\brdp\b|remote desktop (protocol|services?|gateway)"),
    ("SMB", r"\bsmb(v\d)?\b|\bcifs\b|\bsamba\b"),
    ("LDAP", r"\bldap (server|service|request|quer)"),
    ("DNS", r"\bdns (server|service|quer|respons|request|packet|resolver)"),
    ("VPN (IPsec / IKE)", r"\bike(v[12])?\b|\bipsec\b"),
    ("SIP", r"\bsip (packets?|messages?|requests?|inspection|traffic|protocol|invite|service|server|stack)"),
    ("UPnP", r"\bupnp\b|\bminiigd\b|\bminiupnp"),
    ("RPC", r"\brpc\b|\bmsrpc\b|\bdcom\b"),
    ("Java RMI / JMX / T3", r"\brmi\b|\bjmx\b|\bt3\b|\biiop\b"),
    ("Database port", r"\b(mysql|postgresql|oracle database|sql server|redis|mongodb|memcached)\b"),
    ("Industrial protocol", r"\bmodbus\b|\bdnp3\b|\bcip\b|common industrial protocol|\bknx\b|\bbacnet\b|\bopc ua\b|\bs7comm"),
    ("TLS / DTLS", r"\b(tls|dtls|ssl) (handshake|heartbeat|record|session|connection)|\bopenssl\b"),
    ("NTP", r"\bntp\b|\bntpd\b"),
    ("Syslog", r"\bsyslog\b"),
    ("TR-069", r"\btr-?069\b|\bcwmp\b"),
])

# The management side, said in so many words -- as the place the attack
# goes through ("in the web-based management interface of ..."), not as
# something merely mentioned ("a file containing admin panel credentials").
_MGMT_STATED = _rx(
    r"\b(in|of|to|via|through|on|using|against|within|into|access(ing)?( to)?|expos\w+) (the |its |a |an )?([\w\-/.]+ ){0,4}?"
    r"((admin\w*|management|configuration|device management) (web )?(interface|console|panel|portal|ui|gui|pages?|utility|dashboard"
    r"|plane|application|web ?site|server|area|backend|cgi|api)"
    r"|web[- ]based (management|configuration|admin\w*|setup)|web[- ](management|admin\w*|configuration)|administrative web"
    r"|management (web|ui|gui)|control panel|j-web|setup wizard|device manager|http administration)")

# Hardware whose only web interface is its settings pages. A web flaw in
# one of these is taken to be on the management side, marked "(likely)".
_DEVICE = _rx(
    r"\b(routers?|firewalls?|gateways?|switches|(network|ethernet|managed) switch|access points?|nas|network attached storage"
    r"|ip cameras?|cameras?|dvrs?|nvrs?|modems?|printers?|firmware|plcs?|programmable logic controllers?|(access|wireless|wlan) controllers?"
    r"|ip phones?|voip phones?|repeaters?|range extenders?|appliances?|set-top|dsl|cpe|ont|wi-?fi|load balancers?|bmc|ipmi|idrac"
    r"|video encoders?)\b|\bon [\w .\-/+]{2,60} devices\b|\bdevices (allow|have|are|contain|before|through|with)\b")
_NOT_A_DEVICE = _rx(r"web application firewall|http firewall|(api|payment|cloud|sms|email|mail) gateway|gateway (api|plugin)")
# Makers of little else than network gear and cameras.
_DEVICE_VENDORS = _rx(
    r"^(d-?link|tp-?link|netgear|tenda|totolink|zyxel|draytek|linksys|mikrotik|ubiquiti|hikvision|dahua|qnap|synology|buffalo"
    r"|belkin|trendnet|edimax|ruijie|h3c|wavlink|comfast|zte|four-faith|billion|netis|mercusys|cudy|lb-link|utt|tbk|avtech"
    r"|geovision|reolink|foscam|arcadyan|sagemcom|technicolor|dasan|netcomm|nuuo|raisecom|vivotek|xiongmai|tvt|kguard|seagate"
    r"|western digital|zhone|comtrend|ruckus|aruba|sonicwall|peplink|teltonika|moxa)\b")
_DEVICE_NAMES = _rx_pairs([
    ("NAS", r"\bnas\b|network[- ]attached storage|qnap|synology|diskstation|\bqts\b|\bquts|my cloud|terramaster|asustor|readynas"),
    ("router", r"\brouters?\b|\bdsl\b|\bmodems?\b|\bcpe\b|range extenders?|repeaters?|\bwi-?fi\b|access points?"),
    ("firewall / gateway", r"firewalls?|gateways?|\butm\b|load balancers?"),
    ("camera / recorder", r"cameras?|\bdvrs?\b|\bnvrs?\b|video encoders?"),
    ("switch", r"\bswitch(es)?\b"),
    ("printer", r"\bprinters?\b"),
    ("phone", r"ip phones?|voip phones?"),
    ("controller", r"controllers?|\bplcs?\b|\bbmc\b|\bipmi\b|\bidrac\b"),
])

# A NAS is hardware too, but its web interface is where ordinary users
# log in to reach their files as much as where it is administered, so
# "management interface" would say too much. It is named, and the side is
# left open.
_SHARED_WEB_INTERFACE = {"NAS"}

# Software that exists to be a public web site.
_PUBLIC_SITE = _rx_pairs([
    ("Joomla extension", r"joomla"),
    ("Drupal", r"drupal"),
    ("WordPress plugin / theme", r"wordpress|\bwp[- ]|woocommerce|elementor"),
    ("online shop", r"magento|prestashop|opencart|e-?commerce|shopping cart"),
    ("forum / CMS", r"vbulletin|phpbb|\bforum\b|cms\b|content management|\bblog\b|\bwiki\b"),
])
# The page people outside the organisation log in to.
_PORTAL = _rx(
    r"ssl[- ]?vpn|vpn (portal|web|gateway)|captive portal|web ?mail|outlook web|\bowa\b|clientless|globalprotect|remote access portal"
    r"|(self[- ]service|customer|user|guest) portal|(vpn|aaa) virtual server|configured as a gateway|web ?vpn|anyconnect")
_LOGIN_PAGE = _rx(r"login (page|portal|screen|form)|sign-?in page|authentication portal|web portal")

# A library or framework: the thing exposed is whatever the reader built
# with it, so no side or protocol can be named.
_COMPONENT_NAMED = _rx(
    r"\bstruts\b|\bshiro\b|\blog4j\b|spring (framework|boot|cloud|webmvc|webflux|security|data|core|web)|thinkphp|laravel|\bdjango\b"
    r"|ruby on rails|\brails\b|fastjson|jackson-databind|xstream|\bognl\b|snakeyaml|phpunit|phpmailer|imagemagick|ghostscript"
    r"|libwebp|libvpx|freetype|\bskia\b|\blibxml2?\b|\bglibc\b|\bzlib\b|apache commons|codeigniter|\bsymfony\b|\bnext\.js\b")
_COMPONENT_WORDING = _rx(
    r"\bis an? [\w\-., ]{0,60}?\b(library|framework|sdk|package|gem|toolkit)\b"
    r"|\b(applications?|projects?|apps?|sites?) \(?(that |which )?(use[sd]?|using|depend\w*|rel(y|ies)|built|running) (on|with) "
    r"|\b(wrapper|bindings?) (of|for|around)\b|\bnpm\b|\bpypi\b|\bpackagist\b|\bnuget\b|rubygems|crates\.io"
    r"|\ban application is (vulnerable|affected) (if|when)\b|\bapplications? (is|are) (vulnerable|affected) (if|when)\b")

# Software a person runs to look at things other people made. Short names
# ("Edge", "Opera", "V8") only count in the product name: in running text
# they are ordinary words ("an edge device").
_BROWSER_PRODUCT = _rx(
    r"internet explorer|\bedge\b|\bchrome\b|chromium|firefox|thunderbird|safari|webkit|\bv8\b|\bblink\b|\bopera\b|flash player"
    r"|silverlight|\bjava (se|runtime|applet|plug-?in)|\bjre\b")
_BROWSER_WORDING = _rx(
    r"internet explorer|microsoft edge|google chrome|chromium|firefox|thunderbird|safari|webkit|flash player|silverlight"
    r"|scripting engine|mshtml|\bjscript\b|vbscript|activex")
_FILE_APP = _rx(
    r"adobe (reader|acrobat)|\bacrobat\b|microsoft (office|word|excel|powerpoint|outlook|publisher|visio)|\b(word|excel|powerpoint"
    r"|visio)\b|winrar|7-zip|media player|quicktime|ichitaro|hangul|wps office|\bfoxit\b|libreoffice|openoffice|\bvlc\b")
_OPENS_PAGE = _rx(
    r"crafted (web ?site|web ?page|html|url|link|web content|javascript)|malicious (web ?site|web ?page|url|link)|visit\w* (a |an )?"
    r"(crafted|malicious|specially|compromised)|maliciously crafted web content|processing web content|convinc\w+ (a |the )?user to (visit|click)")
_OPENS_FILE = _rx(
    r"(open\w*|view\w*|preview\w*|process\w*|pars\w*|load\w*|extract\w*) (a |an |the )?(specially |maliciously )?(crafted|malicious)"
    r"|crafted (file|document|pdf|image|font|archive|media|video|audio|office|word|excel|rtf|swf|\.\w{2,4} file)"
    r"|malicious (file|document|attachment)|maliciously crafted (file|image|font|document|pdf|video|audio|message|photo)|user[- ]assisted")
# Flaws that work through a person's browser, so somebody has to click.
# The XSS / CSRF words count only when that is what the flaw is (see
# affected_if): descriptions also mention them in passing.
_XSS_OR_CSRF = _rx(r"cross[- ]site (scripting|request forgery)|\bxss\b|\bcsrf\b|web script or html")
_OPEN_REDIRECT = _rx(r"open redirect")

# Software that sits on a person's own machine or phone. Only asked when
# the CVSS vector says a user has to do something and nothing else says
# what: for these it means "someone opens something"; for a server it
# does not.
_CLIENT_PLATFORM = _rx(
    r"\bwindows\b|\bandroid\b|\biphone\b|\bios\b|ipados|macos|mac os|mobile devices?|smartscreen|defender|\bclient\b|\bviewer\b"
    r"|\bdesktop\b|notepad|\bgit\b|telegram|whatsapp|\bzoom\b|chipsets?|\bproject\b|\bgraphics\b")

# Said to be local, for records that carry no CVSS vector ...
_LOCAL = _rx(
    r"\blocal (users?|attackers?|privilege|authenticated|low-privileged|malicious)|\blocally\b|logged[- ]on user"
    r"|log on to (the|an affected) system|run a specially crafted application|physical access|kernel privileges|with kernel|win32k")
# ... and plainly local even where the vector says AV:N.
_LOCAL_REGARDLESS = _rx(
    r"kernel driver|unprivileged (user|app|process)|a malicious app(lication)? (may|can|could)|an app may be able"
    r"|attacker with (arbitrary|kernel|memory) (read|write)")


def _vector_metric(vector, key):
    for part in (vector or "").split("/"):
        if part.startswith(key + ":"):
            return part[len(key) + 1:]
    return None


def _first(pairs, text):
    for label, pattern in pairs:
        if pattern.search(text):
            return label
    return None


def affected_if(title, description, cwes, vector, vendor=None, product=None):
    """(kind, text) -- kind is a key of AFFECTED_IF_KINDS, text is what
    the cell shows -- or (None, None) when there is no wording to go on."""
    if not (title or description):
        return None, None
    # Links to documentation are not part of the description of the flaw:
    # "see https://vendor.example/advisory" does not make anything a web
    # interface. A URL on an address or a stand-in host is kept -- that is
    # the request the description is showing.
    text = _REFERENCE_URL.sub(" ", f"{title or ''} . {description or ''}")
    maker = (vendor or "").replace("_", " ")
    product_names = f"{maker} {(product or '').replace('_', ' ')}"
    named = f"{product_names} {text}"
    av = _vector_metric(vector, "AV")
    ui = _vector_metric(vector, "UI")
    needs_user = ui not in (None, "N")
    remote = bool(re.search(r"\bremote", text, re.I))

    # 1. Not over the network at all.
    if (av in ("L", "P")
            or (av is None and _LOCAL.search(text) and not remote)
            or (_LOCAL_REGARDLESS.search(text) and not remote)):
        if (needs_user and av in ("L", "P")) or _OPENS_FILE.search(text) or _FILE_APP.search(named):
            return "user_opens", "Someone opens: crafted file"
        return "local", AFFECTED_IF_KINDS["local"]

    # 2. Software people use to open what others send them.
    if (_BROWSER_PRODUCT.search(product_names) or _BROWSER_WORDING.search(text)) and not _first(_PUBLIC_SITE, named):
        return "user_opens", "Someone opens: crafted web page or link"
    if _FILE_APP.search(named):
        return "user_opens", "Someone opens: crafted file"

    # 3. A component inside the reader's own application.
    site = _first(_PUBLIC_SITE, named)
    if _COMPONENT_NAMED.search(named) and not site:
        return "component", AFFECTED_IF_KINDS["component"]

    adjacent = " (adjacent network)" if av == "A" else ""
    web_worded = bool(_WEB.search(text)) or bool(site)
    service = _first(_SERVICES, named)

    # 4. A named network service that is not a web interface.
    if service and not web_worded:
        return "net_service", f"Reachable: {service}{adjacent}"
    if _COMPONENT_WORDING.search(text) and not site and not _DEVICE.search(named):
        return "component", AFFECTED_IF_KINDS["component"]
    # "... via a crafted file", for software that is none of the above.
    if _OPENS_FILE.search(text) and not _OPENS_PAGE.search(text) and not web_worded:
        return "user_opens", "Someone opens: crafted file"

    # Web by the wording, by the kind of flaw, or by what the product is.
    web_likely = not web_worded and not any(c in _WEB_CWES for c in cwes or []) and bool(_KNOWN_WEB_PRODUCTS.search(product_names))
    is_web = web_worded or web_likely or any(c in _WEB_CWES for c in cwes or [])
    if not is_web:
        if needs_user and _CLIENT_PLATFORM.search(product_names):
            return "user_opens", AFFECTED_IF_KINDS["user_opens"]
        return "net_unknown", AFFECTED_IF_KINDS["net_unknown"] + (" · needs user interaction" if needs_user else "") + adjacent

    # 5. A web interface: which side?
    http = "Reachable: HTTP(S) (likely)" if web_likely else "Reachable: HTTP(S)"
    # Somebody has to click: the CVSS vector says so, or the flaw itself is
    # an XSS, a CSRF or an open redirect. The words alone are not enough --
    # a missing authorisation check whose description adds "... lack ACL
    # and CSRF checks" is exploited by sending the request directly.
    worded_click = bool(_OPEN_REDIRECT.search(text)) or (
        bool(_XSS_OR_CSRF.search(text)) and attack_type(title, description, cwes) in ("XSS", "CSRF"))
    click = _NEEDS_CLICK if (needs_user or worded_click) else ""
    if site:
        return "web_user", f"{http} · user-facing public site ({site}){click}{adjacent}"
    is_device = (bool(_DEVICE.search(named)) and not _NOT_A_DEVICE.search(named)) or bool(_DEVICE_VENDORS.search(maker))
    device = (_first(_DEVICE_NAMES, named) or "device") if is_device else None
    portal = _PORTAL.search(text)
    management = _MGMT_STATED.search(text)
    # "... in the SonicWall SSL-VPN SMA100 series management interface":
    # the portal word is only part of the product's name there.
    if portal and management and management.start() <= portal.start() and portal.end() <= management.end():
        portal = None
    if portal and management:
        # Both named as ways in ("secure access to the management interface
        # and the Authentication Portal"): say both, and count as both.
        return "web_mgmt+web_user", f"{http} · management interface or user-facing (login portal){click}{adjacent}"
    if portal:
        return "web_user", f"{http} · user-facing (login portal){click}{adjacent}"
    if management:
        return "web_mgmt", f"{http} · management interface" + (f" ({device})" if device else "") + click + adjacent
    if is_device and device not in _SHARED_WEB_INTERFACE and not _DUAL_ROLE.search(named):
        return "web_mgmt", f"{http} · management interface ({device}) (likely){click}{adjacent}"
    if _LOGIN_PAGE.search(text):
        return "web_user", f"{http} · user-facing (login portal){click}{adjacent}"
    return "web_unknown", f"{http} · side not stated" + (f" ({device})" if device else "") + click + adjacent
