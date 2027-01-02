"""The flags offered for each command, checked against the tools' manuals.

text is the one-line description from the tool's own help. detail is its manual,
shortened, with every fact that matters kept. Do not simplify either: they must
say what the tool says.

Flags that save to a file have a page of their own (SAVE) and are never ticked
at first, because nothing is saved to disk unless the user asks for it. Each
needs saves=, so that no file is overwritten or left to root.

Left out on purpose:
  - flags for hiding or faking where a scan comes from;
  - for commands through Tor, flags that could show your real IP address.
Commands that change an interface or its address have no flags that matter.
"""

from __future__ import annotations

import os
import re
from typing import Callable, Optional, Sequence

from ..core import netutil
from ..core.files import full_path, new_file
from ..core.flags import MORE, SAVE, Flag, Value

Check = Callable[[str], Optional[str]]


def whole_number(low: int, high: int) -> Check:
    def check(text: str) -> Optional[str]:
        if not re.fullmatch(r"[0-9]{1,9}", text):
            return None
        return str(int(text)) if low <= int(text) <= high else None
    return check


def port_list(text: str) -> Optional[str]:
    """Ports and ranges, such as 22,80 or 1-1000."""
    parts = re.sub(r"\s*([,-])\s*", r"\1", text).split(",")
    for part in parts:
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", part)
        if not match:
            return None
        first = int(match[1])
        if not 1 <= first <= int(match[2] or first) <= 65535:
            return None
    return ",".join(parts)


def duration(text: str) -> Optional[str]:
    match = re.fullmatch(r"([0-9]{1,5}) ?([smh])", text.lower())
    return match[1] + match[2] if match and int(match[1]) else None


def host_list(text: str) -> Optional[str]:
    """Addresses and networks, separated by commas."""
    hosts = [netutil.parse_target(h.strip(), host_networks=True) for h in text.split(",")]
    return None if None in hosts else ",".join(h.host for h in hosts if h)


def dns_server(text: str) -> Optional[str]:
    target = netutil.parse_target(text.removeprefix("@"))
    return target.host if target else None


def header(text: str) -> Optional[str]:
    """Name: value. curl would read a file if it started with @."""
    return text if re.match(r"[A-Za-z0-9-]+:", text) else None


def cookie(text: str) -> Optional[str]:
    """name=value. Without the = curl would read a file."""
    return text if re.match(r"[^=\s]+=", text) else None


def existing_file(text: str) -> Optional[str]:
    path = full_path(text)
    return path if os.path.isfile(path) else None


def one_of(*words: str) -> Check:
    return lambda text: text.lower() if text.lower() in words else None


def words(text: str) -> Optional[str]:
    """Names separated by commas, such as person,inetnum."""
    text = re.sub(r"\s*,\s*", ",", text)
    return text if re.fullmatch(r"[A-Za-z0-9-]+(,[A-Za-z0-9-]+)*", text) else None


def as_typed(text: str) -> Optional[str]:
    return text


def only(flags: Sequence[Flag], *names: str) -> tuple[Flag, ...]:
    """The named flags, in the order of the list."""
    assert {f.name for f in flags} >= set(names)
    return tuple(f for f in flags if f.name in names)


PORTS = Value("port ranges", "Ports, e.g. 22,80 or 1-1000", port_list)
TRIES = Value("number", "Number, 0 to 20", whole_number(0, 20))
SECONDS = Value("seconds", "Seconds, e.g. 10", whole_number(1, 3600))
RATE = Value("number", "Packets per second, e.g. 100", whole_number(1, 1000000))
FILE = Value("file", "File name or path", new_file,
             rule="Use a name without %, in a folder that exists and that you can write to.")

# -- nmap ----------------------------------------------------------------
HOSTS, TECHNIQUE, PORT = "Host discovery", "Scan technique", "Ports"
DETECT, OUTPUT, TIMING = "Detection", "Output", "Timing and performance"

_NAMES = (
    Flag("-n", "Never do DNS resolution",
         "Never do reverse DNS resolution on the active IP addresses found. DNS can be slow, "
         "so this can slash scanning times.", HOSTS, not_with=("-R",)),
)
_TRACE = (
    Flag("--traceroute", "Trace hop path to each host",
         "Done after the scan, using its results to find the port and protocol most likely to "
         "reach the target. Works with all scan types except connect (-sT) and idle (-sI).",
         DETECT, not_with=("-sT",), needs_sudo=True),
)
_OUTPUT = (
    Flag("--reason", "Display the reason a port is in a particular state",
         "Shows why each port is set to a state and why each host is up or down, by the type of "
         "packet that decided it, such as a RST from a closed port. -sT shows less than -sS.",
         OUTPUT),
    Flag("-v", "Increase verbosity level",
         "Prints more about the scan in progress. Open ports are shown as they are found, with "
         "completion time estimates when a scan will take more than a few minutes.", OUTPUT),
)
_TIMING = (
    Flag("-T", "Set timing template (higher is faster)",
         "0 paranoid and 1 sneaky (for IDS evasion, extremely slow), 2 polite (uses less "
         "bandwidth and target resources), 3 normal (the default), 4 aggressive (for a reasonably "
         "fast and reliable network), 5 insane (for an extraordinarily fast network, or if you "
         "are willing to sacrifice some accuracy).", TIMING,
         joined=True, value=Value("0-5", "Template, 0 to 5", whole_number(0, 5))),
)
_MORE_HOSTS = (
    Flag("-R", "Always do DNS resolution",
         "Always do reverse DNS resolution on the target IP addresses. Normally it is only done "
         "for responsive (online) hosts.", HOSTS, page=MORE),
    Flag("--exclude", "Exclude hosts/networks",
         "A comma-separated list of targets to leave out of the scan, even if they are part of "
         "the network range you specify.", HOSTS, page=MORE,
         value=Value("hosts", "Hosts or networks, e.g. 192.168.1.1,192.168.1.5", host_list)),
    Flag("-6", "Enable IPv6 scanning",
         "You must use IPv6 syntax if you specify an address rather than a hostname. Both the "
         "source and the target of the scan must be configured for IPv6.", HOSTS, page=MORE),
)
_MORE_TIMING = (
    Flag("--max-retries", "Cap number of port scan probe retransmissions",
         "Without a -T template, up to ten are allowed. Fewer makes scans faster, but ports may "
         "be missed if a probe or response is lost. 0 prevents any.",
         TIMING, TRIES, page=MORE),
    Flag("--host-timeout", "Give up on target after this long",
         "The maximum time to wait for a single host. A host that times out is skipped: no port "
         "table, OS detection or version detection results are printed for it.", TIMING,
         page=MORE, value=Value("time", "Time, e.g. 30s, 5m or 1h", duration)),
    Flag("--min-rate", "Send packets no slower than this per second",
         "Nmap does its best to send packets as fast as or faster than this. It may still go "
         "faster. Scanning faster than the network can support may reduce accuracy.",
         TIMING, RATE, not_with=("--max-rate",), page=MORE),
    Flag("--max-rate", "Send packets no faster than this per second",
         "Limits the sending rate to this many packets per second. It applies to the whole "
         "scan, not to each host, but not to other features such as OS detection.", TIMING, RATE, page=MORE),
)

_SAVE = (
    Flag("-oN", "Output scan in normal format to the given filename",
         "Normal output is much like what you see on the screen, which is still shown. It leaves "
         "out some runtime information and warnings.", OUTPUT, FILE, saves=("",),
         default_end=".txt", page=SAVE),
    Flag("-oX", "Output scan in XML format to the given filename",
         "A stable format that is easily parsed by software. While primarily intended for "
         "programs, it can also help humans interpret Nmap output.", OUTPUT,
         FILE, saves=("",), default_end=".xml", page=SAVE),
    Flag("-oG", "Output scan in Grepable format to the given filename",
         "Lists each host on one line, for searching with tools such as grep, awk and cut. This "
         "format is deprecated: XML is far more powerful.", OUTPUT, FILE, saves=("",),
         default_end=".gnmap", page=SAVE),
    Flag("-oA", "Output in the three major formats at once",
         "Stores the results in normal, XML and grepable formats, in basename.nmap, basename.xml "
         "and basename.gnmap.", OUTPUT,
         Value("basename", "Name or path, without an ending", new_file, rule=FILE.rule),
         not_with=("-oN", "-oX", "-oG"), saves=(".nmap", ".xml", ".gnmap"), page=SAVE),
)

NMAP_SCAN = (
    Flag("-Pn", "Treat all hosts as online -- skip host discovery",
         "Runs the requested scan against every target IP address, instead of only those found "
         "to be up, which may be slower. On a local Ethernet network ARP is still used to find hosts.", HOSTS),
    *_NAMES,
    Flag("-sS", "TCP SYN scan",
         "The default with sudo. Fast, and relatively unobtrusive because it never completes "
         "TCP connections. Tells open, closed and filtered ports apart reliably.",
         TECHNIQUE, needs_sudo=True, not_with=("-sT",)),
    Flag("-sU", "UDP scan",
         "Scans UDP ports, such as DNS, SNMP and DHCP. Generally slower and more difficult than "
         "TCP. Scans only UDP unless combined with a TCP scan such as -sS, to check both.",
         TECHNIQUE, needs_sudo=True),
    Flag("-F", "Fast mode - scan fewer ports than the default scan",
         "Normally Nmap scans the most common 1,000 ports for each scanned protocol. With -F, "
         "this is reduced to 100.", PORT, not_with=("-p", "-p-", "--top-ports")),
    Flag("-p", "Only scan specified ports",
         "Which ports to scan, overriding the default. Individual port numbers are OK, as are "
         "ranges separated by a hyphen (e.g. 1-1023).", PORT, PORTS,
         not_with=("-p-", "--top-ports")),
    Flag("-p-", "Scan ports from 1 through 65535",
         "-p with both ends of the range left out, so Nmap uses 1 and 65535.",
         PORT, not_with=("--top-ports",)),
    Flag("-sV", "Probe open ports to determine service/version info",
         "Asks each open port what is running there: the service protocol (e.g. FTP, SSH, HTTP), "
         "the application name and version number, and hostname, device type and OS family "
         "where available.", DETECT),
    Flag("-O", "Enable OS detection",
         "Compares the target's TCP/IP responses with a database of known OS fingerprints. Far "
         "more effective if at least one open and one closed TCP port are found.",
         DETECT, needs_sudo=True),
    Flag("-sC", "Script scan, equivalent to --script=default",
         "Runs the default set of scripts. Some of them are considered intrusive and should not "
         "be run against a target network without permission.", DETECT),
    *_TRACE,
    Flag("--open", "Only show open (or possibly open) ports",
         "Only shows hosts with at least one open, open|filtered or unfiltered port, and only "
         "ports in those states.", OUTPUT),
    *_OUTPUT,
    *_TIMING,
    *_MORE_HOSTS,
    Flag("-sT", "TCP connect scan",
         "The default without sudo. Asks the operating system to complete a connection to each "
         "port, instead of sending raw packets as -sS does. Takes longer, needs more packets, "
         "and target machines are more likely to log it.", TECHNIQUE, page=MORE),
    Flag("--top-ports", "Scan this many most common ports",
         "Scans the highest-ratio ports found in the nmap-services file, which lists how often "
         "each port is found open.", PORT, page=MORE,
         value=Value("number", "Number of ports, e.g. 200", whole_number(1, 65535))),
    Flag("-r", "Scan ports sequentially - don't randomize",
         "Scans from the lowest port to the highest. By default the order is random, except that "
         "certain common ports are moved near the beginning.", PORT, page=MORE),
    Flag("--version-light", "Limit to most likely probes (intensity 2)",
         "Makes version scanning (-sV) much faster, but slightly less likely to identify "
         "services.", DETECT, not_with=("--version-all",), needs=("-sV",), page=MORE),
    Flag("--version-all", "Try every single probe (intensity 9)",
         "Makes version scanning (-sV) attempt every single probe against each port.",
         DETECT, needs=("-sV",), page=MORE),
    Flag("--osscan-guess", "Guess OS more aggressively",
         "When OS detection (-O) finds no perfect match, offers near-matches more readily. Nmap "
         "still says when a match is imperfect and shows its confidence level for each guess.",
         DETECT, needs=("-O",), needs_sudo=True, page=MORE),
    *_MORE_TIMING,
    *_SAVE,
)

# Host discovery does not scan ports, and nmap refuses most of the above with it.
NMAP_DISCOVERY = (
    *_NAMES,
    Flag("-PE", "ICMP echo request discovery probe",
         "Sends an ICMP echo request, as ping does, and expects an echo reply. Many hosts and "
         "firewalls block these. ARP is used instead on a local Ethernet network.",
         HOSTS, needs_sudo=True),
    Flag("-PS", "TCP SYN discovery to given ports",
         "Sends an empty TCP packet with the SYN flag set. Any answer, open (SYN/ACK) or closed "
         "(RST), shows that the host is up. Without sudo, connect() is used instead.",
         HOSTS, PORTS, joined=True),
    Flag("--disable-arp-ping", "No ARP or ND ping",
         "Nmap normally does ARP or IPv6 Neighbor Discovery of local Ethernet hosts, even if "
         "other discovery options are used. This turns it off, for networks where a router "
         "answers all ARP requests and every target appears to be up.", HOSTS, needs_sudo=True),
    *_TRACE,
    *_OUTPUT,
    *_TIMING,
    *_MORE_HOSTS,
    *_MORE_TIMING,
    *_SAVE,
)

# Only what works within the fixed -sT -Pn -n. Version, script and OS detection,
# other scan types, DNS lookups and IPv6 are not offered: they use more than the
# ordinary TCP connections that Tor carries.
NMAP_TOR = only(NMAP_SCAN, "-F", "-p", "-p-", "--top-ports", "-r", "--open", "--reason", "-v",
                "-T", "--max-retries", "--host-timeout", "--min-rate", "--max-rate",
                "-oN", "-oX", "-oG", "-oA")

# -- curl ----------------------------------------------------------------
REQUEST, TLS, CONNECTION = "Request", "TLS", "Connection"

CURL_HEADERS = (
    Flag("-L", "Follow redirects",
         "If the server reports that the page has moved (a Location: header and a 3XX response "
         "code), redo the request on the new place. Headers from all requested pages are shown.",
         REQUEST),
    Flag("-A", "Send User-Agent <name> to server",
         "The User-Agent string to send to the HTTP server, instead of curl's own.", REQUEST,
         value=Value("name", "User-Agent, e.g. Mozilla/5.0", as_typed)),
    Flag("-H", "Pass custom header to server",
         "Extra header to send, added to the regular request headers. One with the same name as "
         "a header curl would use replaces it.", REQUEST,
         value=Value("header", "Header, e.g. Accept-Language: en", header)),
    Flag("--compressed", "Request compressed response",
         "Requests a compressed response using one of the algorithms curl supports. The headers "
         "are shown as received.", REQUEST),
    Flag("-k", "Allow insecure server connections",
         "Skips verifying that the server's TLS certificate is valid, trusted and for this host "
         "name, and proceeds without checking. WARNING: this makes the transfer insecure.", TLS),
    Flag("--tlsv1.2", "Use TLSv1.2 or greater",
         "Forces TLS version 1.2 or later when connecting to a remote TLS server.",
         TLS, not_with=("--tlsv1.3",)),
    Flag("-v", "Make the operation more talkative",
         "Shows what is going on under the hood. '>' means header data sent by curl, '<' header "
         "data received by curl, and '*' additional info provided by curl.", OUTPUT),
    Flag("-4", "Resolve names to IPv4 addresses",
         "Uses IPv4 addresses only when resolving host names, and does not try IPv6.",
         CONNECTION, not_with=("-6",)),
    Flag("-6", "Resolve names to IPv6 addresses",
         "Uses IPv6 addresses only when resolving host names, and does not try IPv4.",
         CONNECTION),
    Flag("--max-time", "Maximum time allowed for transfer",
         "Maximum time in seconds that each transfer may take, including connecting. Prevents "
         "hanging on slow networks or links going down.", CONNECTION, SECONDS),
    Flag("-e", "Referrer URL",
         'Sends the "Referrer Page" information to the HTTP server.', REQUEST, page=MORE,
         value=Value("URL", "URL, e.g. https://example.com", as_typed)),
    Flag("-b", "Send cookies from string",
         "Passes the data to the HTTP server in the Cookie header, in all requests. The format "
         "is NAME1=VALUE1; NAME2=VALUE2.", REQUEST, page=MORE,
         value=Value("data", "Cookies, e.g. name=value", cookie)),
    Flag("--max-redirs", "Maximum number of redirects allowed",
         "Limits how many redirects -L follows. The default is 50.", REQUEST, TRIES,
         needs=("-L",), page=MORE),
    Flag("--tlsv1.3", "Use TLSv1.3 or greater",
         "Forces TLS version 1.3 or later when connecting to a remote TLS server.",
         TLS, page=MORE),
    Flag("--http1.1", "Use HTTP 1.1", "Tells curl to use HTTP version 1.1.",
         CONNECTION, not_with=("--http2",), page=MORE),
    Flag("--http2", "Use HTTP/2",
         "For HTTPS, negotiates HTTP/2 in the TLS handshake, which curl does by default. For "
         "HTTP, attempts to upgrade the request to HTTP/2 using the Upgrade: header.",
         CONNECTION, page=MORE),
    Flag("--connect-timeout", "Maximum time allowed for connection",
         "Maximum time in seconds that the connection may take. Only limits the connection "
         "phase: once curl has connected, it continues.", CONNECTION, SECONDS, page=MORE),
    Flag("--retry", "Retry request if transient problems occur",
         "How many times to retry after a timeout or an HTTP 408, 429, 500, 502, 503 or 504 "
         "response. Waits one second first, then doubles the wait each time.",
         CONNECTION, TRIES, page=MORE),
    Flag("-o", "Write to file instead of stdout",
         "The headers go to this file and are not shown on the screen.",
         OUTPUT, FILE, saves=("",), default_end=".txt",
         page=SAVE),
    Flag("-D", "Write the received headers to <file>",
         "Writes the received protocol headers to this file. They are still shown on the screen.",
         OUTPUT, FILE, saves=("",), default_end=".txt",
         page=SAVE),
    Flag("-c", "Write cookies to <file> after operation",
         "Writes all cookies curl knows to this file, in the Netscape cookie file format. If no "
         "cookies are known, no data is written. Also makes curl record and use cookies.",
         OUTPUT, FILE, saves=("",), default_end="-cookies.txt",
         page=SAVE),
    Flag("--trace-ascii", "Like --trace, but without hex output",
         "A full trace dump of all incoming and outgoing data, including descriptive information, "
         "to this file. It might contain sensitive data, such as user names and credentials.",
         OUTPUT, FILE, not_with=("-v",), saves=("",), default_end="-trace.txt",
         page=SAVE),
)
CURL_IP = only(CURL_HEADERS, "--tlsv1.2", "--tlsv1.3", "-v", "-4", "-6", "--max-time",
               "--connect-timeout", "--retry", "--http1.1", "--http2")

# -- dig -----------------------------------------------------------------
QUERY = "Query"

# +trace turns several display flags off, and the servers it asks would not
# answer over TLS or HTTPS.
DIG = (
    Flag("@", "Name server to query",
         "The name or IP address (IPv4 or IPv6) of the name server to query, instead of those in "
         "/etc/resolv.conf.", QUERY, joined=True,
         value=Value("server", "Name server, e.g. 1.1.1.1", dns_server)),
    Flag("+trace", "Trace delegation down from root [implies +dnssec]",
         "Makes iterative queries, following referrals from the root servers and showing the "
         "answer from each server used. @server then only affects the initial query for the "
         "root servers.", QUERY,
         not_with=("+short", "+comments", "+stats", "+authority", "+additional",
                   "+tls", "+https")),
    Flag("+dnssec", "Request DNSSEC records",
         "Requests that DNSSEC records be sent, by setting the DNSSEC OK (DO) bit in the query.",
         QUERY),
    Flag("+short", "Display nothing except short form of answers",
         "Gives a terse answer. The default is to print the answer in a verbose form.", OUTPUT,
         not_with=("+comments", "+stats", "+ttlunits", "+multiline", "+authority",
                   "+additional")),
    Flag("+comments", "Display packet header and section name comments",
         "Shows comment lines with information about the packet header, such as the status "
         "(NOERROR, NXDOMAIN), the OPT pseudosection, and the names of the response sections.",
         OUTPUT),
    Flag("+stats", "Display statistics",
         "Prints statistics after each lookup: the query time, the server, when the query was "
         "made, the size of the reply, etc.", OUTPUT),
    Flag("+ttlunits", "Display TTLs in human-readable units",
         "Shows the TTL in units of s, m, h, d and w: seconds, minutes, hours, days and weeks.",
         OUTPUT),
    Flag("+multiline", "Print records in an expanded format",
         "Prints records, like the SOA records, in a verbose multi-line format with "
         "human-readable comments. The default is each record on a single line.", OUTPUT),
    Flag("+tcp", "TCP mode",
         "Uses TCP when querying name servers. The default is UDP.",
         CONNECTION, not_with=("+tls", "+https")),
    Flag("-4", "Use IPv4 query transport only",
         "Only IPv4 is used to reach the name server. The records asked for stay the same.",
         CONNECTION, not_with=("-6",)),
    Flag("-6", "Use IPv6 query transport only",
         "Only IPv6 is used to reach the name server. The records asked for stay the same.",
         CONNECTION),
    Flag("+norecurse", "Turn off recursive mode",
         "Clears the RD (recursion desired) bit in the query, which is set by default. Recursion "
         "is off anyway with +trace.", QUERY, page=MORE),
    Flag("+cdflag", "Set checking disabled flag in query",
         "Sets the CD (checking disabled) bit, which requests the server to not perform DNSSEC "
         "validation of responses.", QUERY, page=MORE),
    Flag("+identify", "ID responders in short answers",
         "Shows the IP address and port number that supplied the answer, when +short is enabled.",
         OUTPUT, needs=("+short",), page=MORE),
    Flag("+authority", "Display authority section",
         "Displays the authority section of a reply.", OUTPUT, page=MORE),
    Flag("+additional", "Display additional section",
         "Displays the additional section of a reply.", OUTPUT, page=MORE),
    Flag("+nocrypto", "Hide cryptographic fields in records",
         "Hides the cryptographic fields in DNSSEC records, which are unnecessary for debugging "
         "most validation failures. They are replaced by [omitted] or the key ID.",
         OUTPUT, page=MORE),
    Flag("+tls", "DNS-over-TLS mode",
         "Uses DNS over TLS (DoT) when querying name servers, on port 853. The @server must "
         "support it. Its certificate is not checked.", CONNECTION,
         not_with=("+https",), needs=("@",), page=MORE),
    Flag("+https", "DNS-over-HTTPS mode",
         "Uses DNS over HTTPS (DoH) when querying name servers, on port 443 at /dns-query. The "
         "@server must support it. Its certificate is not checked.",
         CONNECTION, needs=("@",), page=MORE),
    Flag("+timeout=", "Set query timeout",
         "Sets the timeout for a query in seconds. The default is 5.",
         CONNECTION, SECONDS, joined=True, page=MORE),
    Flag("+tries=", "Set number of UDP attempts",
         "Sets the number of times to try UDP and TCP queries to the server. The default is 3.",
         CONNECTION, joined=True, page=MORE,
         value=Value("number", "Number, 1 to 20", whole_number(1, 20))),
)

# -- whois ---------------------------------------------------------------
LOOKUP, RIPE = "Lookup", "For whois.ripe.net and some RIPE-like servers"


def _ripe(name: str, text: str, detail: str = "", value: Optional[Value] = None,
          not_with: tuple[str, ...] = ()) -> Flag:
    return Flag(name, text, detail or f"{text}.", RIPE, value, not_with=not_with, page=MORE)


WHOIS = (
    Flag("-h", "Connect to server <host>",
         "Connects to this WHOIS server, instead of guessing the right one for the object.",
         LOOKUP, not_with=("-I",), value=Value("host", "Server, e.g. whois.ripe.net", dns_server)),
    Flag("-p", "Connect to <port>", "Connects to this port on the WHOIS server.", LOOKUP,
         value=Value("port", "Port, e.g. 43", whole_number(1, 65535))),
    Flag("-I", "Query whois.iana.org and follow its referral",
         "Then asks the WHOIS server authoritative for the request. Works for IP addresses, AS "
         "numbers and domains. BEWARE: the IANA server will receive your complete query.",
         LOOKUP),
    Flag("--no-recursion", "Disable recursion from registry to registrar servers",
         "Shows only what the registry has, without asking the registrar's server.", LOOKUP),
    Flag("-H", "Hide legal disclaimers",
         "Does not display the legal disclaimers that some registries like to show you.", OUTPUT),
    Flag("--verbose", "Explain what is being done", "Be verbose.", OUTPUT),
    _ripe("-l", "Find the one level less specific match", not_with=("-L", "-m", "-M", "-x")),
    _ripe("-L", "Find all levels less specific matches", not_with=("-m", "-M", "-x")),
    _ripe("-m", "Find all one level more specific matches", not_with=("-M", "-x")),
    _ripe("-M", "Find all levels of more specific matches", not_with=("-x",)),
    _ripe("-x", "Exact match", "Searches for only an exact match on the "
          "network address prefix."),
    _ripe("-b", "Return brief IP address ranges with abuse contact"),
    _ripe("-B", "Turn off object filtering (show email addresses)"),
    _ripe("-G", "Turn off grouping of associated objects"),
    _ripe("-d", "Return DNS reverse delegation objects too"),
    _ripe("-T", "Only look for objects of <type>", "Restricts the search to objects of this "
          "type. Multiple types are separated by commas.",
          Value("type", "Type, e.g. inetnum or person,role", words)),
    _ripe("-r", "Turn off recursive look-ups for contact information"),
    _ripe("-a", "Also search all the mirrored databases"),
)

# -- ip ------------------------------------------------------------------
IP_LINK = (
    Flag("-brief", "Print only basic information",
         "Prints only basic information in a tabular format for better readability.",
         OUTPUT, not_with=("-details", "-statistics", "-human-readable")),
    Flag("-details", "Output more detailed information", "Output more detailed information.",
         OUTPUT),
    Flag("-statistics", "Output more information",
         "As a rule, the information is statistics or some time values.", OUTPUT),
    Flag("-human-readable", "Output statistics with human readable values",
         "Output statistics with human readable values followed by suffix.", OUTPUT,
         needs=("-statistics",)),
    Flag("-oneline", "Output each record on a single line",
         "Replaces line feeds with the '\\' character. Convenient for counting or searching "
         "records.", OUTPUT, not_with=("-brief",)),
    Flag("-color", "Use color output",
         "Color output is enabled regardless of whether the output is a terminal.", OUTPUT),
)
IP_ADDRESS = (
    Flag("-4", "Use the IPv4 protocol family", "Shortcut for -family inet.", "Addresses",
         not_with=("-6",)),
    Flag("-6", "Use the IPv6 protocol family", "Shortcut for -family inet6.", "Addresses"),
    *IP_LINK,
)

# -- systemctl -----------------------------------------------------------
SERVICE_STATUS = (
    Flag("--full", "Don't ellipsize output",
         "Does not shorten unit names, process tree entries and journal output, or truncate unit "
         "descriptions.", OUTPUT),
    Flag("-n", "Number of journal entries to show",
         "The number of journal lines to show, counting from the most recent ones. 0 disables "
         "journal output. The default is 10.", OUTPUT,
         value=Value("lines", "Lines, e.g. 50", whole_number(0, 10000))),
    Flag("-o", "Change journal output mode",
         'Controls the formatting of the journal entries that are shown. The default is "short". '
         "See journalctl(1) for what each one shows.", OUTPUT,
         value=Value("mode", "short, short-iso, short-precise, verbose, json-pretty or cat",
                     one_of("short", "short-iso", "short-precise", "verbose", "json-pretty",
                            "cat"))),
)
SERVICE_CHANGE = (
    Flag("--no-block", "Do not wait until operation finished",
         "The job is only verified and enqueued. Otherwise systemctl waits until it is "
         "completed.", "Operation"),
    Flag("--show-transaction", "When enqueuing a unit job, show full transaction",
         "Shows brief information about all jobs enqueued, both the requested job and any added "
         "because of unit dependencies.", OUTPUT),
)

# -- ssh -----------------------------------------------------------------
# No forwarding, proxy or IPv6 flags: this command only runs through Tor.
SSH = (
    Flag("-i", "File the identity (private key) is read from",
         "Selects a file from which the identity (private key) for public key authentication is "
         "read. The defaults are the id_ files in ~/.ssh.", "Login",
         value=Value("identity_file", "Key file, e.g. ~/.ssh/id_ed25519", existing_file)),
    Flag("-C", "Request compression of all data",
         "Desirable on modem lines and other slow connections, but will only slow down things on "
         "fast networks.", CONNECTION),
    Flag("-a", "Disable forwarding of the authentication agent connection",
         "The remote machine cannot use the keys in your authentication agent.", CONNECTION),
    Flag("-k", "Disable forwarding of GSSAPI credentials",
         "Disables forwarding (delegation) of GSSAPI credentials to the server.", CONNECTION),
    Flag("-x", "Disable X11 forwarding", "Disables X11 forwarding.", CONNECTION),
    Flag("-t", "Force pseudo-terminal allocation",
         "Can be used to execute screen-based programs on a remote machine.",
         "Terminal", not_with=("-T",)),
    Flag("-T", "Disable pseudo-terminal allocation", "Disables pseudo-terminal allocation.",
         "Terminal"),
    Flag("-v", "Verbose mode",
         "Prints debugging messages about its progress. Helpful in debugging connection, "
         "authentication and configuration problems.", OUTPUT, not_with=("-q",)),
    Flag("-q", "Quiet mode", "Causes most warning and diagnostic messages to be suppressed.",
         OUTPUT),
    Flag("-E", "Append debug logs to <file> instead of standard error",
         "Saves SSH's own messages, not what happens in the session. Use -v for more of them.",
         OUTPUT, FILE, saves=("",), default_end="-log.txt",
         page=SAVE),
)

# -- torsocks ------------------------------------------------------------
# These go before the command that torsocks runs, so first=True.
TORSOCKS = (
    Flag("--isolate", "Automatic Tor isolation",
         "Sets the username and password for the SOCKS5 authentication to a value based on the "
         "process ID and current time, so Tor keeps this command apart from your others.",
         "Tor", first=True, page=MORE),
    Flag("--debug", "Set debug mode", "Activates the debug mode. Output is written on stderr.",
         "Tor", first=True, page=MORE),
)
TOR_CURL = (*(f for f in CURL_HEADERS if f.name not in ("-4", "-6")), *TORSOCKS)
TOR_CHECK = (*(f for f in CURL_IP if f.name not in ("-4", "-6")), *TORSOCKS)
TOR_NMAP = (*NMAP_TOR, *TORSOCKS)
TOR_WHOIS = (*WHOIS, *TORSOCKS)
TOR_SSH = (*SSH, *TORSOCKS)
