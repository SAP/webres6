#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: 2025 SAP SE and IPv6 Web Resource Checker contributors
#
# SPDX-License-Identifier: Apache-2.0
#

from os import environ
import re
import sys
import argparse
import json
from ipaddress import ip_address, ip_network
from time import sleep
import urllib3
from urllib.parse import urlparse, quote_plus as encodeURIComponent

webres6_version = "1.6.2"
api_url = environ.get('WEBRES6_API_URL', 'https://webres6.dev.sap').rstrip("/").rstrip("/res6") + "/res6"
retry = urllib3.util.Retry(total=5, connect=5, backoff_factor=2)
http = urllib3.PoolManager(happy_eyeballs=True, retries=retry)
max_retries = 25

# Define ANSI color codes for terminal output
color = {
    'reset': "\033[0m",
    'local_part': "\033[90m",        # dark gray
    'domain_part': "\033[0m",        # reset
    'dns_ok': "\033[32m",            # green
    'dns_not_ok': "\033[31m",        # red
    'dns_unknown': "\033[33m",       # yellow
    'proto': "\033[90m",             # dark gray
    'highlight_local': "\033[36m",   # dark cyan
    'highlight_domain': "\033[96m",  # bright cyan
    'asn': "\033[35m",               # purple
    'ipv6': "\033[32m",              # green
    'ipv4': "\033[31m",              # red
    'unused': "\033[90m",            # dark gray — Happy Eyeballs established-but-unused
    'success': "\033[32m",           # green
    'fail': "\033[31m"               # red
}


def fetch_res6_json(api_url, url, ext=None, screenshot='none', whois=False, wait=None, timeout=None, scoreboard=True, quiet=False):
    params = {}
    if whois:
        params['whois'] = "true"
    if ext:
        params['ext'] = ext
    if wait:
        params['wait'] = wait
    if screenshot:
        params['screenshot'] = screenshot
    if timeout:
        params['timeout'] = timeout
    if scoreboard:
        params['scoreboard'] = "true"

    def _print_progress(phases_done, phase):
        parts = [f'{color["success"]}{ph} ✓{color["reset"]}' for ph in phases_done]
        if phase:
            parts.append(f'{phase} ⏳')
        print(('\r  ' + '  '.join(parts) if parts else '\r') + '\033[1D', end='', flush=True, file=sys.stderr)

    def _clear_progress():
        # \033[u restores cursor to the saved position (end of URL line in main),
        # \033[J erases from there to end of screen (wipes the progress line)
        print('\r\033[u\033[J', end='', flush=True, file=sys.stderr)

    retry_count = 0
    while retry_count < max_retries:
        retry_count += 1

        try:
            r = http.request("GET", f"{api_url}/url({encodeURIComponent(url)})", fields=params)
        except Exception as e:
            _clear_progress()
            print(f"\nERROR: Failed to connect to {api_url}: {e}", file=sys.stderr)
            return None

        if r.status == 200:
            _clear_progress()
            return r.json()
        elif r.status == 202:
            if not quiet:
                try:
                    body = r.json()
                    _print_progress(body.get('phases_done') or [], body.get('phase') or '')
                except Exception:
                    pass
            wait_time = int(float(r.headers['refresh'])) if r.headers.get('refresh') else 20
            sleep(wait_time)
        elif r.status == 503:
            wait_time = 15 * 2 ** retry_count
            print(f"\nServer busy {r.status}, retrying in {wait_time}s... (retry {retry_count+1}/{max_retries})  ", end='', file=sys.stderr)
            sleep(wait_time)
        else:
            _clear_progress()
            print(f"\nERROR: Server returned status {r.status} with message: {r.data.decode('utf-8')}", file=sys.stderr)
            return None

    _clear_progress()
    print(f"\nERROR: Maximum retries ({max_retries}) reached. Please try again later.", file=sys.stderr)
    return None

def fetch_res6_report(api_url, report_id):
    r = http.request("GET", f"{api_url}/report/{report_id}")
    if r.status == 200:
        return r.json()
    else:
        print(f"ERROR: Failed to fetch report {report_id}. Server returned status {r.status} with message: {r.data.decode('utf-8')}", file=sys.stderr)
        return None

def fetch_res6_serverconfig(api_url):
    r = http.request("GET", f"{api_url}/serverconfig")
    return r.json()

def print_server_config(res):

    # Server information
    print("Server Configuration:")

    # Basic info
    if version := res.get('version'):
        print(f"  Version: {version}")

    # Server message (if present)
    if message := res.get('message'):
        print(f"  Server Message: available ({len(message)} characters)")
        clean_message = re.sub(r"<.*?>", "", message)
        for line in clean_message.splitlines():
            print(f"    {line}")

    if max_wait := res.get('max_wait'):
        print(f"  Max wait time: {max_wait}s")

    print(f"  WHOIS lookups: {'enabled' if res.get('whois') else 'disabled'}")

    print(f"  Archiving: {'enabled' if res.get('archive') else 'disabled'}")
    if res.get('archive') and (url_template := res.get('archive_url_template')):
        print(f"    URL template: {url_template}")

    print(f"  Scoreboard: {'enabled' if res.get('scoreboard') else 'disabled'}")

    screenshot_modes = res.get('screenshot_modes', [])
    if screenshot_modes:
        print(f"  Screenshot Modes:")
        for mode in res.get('screenshot_modes', []):
            print(f"    - {mode}")

    # Available extensions
    if exts := res.get('extensions', []):
        print(f"\nAvailable Extensions:")
        for ext in exts:
            print(f"  - {ext}")

    # Privacy policy
    if privacy := res.get('privacy_policy'):
        print(f"  Privacy Policy: available ({len(privacy)} characters)")
        clean_privacy = re.sub(r"<.*?>", "", privacy)
        for line in clean_privacy.splitlines():
            print(f"    {line}")


def gen_fancy_hostlist(hosts, original_host=None, show_proto=False,
                         show_asn=True, show_asd=True, show_prfxinfo=False, show_urls=False, report_id=None):
    """
    Generates a table of host names and IP addresses from the hosts dictionary.
    IPv4 addresses are colored red, IPv6 addresses are colored green.
    """

    def host_sort_key(item):
        hostname = item[0]
        parts = hostname.rsplit('.', 2)
        # Sort by main domain and then prefix
        # e.g. www.example.com -> ('example', 'com', 'www')
        return (parts[1], parts[2], parts[0]) if len(parts) > 2 else (hostname, '', '')

    def get_prefixinfo(whois_info, ipstr):
        nonlocal show_prfxinfo
        if show_prfxinfo and whois_info and whois_info.get('network', None):
            try:
                ip = ip_address(ipstr.replace("64:ff9b::", ""))
                netname = whois_info['network'].get('name', "n/a")
                for nc in whois_info['network'].get('cidr', "").split(","):
                    if ip in ip_network(nc):
                        return '/' + nc.split('/')[1] + ' ' + netname
                return ""
            except Exception as e:
                print(f"get_prefixinfo: {e}")
                return ""
        else:
            return ""

    if not hosts:
        yield("No hosts found.")
        return

    # record column widths
    max_ip_length = 24
    max_domain_length = 12
    max_local_length = 12
    max_dns_length = 0
    max_tp_length = 0
    max_sp_length = 0
    max_asn_length = 6 if show_asn else 0
    max_asd_length = 8 if show_asd else 0

    # record dns traces
    dns_traces = []

    # Prepare the output lines
    lines = []
    for hostname, info in sorted(hosts.items(), key=host_sort_key):
        # split hostname for nicer output
        domain_part = info.get('domain_part')
        max_domain_length = max(max_domain_length, len(domain_part))
        local_part = info.get('local_part')
        max_local_length = max(max_local_length, len(local_part))
        dns = info.get('dns', {})
        dns_status = dns.get('ipv6_only_ready', None) if dns else None
        dns_success = dns.get('success', False) if dns else False
        dns_part = ''
        dns_color = ''
        if dns_status is not None:
            max_dns_length = 4
            if dns_status and dns_success:
                dns_part = '✓'
                dns_color = color['dns_ok']
            elif dns_status and not dns_success:
                dns_part = '🅰'
                dns_color = color['dns_ok']
            else:
                dns_part = 'x'
                dns_color = color['dns_not_ok']
        else:
            dns_part = '?'
            dns_color = color['dns_unknown']
        # check for DNS trace
        if dns and dns.get('unbound_trace'):
            dns_traces.append(hostname)
        # format IPs
        for ip in sorted(info.get('ips').keys()):
            ip_str = str(ip)
            ip_prfx = get_prefixinfo(info['ips'][ip].get('whois'), ip)
            max_ip_length = max(max_ip_length, len(ip_str+ip_prfx))
            if info['ips'][ip]['address_family'] == 'IPv6':
                ip_color = color['ipv6']
            else:
                ip_color = color['ipv4']

            asn = ""
            if show_asn and info['ips'][ip].get('whois'):
                asn = info['ips'][ip]['whois'].get('asn', "") + " "
                max_asn_length = max(max_asn_length, len(asn))

            asd = ""
            if show_asd and info['ips'][ip].get('whois'):
                asd = info['ips'][ip]['whois'].get('asn_description', "") + " "
                max_asd_length = max(max_asd_length, len(asd))

            ip_urls = info['ips'][ip].get('urls', []) if show_urls else []

            if show_proto:
                for tp, sp in info['ips'][ip]['transport']:
                    sp = "/"+sp if sp else ""
                    max_tp_length = max(max_tp_length, len(tp))
                    max_sp_length = max(max_sp_length, len(sp))
                    lines.append((hostname, local_part, domain_part, dns_part, dns_color, tp, sp, asn, asd, ip_str, ip_prfx, ip_color))
                    # Clear same parts to make the table clearer
                    local_part = ""
                    domain_part = ""
                    asn = ""
                    asd = ""
                    ip_str = ""
                    ip_prfx = ""
                if ip_urls:
                    lines.append(ip_urls)
            else:
                lines.append((hostname, local_part, domain_part, dns_part, dns_color, "", "", asn, asd, ip_str, ip_prfx, ip_color))
                # Clear same parts to make the table clearer
                local_part = ""
                domain_part = ""
                if ip_urls:
                    lines.append(ip_urls)

        # append successful-but-unused Happy Eyeballs connections: a connection of
        # that family/IP was established during the race but not used to serve any
        # resource (its IP is not in the regular IP list). Shown greyed with an
        # "(unused)" label, mirroring the viewer.
        he = info.get('happy_eyeballs') or {}
        used_ips = set(info.get('ips') or {})
        unused = {}
        for a in he.get('attempts', []):
            if a.get('succeeded') is True and a.get('ip') and a['ip'] not in used_ips:
                unused.setdefault(a['ip'], [])
                if a.get('protocol') and a['protocol'] not in unused[a['ip']]:
                    unused[a['ip']].append(a['protocol'])
        for ip_str in sorted(unused):
            ip_text = '(unused) ' + ip_str
            max_ip_length = max(max_ip_length, len(ip_text))
            ip_color = color['unused']
            if show_proto:
                for proto in (unused[ip_str] or ['_']):
                    sp = '/' + proto
                    max_tp_length = max(max_tp_length, 1)
                    max_sp_length = max(max_sp_length, len(sp))
                    lines.append((hostname, local_part, domain_part, '', '', '_', sp, '', '', ip_text, '', ip_color))
                    local_part = ""
                    domain_part = ""
                    ip_text = ""
            else:
                lines.append((hostname, local_part, domain_part, '', '', "", "", '', '', ip_text, '', ip_color))
                local_part = ""
                domain_part = ""

    rule_length = max_local_length + max_domain_length + max_dns_length + max_tp_length + max_sp_length + max_asn_length + max_asd_length + max_ip_length + 2
    max_proto_length = max_tp_length + max_sp_length
    max_asx_length = max_asn_length + max_asd_length
    url_col_offset = max_local_length + max_domain_length + 1 + max_dns_length
    yield(rule_length)
    yield("-" * rule_length)
    yield(f"{'Hostname':<{max_local_length+max_domain_length}} {'DNS':<{max_dns_length}.{max_dns_length}}{'Proto':<{max_proto_length}.{max_proto_length}} {'AS':<{max_asx_length}.{max_asx_length}}{'IP Address':<{max_ip_length}}")
    yield("-" * rule_length)
    for line in lines:
        if isinstance(line, list):
            for url in line:
                yield(f"{' ' * url_col_offset}{color['local_part']}↳ {url}{color['reset']}")
            continue
        hostname, local_part, domain_part, dns_part, dns_color, tp, sp, asn, asd, ip, prfx, ip_color = line
        # Format for length
        local_part  = f"{local_part:>{max_local_length}}"
        domain_part = f"{domain_part:<{max_domain_length}}"
        dns_part    = f"{dns_part:<{max_dns_length}.{max_dns_length}}"
        tp          = f"{tp:>{max_tp_length}}"
        sp          = f"{sp:<{max_sp_length}}"
        asn         = f"{asn:>{max_asn_length}}"
        asd         = f"{asd:<{max_asd_length}}"
        if hostname == original_host:
            yield(f"{color['highlight_local']}{local_part}{color['reset']}"
                  f"{color['highlight_domain']}{domain_part}{color['reset']} "
                  f"{dns_color}{dns_part}{color['reset']}"
                  f"{color['proto']}{tp}{sp}{color['reset']} "
                  f"{color['asn']}{asn}{asd}{color['reset']}"
                  f"{ip_color}{ip}{color['asn']}{prfx}{color['reset']}")
        else:
            yield(f"{color['local_part']}{local_part}{color['reset']}"
                  f"{color['domain_part']}{domain_part}{color['reset']} "
                  f"{dns_color}{dns_part}{color['reset']}"
                  f"{color['proto']}{tp}{sp}{color['reset']} "
                  f"{color['asn']}{asn}{asd}{color['reset']}"
                  f"{ip_color}{ip}{color['asn']}{prfx}{color['reset']}")
    yield("-" * rule_length)

    # print DNS traces if available
    for hostname in dns_traces:
        if report_id:
            cmd = f"{sys.argv[0]} -R {report_id} -j | jq -r '.hosts[\"{hostname}\"].dns.unbound_trace' | base64 -d"
        else:
            cmd = f"-j | jq -r '.hosts[\"{hostname}\"].dns.unbound_trace' | base64 -d"
        yield(f"  DNS trace available for {hostname}: {cmd}")


def display_image_in_iterm2(image_data, filename="screenshot", width=None):
    """Display an image using the imgcat protocol.
 
    Args:
        image_data (str): Base64 encoded image data
        filename (str): Name to display for the image
        with (int): Width of the image in characters (optional)
    """
    # image protocol escape sequences
    if environ.get('TERM', '').startswith("screen") or environ.get('TERM', '').startswith("tmux"):
        OSC = '\033Ptmux;\033\033]'
        ST = '\007\033\\'
    else:
        OSC = '\033]'
        ST = '\007'

    # Split image data into chunks of 200 characters
    chunks = [image_data[i:i+200] for i in range(0, len(image_data), 200)]
    if len(chunks) > 1:
        print("Trying to display screenshot in terminal:", file=sys.stderr)
        print(f"{OSC}1337;MultipartFile=name={filename};{'width='+str(width)+';' if width else ''}inline=1{ST}")
        for chunk in chunks:
            print(f"{OSC}1337;FilePart={chunk}{ST}")
        print(f"{OSC}1337;FileEnd{ST}")
    else:
        print(f"{OSC}1337;File=name={filename};{'width='+str(width)+';' if width else ''}inline=1:{image_data}{ST}\n")


def print_timings(timings):
    print("Time spent:", end=' ')
    for key in timings.keys():
            print(f"{key}={timings[key]:.2f}s", end=' ')
    print()


def display_results(res, args):
    """Display the results from the API response"""

    if res.get('ID'):
        print(f"Report ID: {res['ID']}")

    if res.get('ts'):
        print(f"Timestamp: {res['ts']}")

    if res.get('url'):
        print(f"URL: {res['url']}")

    if (score := res.get('ipv6_only_score')) is not None:
        http_score = f"HTTP: {res.get('ipv6_only_http_score')*100:.1f}%" if res.get('ipv6_only_http_score') is not None else None
        dns_score = f"DNS: {res.get('ipv6_only_dns_score')*100:.1f}%" if res.get('ipv6_only_dns_score') is not None else None
        print(f"IPv6-Only score: {score*100:.1f}% ({', '.join(filter(None, [http_score, dns_score]))})")

    if (ipv6_score := res.get('ipv6_score')) is not None:
        print(f"IPv6 score: {ipv6_score*100:.1f}%")

    # generate output
    output_lines = gen_fancy_hostlist(res.get('hosts', {}), original_host=urlparse(args.url).hostname,
                                    show_proto=not(args.hide_proto), show_prfxinfo = args.show_network,
                                    show_asn=args.show_asn, show_asd=args.show_asd, show_urls=args.show_urls, report_id=res.get('ID'))
    width = next(output_lines)  # first line is rule length

    # print screenshot if available
    if args.display_screenshot and res.get('screenshot'):
        display_image_in_iterm2(res['screenshot'], filename="screenshot.png", width=width)
    elif res.get('screenshot'):
        print("Got a screenshot - you may use '-o >(jq -r .screenshot | base64 -d > screenshot.png)' to save the image", file=sys.stderr)

    # print host list
    for output_line in output_lines:
        print(output_line)

    if binfo := res.get('browser', {}):
        print(f"Browser: {binfo.get('browserName', 'n/a')} {binfo.get('browserVersion', 'n/a')}")

    # print timings
    if res.get('timings'):
        print_timings(res['timings'])

    # print verdict
    ipv6_only_ready = res.get('ipv6_only_ready')
    if ipv6_only_ready:
        print(f"Conclusion: {color['success']}SUCCESS{color['reset']} - No hosts with IPv4 addresses found.")
    else:
        print(f"Conclusion: {color['fail']}NOT THERE YET{color['reset']} - At least one host has only IPv4 addresses.")


def main():
    parser = argparse.ArgumentParser(
        description=" IPv6 Web Resource Checker CLI client. Uses /res6 api and renders host info locally.")
    parser.add_argument("--api", default=api_url, help=f"Base API endpoint overriding WEBRES6_API_URL env (default: {api_url})")
    parser.add_argument("-V", "--serverconfig", action="store_true", help="Show server configuration - incl. supported extensions and screenshot modes - and exit")
    parser.add_argument("-R", "--get-report", type=str, metavar="REPORT_ID", help="Get a previously generated report by ID and display it")
    parser.add_argument("-r", "--read-json", type=str, metavar="FILE.json", help="Read JSON input from file ignoring URL argument")
    parser.add_argument("-o", "--save-json", action="append", type=str, metavar="FILE.json", help="Save JSON output to file")
    parser.add_argument("-j", "--json-only", action="store_true", help="Suppress regular output and send JSON to stdout")
    parser.add_argument("-w", "--wait", type=float, help="Wait time for page settle (seconds)")
    parser.add_argument("-t", "--timeout", type=float, help="Timeout for page load (seconds)")
    parser.add_argument("-e", "--extension", type=str, help="Extension to use (must be available on server)")
    parser.add_argument("-s", "--screenshot", type=str, default=None, metavar="MODE", help="Request a screenshot from the server (default: none)")
    parser.add_argument("-S", "--display-screenshot", type=str, default=None, metavar="MODE", help="Display screenshot in terminal (implies --screenshot)")
    parser.add_argument("-m", "--hide-proto", action="store_true", help="Hide protocol columns")
    parser.add_argument("-a", "--show-asn", action="store_true", help="Show AS Number column")
    parser.add_argument("-A", "--show-asd", action="store_true", help="Show AS Description column")
    parser.add_argument("-n", "--show-network", action="store_true", help="Show whois network name")
    parser.add_argument("-u", "--show-urls", action="store_true", help="Show URLs loaded per IP address")
    parser.add_argument("-p", "--private", action="store_true", help="Do not add test result to server scoreboard")
    parser.add_argument("-q", "--quiet", action="store_true", help="Do not print the host list to stdout")
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {webres6_version}")
    parser.add_argument("url", nargs='?', help="URL to analyze (will be passed to /res6)")
    args = parser.parse_args()

    # implied arguments
    if args.display_screenshot and not args.screenshot:
        args.screenshot = args.display_screenshot

    # gather server config if requested (and exit)
    if args.serverconfig:
        try:
            res = fetch_res6_serverconfig(args.api)
            print_server_config(res)
            sys.exit(0)
        except Exception as e:
            print(f"ERROR: Failed to fetch server config from {args.api}: {e}", file=sys.stderr)
            sys.exit(2)
    
    # gather results from JSON or server
    if args.read_json:
        print(f"Reading JSON input from: {args.read_json}", file=sys.stderr)
        try:
            with open(args.read_json, 'r', encoding='utf-8') as f:
                res = json.load(f)
        except Exception as e:
            print(f"ERROR: Failed to read JSON from {args.read_json}: {e}", file=sys.stderr)
            sys.exit(2)
    elif args.get_report:
        print(f"Fetching report with ID {args.get_report} from {args.api} ...", file=sys.stderr, end=' ', flush=True)
        try:
            res = fetch_res6_report(args.api, args.get_report)
            if res:
                print("done", file=sys.stderr)
        except Exception as e:
            print(f"ERROR: Failed to fetch report from {args.api}: {e}", file=sys.stderr)
            sys.exit(2)
    else:

        # check arguments
        if not args.url:
            print("ERROR: URL argument is required.", file=sys.stderr)
            sys.exit(2)

        # Validate and normalize URL
        url = args.url.strip()
        scheme_match = re.match(r'^([a-z][a-z0-9+.-]*):\/\/', url, re.IGNORECASE)
        if scheme_match:
            scheme = scheme_match.group(1).lower()
            if scheme not in ['http', 'https']:
                print(f"ERROR: Invalid URL scheme '{scheme}://'. Only http:// and https:// are supported.", file=sys.stderr)
                sys.exit(2)
        else:
            # Add https:// if no scheme is present
            url = 'https://' + url

        print(f"API endpoint: {args.api}", file=sys.stderr)
        print(f"Fetching results for: {url}\033[s", file=sys.stderr)
        if res := fetch_res6_json(args.api, url, ext=args.extension, screenshot=args.screenshot,
                                  whois=True, wait=args.wait, timeout=args.timeout, scoreboard=(not args.private),
                                  quiet=args.quiet):
            print(" ... done", file=sys.stderr)
        else:
            print(f"ERROR: Failed to fetch from {args.api}", file=sys.stderr)
            sys.exit(2)

    # save JSON if requested
    if args.save_json:
        for filename in args.save_json:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    json.dump(res, f)
                print(f"JSON dump saved to: {filename}", file=sys.stderr)
            except Exception as e:
                print(f"ERROR: Failed to save JSON to {filename}: {e}", file=sys.stderr)
                sys.exit(2)

    if res.get('error'):
        print(f"ERROR: {res['error']}", file=sys.stderr)

    # display results unless json only or quiet
    if args.json_only:
        print(json.dumps(res, indent=2))
    elif args.quiet:
        pass
    else:
        display_results(res, args)

    # exit code 0 if ipv6-only ready, 1 otherwise
    if res.get('error'):
        sys.exit(2)
    elif res.get('ipv6_only_ready'):
        sys.exit(0)
    else:
        sys.exit(1)

if __name__ == "__main__":
    main()
